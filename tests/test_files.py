"""What a scan reads from disk: the file listing, key and certificate files, and TLS config lines."""

from __future__ import annotations

import base64
import struct
from pathlib import Path

from pqcscan.assemble import assemble
from pqcscan.detectors import configscan, keyfiles
from pqcscan.suggest import build_suggestions
from pqcscan.tlsconfig import legacy_protocols, names_post_quantum_group, parse
from pqcscan.walk import MAX_BYTES, collect

RSA_OID = bytes.fromhex("2a864886f70d010101")
EC_OID = bytes.fromhex("2a8648ce3d0201")
P256_OID = bytes.fromhex("2a8648ce3d030107")
SHA256_RSA_OID = bytes.fromhex("2a864886f70d01010b")
ED25519_OID = bytes.fromhex("2b6570")
COMMON_NAME_OID = bytes.fromhex("550403")


# --- a tiny DER writer, so no key material is committed to the repository ---------


def tlv(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        return bytes([tag, length]) + content
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(encoded)]) + encoded + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def integer(value: int) -> bytes:
    raw = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return tlv(0x02, raw)


def modulus(bits: int) -> int:
    return (1 << (bits - 1)) | 0x10001


def pem(label: str, der: bytes, headers: str = "") -> str:
    body = base64.encodebytes(der).decode()
    dashes = "-" * 5
    return f"{dashes}BEGIN {label}{dashes}\n{headers}{body}{dashes}END {label}{dashes}\n"


def rsa_spki(bits: int) -> bytes:
    key = seq(integer(modulus(bits)), integer(65537))
    return seq(seq(tlv(0x06, RSA_OID), tlv(0x05, b"")), tlv(0x03, b"\x00" + key))


def certificate(spki: bytes, signature_oid: bytes, common_name: str) -> bytes:
    name = seq(tlv(0x31, seq(tlv(0x06, COMMON_NAME_OID), tlv(0x0C, common_name.encode()))))
    validity = seq(tlv(0x17, b"260101000000Z"), tlv(0x18, b"20360101000000Z"))
    algorithm = seq(tlv(0x06, signature_oid), tlv(0x05, b""))
    tbs = seq(tlv(0xA0, integer(2)), integer(1), algorithm, name, validity, name, spki)
    return seq(tbs, algorithm, tlv(0x03, b"\x00" + b"\x01" * 16))


def ssh_string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def scan(root: Path):
    findings, status = keyfiles.scan(root)
    assets, _warnings = assemble(findings, root)
    return findings, status, assets


# --- file listing -----------------------------------------------------------------


def test_listing_skips_dependencies_and_counts_what_it_cannot_read(tmp_path: Path):
    for name in (
        "src/app.py",
        "tests/test_app.py",
        "web/index.ts",
        "node_modules/lib/index.js",
        "vendor/dep/dep.go",
        "build/out.py",
        "native/fast.c",
        "native/fast.h",
        "ios/App.swift",
        "deploy/nginx.conf",
        "deploy/site.conf.j2",
        "deploy/sites-enabled/default",
        "certs/server.pem",
        "web/app.min.js",
        "notes.txt",
    ):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n", encoding="utf-8")
    (tmp_path / "src" / "huge.py").write_bytes(b"#" * (MAX_BYTES + 1))
    (tmp_path / "src" / "link.py").symlink_to(tmp_path / "src" / "app.py")
    tree = collect(tmp_path)
    assert [tree.relative(path) for path in tree.sources] == ["src/app.py", "tests/test_app.py", "web/index.ts"]
    assert tree.languages == {"Python": 2, "TypeScript": 1}
    assert [tree.relative(path) for path in tree.configs] == [
        "deploy/nginx.conf",
        "deploy/site.conf.j2",
        "deploy/sites-enabled/default",
    ]
    assert [tree.relative(path) for path in tree.key_files] == ["certs/server.pem"]
    assert tree.uncovered == {"C/C++": 2, "Swift": 1}
    assert tree.oversized == 1
    # Dependencies and build output are named, not silently dropped.
    assert tree.skipped_dirs == {"build", "node_modules", "vendor"}


def test_listing_follows_gitignore_inside_a_repository(tmp_path: Path):
    import subprocess

    (tmp_path / "kept.py").write_text("x\n", encoding="utf-8")
    (tmp_path / "generated.py").write_text("x\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("generated.py\n", encoding="utf-8")
    started = subprocess.run(["git", "init", "-q", str(tmp_path)], capture_output=True, check=False)
    if started.returncode != 0:
        return  # no git on this machine; the walk fallback is covered above
    tree = collect(tmp_path)
    assert tree.listing == "git"
    assert [tree.relative(path) for path in tree.sources] == ["kept.py"]


# --- keys and certificates --------------------------------------------------------


def test_rsa_private_key_reports_the_modulus_size(tmp_path: Path):
    der = seq(integer(0), integer(modulus(3072)), integer(65537))
    (tmp_path / "service.key").write_text(pem("RSA PRIVATE KEY", der), encoding="utf-8")
    findings, _status, assets = scan(tmp_path)
    assert [(item.algorithm, item.key_size, item.material) for item in findings] == [("RSA", 3072, "private-key")]
    assert assets[0].asset_type == "related-crypto-material"
    assert assets[0].classification == "quantum-vulnerable"
    # Key bytes never reach a finding.
    assert "BEGIN" not in findings[0].snippet and len(findings[0].snippet) < 40


def test_pkcs8_and_public_keys_are_named_by_their_oid(tmp_path: Path):
    ec_spki = seq(seq(tlv(0x06, EC_OID), tlv(0x06, P256_OID)), tlv(0x03, b"\x00\x04" + b"\x01" * 64))
    ed_pkcs8 = seq(integer(0), seq(tlv(0x06, ED25519_OID)), tlv(0x04, tlv(0x04, b"\x02" * 32)))
    rsa_pkcs8 = seq(
        integer(0),
        seq(tlv(0x06, RSA_OID), tlv(0x05, b"")),
        tlv(0x04, seq(integer(0), integer(modulus(2048)), integer(65537))),
    )
    (tmp_path / "ec.pub").write_text(pem("PUBLIC KEY", ec_spki), encoding="utf-8")
    (tmp_path / "ed.pem").write_text(pem("PRIVATE KEY", ed_pkcs8), encoding="utf-8")
    (tmp_path / "rsa.pem").write_text(pem("PRIVATE KEY", rsa_pkcs8), encoding="utf-8")
    findings, _status, _assets = scan(tmp_path)
    seen = {item.location.path: (item.algorithm, item.key_size, item.curve, item.material) for item in findings}
    assert seen == {
        "ec.pub": ("EC", None, "secp256r1", "public-key"),
        "ed.pem": ("Ed25519", None, "", "private-key"),
        "rsa.pem": ("RSA", 2048, "", "private-key"),
    }


def test_certificate_gives_key_signature_subject_and_dates(tmp_path: Path):
    der = certificate(rsa_spki(2048), SHA256_RSA_OID, "pay.example")
    (tmp_path / "server.crt").write_text("issued for the pay service\n" + pem("CERTIFICATE", der), encoding="utf-8")
    (tmp_path / "server.der").write_bytes(der)
    findings, status, assets = scan(tmp_path)
    assert status.finding_count == 4
    text = [item for item in findings if item.location.path == "server.crt"]
    assert {item.algorithm for item in text} == {"RSA", "SHA256withRSA"}
    key = next(item for item in text if item.algorithm == "RSA")
    assert key.key_size == 2048
    assert key.location.line == 2
    assert key.subject == "CN=pay.example"
    assert key.not_valid_after == "2036-01-01T00:00:00+00:00"
    assert key.not_valid_before == "2026-01-01T00:00:00+00:00"
    # The key and the signature over it are the same algorithm here, so they are one row.
    assert len(assets) == 2
    assert all(asset.asset_type == "certificate" and asset.primitive == "signature" for asset in assets)
    assert {asset.occurrences[0].path for asset in assets} == {"server.crt", "server.der"}


def test_dh_parameters_and_the_short_key_note(tmp_path: Path):
    (tmp_path / "dhparam.pem").write_text(pem("DH PARAMETERS", seq(integer(modulus(1024)), integer(2))), encoding="utf-8")
    (tmp_path / "x942.pem").write_text(
        pem("X9.42 DH PARAMETERS", seq(integer(modulus(2048)), integer(2), integer(7))), encoding="utf-8"
    )
    _findings, _status, assets = scan(tmp_path)
    sizes = {asset.occurrences[0].path: asset.key_size for asset in assets}
    assert sizes == {"dhparam.pem": 1024, "x942.pem": 2048}
    short = next(asset for asset in assets if asset.key_size == 1024)
    assert "below the classical 2048-bit floor" in short.classical_note


def test_encrypted_keys_are_counted_and_never_guessed(tmp_path: Path):
    (tmp_path / "sealed.key").write_text(pem("ENCRYPTED PRIVATE KEY", b"\x30\x03\x02\x01\x00"), encoding="utf-8")
    legacy = pem("RSA PRIVATE KEY", b"\x99" * 48, headers="Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n")
    (tmp_path / "legacy.pem").write_text(legacy, encoding="utf-8")
    findings, status, _assets = scan(tmp_path)
    assert "1 encrypted key(s) whose algorithm is not visible" in status.detail
    # The legacy format still names RSA in its label. The size is hidden, so none is claimed.
    assert [(item.location.path, item.algorithm, item.key_size) for item in findings] == [("legacy.pem", "RSA", None)]


def test_openssh_public_keys(tmp_path: Path):
    number = modulus(4096).to_bytes(513, "big")
    rsa_blob = ssh_string(b"ssh-rsa") + ssh_string(b"\x01\x00\x01") + ssh_string(number)
    ed_blob = ssh_string(b"ssh-ed25519") + ssh_string(b"\x03" * 32)
    lines = [
        "ssh-rsa " + base64.b64encode(rsa_blob).decode() + " deploy@example",
        "ssh-ed25519 " + base64.b64encode(ed_blob).decode() + " deploy@example",
    ]
    (tmp_path / "authorized_keys").write_text("\n".join(lines) + "\n", encoding="utf-8")
    findings, _status, assets = scan(tmp_path)
    assert [(item.algorithm, item.key_size, item.location.line) for item in findings] == [
        ("RSA", 4096, 1),
        ("Ed25519", None, 2),
    ]
    assert all(asset.context == "ssh" for asset in assets)


def test_damaged_files_do_not_stop_the_scan(tmp_path: Path):
    (tmp_path / "cut.crt").write_text(pem("CERTIFICATE", b"\x30\x82\xff\xff\x01"), encoding="utf-8")
    (tmp_path / "junk.pem").write_text(pem("PUBLIC KEY", b"not der at all"), encoding="utf-8")
    (tmp_path / "noise.der").write_bytes(b"\x30\x84\xff\xff\xff\xff")
    (tmp_path / "empty.key").write_bytes(b"")
    (tmp_path / "words.pem").write_text("-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----\n", encoding="utf-8")
    findings, status, _assets = scan(tmp_path)
    assert findings == []
    assert status.state == "ok"


# --- TLS configuration ------------------------------------------------------------


def test_group_lines_are_read_in_every_supported_syntax():
    text = "\n".join(
        [
            "Groups = X25519:prime256v1",
            "ssl_ecdh_curve secp384r1;",
            "ssl_conf_command Groups X25519MLKEM768:X25519;",
            "SSLOpenSSLConfCmd Curves P-256:P-384",
            "    ssl-default-bind-curves X25519:P-256",
            "    bind :443 ssl crt /etc/site.pem curves secp521r1",
            "# Groups = ffdhe2048",
            "; Groups = ffdhe3072",
        ]
    )
    found = parse("edge.conf", text)
    assert [(item.line, item.syntax, item.keyword, item.values) for item in found] == [
        (1, "openssl", "Groups", ("X25519", "prime256v1")),
        (2, "nginx-ecdh-curve", "ssl_ecdh_curve", ("secp384r1",)),
        (3, "nginx-conf-command", "Groups", ("X25519MLKEM768", "X25519")),
        (4, "apache-conf-cmd", "Curves", ("P-256", "P-384")),
        (5, "haproxy", "ssl-default-bind-curves", ("X25519", "P-256")),
        (6, "haproxy", "curves", ("secp521r1",)),
    ]
    assert names_post_quantum_group(found[2].values)
    assert not names_post_quantum_group(found[0].values)


def test_protocol_lines_report_only_what_they_turn_on():
    found = parse(
        "edge.conf",
        "ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\nSSLProtocol all -SSLv3 -TLSv1 +TLSv1.1\nbind :443 ssl ssl-min-ver TLSv1.0\n",
    )
    assert [legacy_protocols(item) for item in found] == [["TLS 1.0"], ["TLS 1.1"], ["TLS 1.0"]]


def test_config_scan_and_drafts_agree(tmp_path: Path):
    (tmp_path / "openssl.cnf").write_text("Curves = ffdhe2048:P-224\n", encoding="utf-8")
    (tmp_path / "nginx.conf").write_text(
        "ssl_conf_command Groups secp384r1;\nssl_protocols TLSv1.1 TLSv1.3;\n", encoding="utf-8"
    )
    (tmp_path / "httpd.conf").write_text("SSLOpenSSLConfCmd Groups X25519\n", encoding="utf-8")
    (tmp_path / "haproxy.cfg").write_text("ssl-default-bind-curves X25519\n", encoding="utf-8")
    (tmp_path / "ready.conf").write_text("ssl_conf_command Groups X25519MLKEM768:X25519;\n", encoding="utf-8")
    findings, status = configscan.scan(tmp_path)
    assert status.finding_count == len(findings) == 8
    assets, _warnings = assemble(findings, tmp_path)
    by_place = {(asset.occurrences[0].path, asset.canonical): asset for asset in assets}
    assert by_place[("openssl.cnf", "ECDH")].curve == "secp224r1"
    assert by_place[("openssl.cnf", "DH")].parameter_set == "2048"
    assert by_place[("nginx.conf", "TLS 1.1")].asset_type == "protocol"
    assert by_place[("ready.conf", "X25519MLKEM768")].classification == "pqc-ready"
    assert by_place[("ready.conf", "X25519")].hybrid_offered
    assert not by_place[("httpd.conf", "X25519")].hybrid_offered
    text = build_suggestions(tmp_path, [])
    assert "Curves = X25519MLKEM768:ffdhe2048:P-224" in text
    assert "ssl_conf_command Groups X25519MLKEM768:secp384r1;" in text
    assert "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519" in text
    # HAProxy's handling of a hybrid name was not checked, so there is a sentence and no rewrite.
    section = text.split("## haproxy.cfg:1", 1)[1].split("##", 1)[0]
    assert "no rewrite is drafted" in section and "```" not in section
    assert "ready.conf" not in text
