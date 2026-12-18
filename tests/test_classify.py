"""The rule table: names, classes, parameter sets, and the OIDs that go into the CBOM."""

from __future__ import annotations

from pqcscan.classify import classify


def test_rsa_oaep_256_is_rsa_and_not_a_curve():
    # "RSA-OAEP-256" contains "p256". The JWE name must not become ECDH.
    verdict = classify("RSA-OAEP-256")
    assert verdict.canonical == "RSA"
    assert verdict.primitive == "pke"
    assert verdict.oid == "1.2.840.113549.1.1.7"


def test_rsa_names_say_whether_they_sign_or_encrypt():
    assert classify("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").primitive == "pke"
    assert classify("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").mode == ""
    assert classify("RSA/ECB/PKCS1Padding").primitive == "pke"
    assert classify("RSASSA-PSS").primitive == "signature"
    assert classify("RSASSA-PKCS1-v1_5").primitive == "signature"
    assert classify("RsaSha256").primitive == "signature"
    assert classify("RSA", primitive_hint="signature").primitive == "signature"
    # A signature hint does not turn OAEP into a signature.
    assert classify("RSA-OAEP", primitive_hint="signature").primitive == "pke"


def test_signature_oids_follow_the_hash_in_the_name():
    assert classify("SHA384withRSA").oid == "1.2.840.113549.1.1.12"
    assert classify("PS384").oid == "1.2.840.113549.1.1.10"
    assert classify("RS512").oid == "1.2.840.113549.1.1.13"
    assert classify("SHA256withECDSA").oid == "1.2.840.10045.4.3.2"
    assert classify("ES384").oid == "1.2.840.10045.4.3.3"
    # No hash in the name means no ecdsa-with-SHA2 OID is claimed.
    assert classify("ECDSA").oid is None
    assert classify("ecdsa-sha2-nistp256").oid is None


def test_edwards_and_montgomery_names_are_not_guessed():
    bare = classify("EdDSA")
    assert bare.canonical == "EdDSA"
    assert bare.parameter_set == "" and bare.oid is None and bare.curve == ""
    assert classify("Ed448").parameter_set == "Ed448"
    assert classify("Ed448").oid == "1.3.101.113"
    x448 = classify("X448")
    assert x448.canonical == "X448"
    assert x448.oid == "1.3.101.111"
    curve = classify("Curve25519")
    assert curve.canonical == "X25519"
    assert curve.classification == "quantum-vulnerable"


def test_curves_the_canadian_guidance_drops_keep_their_name():
    assert classify("P-224").curve == "secp224r1"
    assert classify("secp224r1").parameter_set == "secp224r1"
    assert classify("sect283k1").curve == "sect283k1"
    assert classify("sect283k1").classification == "quantum-vulnerable"
    assert classify("prime192v1").curve == "secp192r1"
    assert classify("ES256K").curve == "secp256k1"
    assert classify("CurveP256").curve == "secp256r1"
    # An explicit curve from a detector is normalized the same way.
    assert classify("EC", curve="SECP384R1").curve == "secp384r1"
    assert classify("ECDSA", curve="nistP256").curve == "secp256r1"


def test_hash_names_carry_the_right_family_and_oid():
    sha3 = classify("SHA3-256")
    assert sha3.canonical == "SHA3-256"
    assert sha3.oid == "2.16.840.1.101.3.4.2.8"
    assert sha3.parameter_set == "256"
    assert classify("SHA-384").canonical == "SHA-384"
    assert classify("SHA-384").oid == "2.16.840.1.101.3.4.2.2"
    assert classify("SHAKE128").oid == "2.16.840.1.101.3.4.2.11"
    assert classify("SHA-512/256").classification == "acceptable"
    for name in ("SHA-224", "SHA-512/224", "SHA3-224"):
        assert classify(name).classification == "weakened", name
        assert classify(name).canonical == "SHA-224", name
    assert classify("SHA").canonical == "SHA-1"
    assert classify("MD4").oid == "1.2.840.113549.2.4"
    assert classify("HMAC-MD5").primitive == "mac"
    assert classify("HmacSHA1").primitive == "mac"


def test_legacy_cipher_names():
    assert classify("DES").canonical == "DES"
    assert classify("DES").oid is None
    assert classify("DES/CBC/PKCS5Padding").canonical == "DES"
    assert classify("DES/CBC/PKCS5Padding").mode == "cbc"
    assert classify("DESede/CBC/PKCS5Padding").canonical == "3DES"
    assert classify("ARCFOUR").canonical == "RC4"
    rc2 = classify("RC2")
    assert rc2.canonical == "RC2" and rc2.primitive == "block-cipher"


def test_tls_version_spellings():
    for name in ("TLS 1.2", "TLSv1.2", "tlsv1.2"):
        assert classify(name).canonical == "TLS 1.2", name
        assert classify(name).classification == "acceptable", name
    for name, label in (
        ("TLSv1", "TLS 1.0"),
        ("TLSv1.1", "TLS 1.1"),
        ("TLSv1_1", "TLS 1.1"),
        ("PROTOCOL_TLSv1", "TLS 1.0"),
        ("VersionTLS10", "TLS 1.0"),
        ("SSLv3", "SSL 3.0"),
        ("VersionSSL30", "SSL 3.0"),
    ):
        verdict = classify(name)
        assert verdict.canonical == label, name
        assert verdict.classification == "weakened", name
    assert classify("SSL 3.0").parameter_set == "3.0"


def test_hybrids_and_post_quantum_names():
    assert classify("X25519Kyber768Draft00").canonical == "X25519Kyber768"
    assert classify("SecP384r1MLKEM1024").classification == "pqc-ready"
    assert classify("MlKem768").canonical == "ML-KEM-768"
    assert classify("MlDsa65").oid == "2.16.840.1.101.3.4.3.18"
    assert classify("Dilithium3").classification == "pqc-ready"
    assert classify("ECIES").canonical == "ECDH"
