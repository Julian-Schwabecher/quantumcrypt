<img src="assets/icon.svg" width="64" height="64" alt="">

# PQC Scan

An offline inventory of quantum-vulnerable cryptography for the engineer who has to file the tickets.

The first screen is five findings, written as issue titles. Each title names the service, the algorithm, the file, whether the data still has to stay confidential after the end of 2031, and the NIST status on the same line as the Canadian date. Test keys, `vectors/`, `tests/`, `testdata/`, and `fixtures/` are counted and left off that list. AES, SHA-256, and HMAC stay off it too. SHA-1, MD5, and 3DES are a separate count. They do not fail the pull request.

This is an inventory from a rule table. It is not a result under NIST IR 8547, FIPS 203, FIPS 204, FIPS 205, CCCS ITSM.40.001, or ITSP.40.111. A person still fills in the system owner, how long the data stays confidential, and whether completion means disabling the algorithm, isolating the system, or tunnelling it.

## First afternoon

```bash
python -m venv .venv && .venv/bin/pip install -e ".[scan]"
# cdxgen is optional and reads the tree offline:
# npm install -g @cdxgen/cdxgen@13.9.0
pqcscan scan .
```

The command writes `pqcscan-out/report.html`, `report.md`, `report.sarif`, and `cbom.json`. When the tree has no baseline yet, nothing fails. Read the five tickets, then record the ones you are keeping:

```bash
pqcscan baseline write . --reason "owned by payments, reviewed 2026-12"
```

Commit `.pqcscan-baseline.json`. After that, CI fails only when a quantum-vulnerable use is missing from that file. A line you want hidden needs a reason, on the previous line:

```python
# pqcscan: ignore-next-line reason="test key, not shipped"
rsa.generate_private_key(public_exponent=65537, key_size=2048)
```

## What a ticket is

RSA, DSA, ECDSA, Ed25519, ECDH, X25519, and finite-field Diffie-Hellman are quantum-vulnerable at every approved size. NIST IR 8547 (final, 27 October 2026) deprecates them after 2030 and disallows them after 2035. CCCS ITSM.40.001 asks federal systems to finish the high-priority set by the end of 2031 and the rest by the end of 2035. Finish means disabled, isolated, or tunnelled. Supporting ML-KEM on a listener is not that finish. ITSP.40.111 still has a size step (RSA and finite-field Diffie-Hellman at 3072 bits, drop P-224 by the end of 2030) on a different schedule. The scan does not treat a 3072-bit key as safe.

"Confidentiality past end of 2031" is `yes` only for key agreement on a public TLS listener. A path that looks like a backup is `question`. Everything else stays `unknown` until someone writes the lifetime down. Signatures are listed as token or certificate work. They are not treated as harvest-now-decrypt-later.

## What the scan will not invent

A suggestion is labeled `suggested, verify before merging`. The only code block is an OpenSSL 3.5 `Groups` line. It applies to TLS 1.3, it keeps the current group so older peers still connect, it does not change the certificate, and it is not a FIPS 140 validation. Confirm the negotiated group with `pqcscan tls <host>` (the `tls` extra, sslyze 7, `--supported_groups`). An nginx `ssl_ecdh_curve` line is described and left in place.

A config that says:

```
Groups = X25519:prime256v1
```

gets this draft:

```
Groups = X25519MLKEM768:X25519:prime256v1
```

A JWT literal such as `RS256` gets one sentence: read the signing algorithm from configuration. The draft does not contain a sign call or a post-quantum name.

## On a pull request

```yaml
permissions:
  actions: read
  contents: read
  pull-requests: write
  security-events: write

jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Julian-Schwabecher/quantumcrypt@v0.1.0
        with:
          baseline: .pqcscan-baseline.json
          fail-on: new-quantum-vulnerable
```

The job writes `report.html` as the `pqcscan-report` artifact and replaces one pull-request comment with the same five tickets. SARIF upload is best-effort: a repository without code scanning still keeps the HTML file. The job fails when the scanner crashes, and when a quantum-vulnerable use is missing from `.pqcscan-baseline.json`. A missing baseline does not fail. Test trees do not fail the job. A green run means this diff added no quantum-vulnerable use. It does not mean the migration is finished.

A sample of that report, from a scan of PyJWT, is in [examples/pyjwt/report.html](examples/pyjwt/report.html).

## Limits

Source and config only. No binaries, HSMs, cloud KMS, or SSH. Those extension points exist and raise until a later release. Semgrep sees the call sites in the bundled rules. cdxgen inventories certificates and libraries. A wrapper that hides `RSA.Create` behind another name is invisible. Rules and the sources they follow are in `docs/rules.md`. What the corpus gets wrong is in `docs/limitations.md`.
