# PQC Scan 0.2.0

Project `pyjwt`.

This is an inventory from a rule table. It is not a result under NIST IR 8547, FIPS 203, FIPS 204, FIPS 205, CCCS ITSM.40.001, or ITSP.40.111.

## Counts

- new quantum-vulnerable: 3
- already in the baseline: 0
- confidentiality past end of 2031: 0 (comparison with ITSM.40.001 high-priority completion for federal systems, not a due date)
- omitted from tickets: 15 (15 in test trees, 0 symmetric, PQC-ready, or unspecified)
- classical defects off the ticket list: 0

## Tickets

1. **jwt: EdDSA at jwt/algorithms.py:1114 · token signing**
   - Confidentiality past end of 2031: not applicable, a signature is not a harvest-now-decrypt-later exposure.
   - NIST: deprecated after 2030, disallowed after 2035, any approved size.
   - Parameter set Ed25519.
   - ITSP.40.111 still recommends Edwards25519, Edwards448, X25519, and X448, and phases out use without a post-quantum scheme by the end of 2035.
   - Next: Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.
2. **jwt: RSA at jwt/algorithms.py:683 (+3 more) · token signing**
   - Places: jwt/algorithms.py:683, jwt/algorithms.py:688, jwt/algorithms.py:921, jwt/algorithms.py:934
   - Confidentiality past end of 2031: not applicable, a signature is not a harvest-now-decrypt-later exposure.
   - NIST: deprecated after 2030, disallowed after 2035, any approved size.
   - Parameter set not visible.
   - ITSP.40.111's end-of-2030 RSA floor is 3072 bits, and this scan cannot check it.
   - The quantum class does not change with size.
   - Next: Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.
3. **jwt: ECDSA at jwt/algorithms.py:766 (+1 more) · token signing**
   - Places: jwt/algorithms.py:766, jwt/algorithms.py:782
   - Confidentiality past end of 2031: not applicable, a signature is not a harvest-now-decrypt-later exposure.
   - NIST: deprecated after 2030, disallowed after 2035, any approved size.
   - Parameter set not visible.
   - ITSP.40.111 drops P-224 and binary curves by the end of 2030.
   - The quantum class does not change with the curve.
   - Next: Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.

Next: `pqcscan baseline write <path> --reason "why these stay for now"` and commit `.pqcscan-baseline.json`. CI fails only on findings that file does not name.

## Fixtures omitted from tickets

- tests/test_algorithms.py:1687 ECDSA: test tree, kept out of the ticket list
- tests/test_api_jws.py:229 ECDSA: test tree, kept out of the ticket list
- tests/test_api_jwt.py:440 ECDSA: test tree, kept out of the ticket list
- tests/keys/testkey_rsa.cer:1 RSA: test tree, kept out of the ticket list
- tests/test_api_jws.py:468 RSA: test tree, kept out of the ticket list
- tests/test_api_jwt.py:516 RSA: test tree, kept out of the ticket list
- tests/test_jwks_client.py:311 RSA: test tree, kept out of the ticket list
- tests/keys/testkey_ec_ssh.pub:1 ECDSA: test tree, kept out of the ticket list
- tests/keys/testkey_ed25519.pub:1 EdDSA: test tree, kept out of the ticket list
- tests/keys/testkey_rsa.pub:1 RSA: test tree, kept out of the ticket list
- tests/keys/testkey_ec.pub:1 ECDH: test tree, kept out of the ticket list
- tests/keys/testkey_ed25519.pem:1 EdDSA: test tree, kept out of the ticket list
- tests/keys/testkey_ed25519.pub.pem:1 EdDSA: test tree, kept out of the ticket list
- tests/keys/testkey2_rsa.pub.pem:1 RSA: test tree, kept out of the ticket list
- tests/keys/testkey_pkcs1.pub.pem:1 RSA: test tree, kept out of the ticket list

## Where the work sits

### jwt

- `jwt/algorithms.py:766` ECDSA (signature). Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.
- `jwt/algorithms.py:1114` EdDSA (signature). Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.
- `jwt/algorithms.py:683` RSA (signature). Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.

## Coverage

- Read: Python 26; 9 key or certificate file(s).

## Detectors

- **semgrep** (ok, 22): local rules, metrics off, 26 file(s) read
- **cdxgen** (skipped, 0): Optional and not on PATH. npm install -g @cdxgen/cdxgen@13.9.0 adds library names and Java keystores.
- **config** (ok, 0): OpenSSL, nginx, Apache, and HAProxy group and protocol lines, local files only; 0 file(s) read
- **keys** (ok, 10): PEM, DER, and OpenSSH key and certificate files, local files only; 9 file(s) read
- **cbomkit** (disabled, 0): Off by default. sonar-cryptography 1.7.0 needs SonarQube; cbomkit 2.3.0 is a service. Set PQCSCAN_CBOMKIT=theia to scan certificates on disk with cbomkit-theia.

Classification follows `docs/rules.md`. Detection did not use a model.
