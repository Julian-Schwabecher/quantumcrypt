# PQC Scan 0.1.0

Project `pyjwt`.

This is an inventory from a rule table. It is not a result under NIST IR 8547, FIPS 203, FIPS 204, FIPS 205, CCCS ITSM.40.001, or ITSP.40.111.

## Counts

- new quantum-vulnerable: 4
- already in the baseline: 0
- confidentiality past end of 2031: 0
- omitted from tickets: 6
- classical defects off the ticket list: 0

## Tickets

- jwt: RSA signature at jwt/algorithms.py:683 (token signing, new, confidentiality past end of 2031: unknown). NIST: deprecated after 2030, disallowed after 2035, any approved size. Parameter set not visible. ITSP.40.111's end-of-2030 RSA floor is 3072 bits, and this scan cannot check it. The quantum class does not change with size. Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.
- jwt: ECDSA signature at jwt/algorithms.py:766 (token signing, new, confidentiality past end of 2031: unknown). NIST: deprecated after 2030, disallowed after 2035, any approved size. Parameter set not visible. ITSP.40.111 drops P-224 and binary curves by the end of 2030. The quantum class does not change with the curve. Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.
- pyjwt: RSA pke at RSA (name only, no source line, new, confidentiality past end of 2031: unknown). NIST: deprecated after 2030, disallowed after 2035, any approved size. Parameter set not visible. ITSP.40.111's end-of-2030 RSA floor is 3072 bits, and this scan cannot check it. The quantum class does not change with size. This algorithm name has no source line. Confirm where it is used before scheduling a change.
- pyjwt: RSA signature at SHA256-RSA (name only, no source line, new, confidentiality past end of 2031: unknown). NIST: deprecated after 2030, disallowed after 2035, any approved size. Parameter set not visible. ITSP.40.111's end-of-2030 RSA floor is 3072 bits, and this scan cannot check it. The quantum class does not change with size. This algorithm name has no source line. Confirm where it is used before scheduling a change.

Next: `pqcscan baseline write <path> --reason "why these stay for now"` and commit `.pqcscan-baseline.json`. CI fails only on findings that file does not name.

## Fixtures omitted from tickets

- tests/keys/testkey_ed25519.pem EdDSA: test tree, kept out of the ticket list
- tests/keys/testkey_ed25519.pub.pem EdDSA: test tree, kept out of the ticket list
- tests/keys/testkey2_rsa.pub.pem RSA: test tree, kept out of the ticket list
- tests/keys/testkey_rsa.cer RSA: test tree, kept out of the ticket list

## Where the work sits

### jwt

- `jwt/algorithms.py:766` ECDSA (signature). Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.
- `jwt/algorithms.py:683` RSA (signature). Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.

### pyjwt

- `RSA` RSA (pke). This algorithm name has no source line. Confirm where it is used before scheduling a change.
- `SHA256-RSA` RSA (signature). This algorithm name has no source line. Confirm where it is used before scheduling a change.

## Detectors

- **semgrep** (ok, 6): local rules, metrics off, exit 0
- **cdxgen** (ok, 8): include-crypto, spec 1.6, no dependency install, no formulation
- **config** (ok, 0): nginx ssl_ecdh_curve and OpenSSL Groups, local files only
- **cbomkit** (disabled, 0): Off by default. sonar-cryptography 1.7.0 needs SonarQube; cbomkit 2.3.0 is a service. Set PQCSCAN_CBOMKIT=theia to scan certificates on disk with cbomkit-theia.

Classification follows `docs/rules.md`. Detection did not use a model.
