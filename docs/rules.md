# Classification rules

Detection decides that a call, configuration line, package, or TLS fact exists. This table decides what it means. The matcher in `src/pqcscan/classify.py` is the source of truth. A model is never asked whether something is quantum-vulnerable.

Two clocks sit behind the labels:

- NIST IR 8547 (final, October 2026) deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035, at every approved strength. That covers RSA signatures and RSA key establishment, DSA, ECDSA, EdDSA, finite-field Diffie-Hellman, and elliptic-curve Diffie-Hellman and MQV. See IR 8547 Tables 2 and 4, which point at FIPS 186-5, SP 800-56A, and SP 800-56B.
- Canadian Centre for Cyber Security ITSM.40.001 (effective 23 June 2025) asks departments to finish high-priority systems by the end of 2031 and the remaining non-classified systems by the end of 2035. Systems that protect confidentiality on a public network are high priority because of harvest-now-decrypt-later.

PQC-ready means the construction is ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), or a hybrid whose post-quantum half is one of those. IR 8547 treats a composite as approved when at least one input is an approved scheme. Kyber, Dilithium, and SPHINCS+ are recorded under the FIPS names.

Classical defects stay in a separate class. They show up in the report and in SARIF as warnings. They do not fail the pull-request gate. SHA-224 is in that class: IR 8547 lists it at 112-bit collision strength and points that set at SP 800-131A.

| Rule | Records as | Class | Primitive | Effort | What matches |
| --- | --- | --- | --- | --- | --- |
| hybrid-pqc | hybrid name, such as X25519MLKEM768 | pqc-ready | combiner | S | A name that contains both a post-quantum algorithm and a classical one |
| ml-kem | ML-KEM | pqc-ready | kem | M | ML-KEM and Kyber |
| ml-dsa | ML-DSA | pqc-ready | signature | M | ML-DSA and Dilithium |
| slh-dsa | SLH-DSA | pqc-ready | signature | L | SLH-DSA and SPHINCS+ |
| x25519 | X25519 | quantum-vulnerable | key-agree | L | X25519 and X448, when not part of a hybrid |
| eddsa | EdDSA | quantum-vulnerable | signature | M | Ed25519, Ed448, EdDSA |
| ecdsa | ECDSA | quantum-vulnerable | signature | M | ECDSA, JWT ES256, ES384, ES512 |
| ecdh | ECDH | quantum-vulnerable | key-agree | L | ECDH, ECMQV, ECIES, secp*, P-224, P-256, P-384, P-521, prime256v1, brainpool, binary curves, and a bare EC key-agreement name |
| rsa | RSA | quantum-vulnerable | pke or signature | M | RSA, RSA-PSS, JWT RS* and PS*. Size does not change the class |
| dh | DH | quantum-vulnerable | key-agree | L | Finite-field Diffie-Hellman and DHE |
| dsa | DSA | quantum-vulnerable | signature | M | DSA. Checked after ECDSA and ML-DSA |
| triple-des | 3DES | weakened | block-cipher | S | DES, 3DES, DESede |
| rc4 | RC4 | weakened | stream-cipher | S | RC4 and RC2 |
| md5 | MD5 | weakened | hash | S | MD5, MD4, and MD2 |
| sha-1 | SHA-1 | weakened | hash or mac | S | SHA-1, including HMAC-SHA-1 |
| sha-224 | SHA-224 | weakened | hash | S | SHA-224, SHA-512/224, and SHA3-224 |
| aes-128 | AES-128 | acceptable | block-cipher or ae | S | AES-128, including AES-128-GCM |
| aes-256 | AES-256 | acceptable | block-cipher or ae | S | AES-192 and AES-256 |
| aes-unspecified | AES | unspecified | block-cipher | S | AES whose size was not visible |
| sha-2 | SHA-2 | acceptable | hash | S | SHA-256, SHA-384, SHA-512, SHA-3, SHAKE |
| hmac-sha2 | HMAC-SHA-256 | acceptable | mac | S | HMAC-SHA-256/384/512 and JWT HS256, HS384, HS512 |
| chacha20 | ChaCha20 | acceptable | stream-cipher | S | ChaCha20 and Salsa20 |
| tls-legacy | TLS | weakened | other | S | SSL, TLS 1.0, TLS 1.1 |
| tls-modern | TLS | acceptable | other | S | TLS 1.2 and TLS 1.3. The version alone is not PQC-ready |

## Sources

- hybrid-pqc. NIST IR 8547, composite key establishment. Approved when at least one input is an approved post-quantum scheme. The hybrid names this scanner recognizes from sslyze 7 are X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, and curveSM2MLKEM768.
- ml-kem. FIPS 203. Parameter-set OIDs used when the name carries 512, 768, or 1024: `2.16.840.1.101.3.4.4.1`, `2.16.840.1.101.3.4.4.2`, `2.16.840.1.101.3.4.4.3`.
- ml-dsa. FIPS 204. OIDs for ML-DSA-44, ML-DSA-65, and ML-DSA-87: `2.16.840.1.101.3.4.3.17`, `2.16.840.1.101.3.4.3.18`, `2.16.840.1.101.3.4.3.19`.
- slh-dsa. FIPS 205. The scanner does not guess a parameter-set OID when the name does not carry one.
- x25519, eddsa, ecdsa, ecdh, rsa, dh, dsa. NIST IR 8547 Tables 2 and 4. Deprecated after 2030, disallowed after 2035, at every approved strength. Ed25519 is EdDSA (FIPS 186-5 / RFC 8032). X25519 is elliptic-curve Diffie-Hellman. A 3072-bit RSA key and a P-384 certificate are still quantum-vulnerable.
- triple-des, rc4, md5, sha-1. NIST SP 800-131A classical disallowances. They are not IR 8547 public-key findings. MD5 also covers MD4 and MD2.
- sha-224. NIST IR 8547 lists SHA-224 and SHA-512/224 at 112-bit collision strength and points the 112-bit set at SP 800-131A. SHA3-224 is recorded here too. Classical defect, not an IR 8547 public-key finding.
- aes-128. IR 8547 Table 1 keeps AES-128 in Category 1. It is omitted noise, on the same shelf as AES-256, and it does not fail the pull request.
- aes-256, sha-2, hmac-sha2, chacha20. Symmetric constructions IR 8547 does not deprecate. HMAC-SHA-256 stays a MAC even if an upstream tool calls it a signature.
- aes-unspecified. The size was not on the finding. It is inventoried and it does not fail CI.
- tls-legacy, tls-modern. The protocol version is its own asset. The quantum finding for a listener is the key-exchange group and the certificate.

## Hints the matcher will not trust

Detector output is a hint. It is kept only when it agrees with the family.

- ECDH labeled `kdf` is recorded as `key-agree`. This is the JavaScript CBOM bug in cdxgen 13.9.0 ([cdxgen#4917](https://github.com/cdxgen/cdxgen/issues/4917)).
- HMAC-SHA-256 labeled `signature` is recorded as `mac`.
- RSA stays `pke` unless the name or the hint says signature (JWT `RS256`, `SHA256withRSA`, a signature API).

## What the pull request fails on

Only `quantum-vulnerable` findings that are not suppressed and not already in `.pqcscan-baseline.json`. Weakened, acceptable, unspecified, and PQC-ready findings are reported. A missing baseline does not fail the job. An ignore comment without a reason does not suppress the line.

## Risk and effort

The score is fixed. Quantum-vulnerable starts at 50, weakened at 20. TLS ingress adds 30, long-lived data adds 28, authentication or token signing adds 25, data at rest adds 20. A live host adds 15. Bands are critical at 90, high at 70, medium at 45, low at 20.

Effort is S, M, or L from the rule, then adjusted: a `.conf` or `.cnf` change is S, and a certificate on a live host is L. ITSM.40.001 is why TLS ingress and long-lived confidentiality sort above an internal signature.

RSA below 2048 bits and DH below 2048 bits keep the quantum-vulnerable class and gain a classical note. The short key is not "only a classical bug."
