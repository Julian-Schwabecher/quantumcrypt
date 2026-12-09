# Limitations

The inventory is the set of call sites, configuration lines, dependency names, and TLS facts the detectors actually see. It is not a proof that a repository is free of RSA.

- AES-128 and AES-256 are recognized when the call shows the size (`os.urandom(16)`, `os.urandom(32)`, or Java `KeyGenerator.init(128)`). Both stay off the ticket list. IR 8547 keeps AES-128 in Category 1. `algorithms.AES(key)` with a variable key is recorded as unspecified AES and does not fail CI.
- Go coverage includes `rsa.SignPKCS1v15`, `rsa.SignPSS`, `ecdsa.Sign`, and `crypto/mldsa`. Java coverage includes Auth0 `Algorithm.RSA256` and `new RSAAlgorithm`. C# coverage includes `RSASignaturePadding` and `MLDsa.ImportMLDsaPrivateSeed`. A wrapper that hides those calls behind another name is still invisible.
- SHA-256 and HMAC-SHA-256 are not hunted. Flagging every hash would bury the migration list. They are classified when a detector emits them.
- cdxgen 13.9.0 is strongest on JavaScript and TypeScript source, Java keystores, and .NET algorithms it can map to an OID. It is invoked with `--include-crypto --spec-version 1.6 --no-install-deps --lifecycle pre-build`. Without an install, dependency versions come from the manifest only. The `cbom` alias is not used, because it forces CycloneDX 1.7, evidence, deep search, and formulation.
- cdxgen's `primitive` field is not trusted. Classification uses the algorithm name and OID.
- Community Semgrep crypto rules are not the oracle. The December 2026 pack treats RSA-3072 and P-384 as acceptable. IR 8547 does not.
- sonar-cryptography 1.7.0 needs a SonarQube server, and cbomkit 2.3.0 is a service. Both stay off. `PQCSCAN_CBOMKIT=theia` is the only optional hook, and it scans certificates and keys on disk, not source.
- sslyze 7.0.1 is optional and AGPL-3.0. `pqcscan tls` talks to the named host. It does not upload source. A default scan runs certificate info, TLS version probes, and supported groups. It does not run Heartbleed or ROBOT.
- Binary analysis, HSM inventory, cloud KMS, and SSH are extension points in `src/pqcscan/extensions.py`. They are not called.
- Suggestions are drafts. Each one says "suggested, verify before merging." Nothing is applied to the tree.
- An explain pass exists only when `--explain`, `PQCSCAN_LLM=1`, and `PQCSCAN_LLM_URL` are all set. The body is the finding metadata and a short snippet. The reply cannot change the class.
