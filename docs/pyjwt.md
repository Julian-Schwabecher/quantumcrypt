# A scan of PyJWT

Source and configuration only. This scan does not see an HSM, a cloud KMS, an SSH host, or calls in C or C++. A wrapper that hides `RSA.generate_private_key` behind another name is invisible. The result is an inventory from a rule table. It is not a result under NIST IR 8547, FIPS 203, FIPS 204, FIPS 205, CCCS ITSM.40.001, or ITSP.40.111. A green run means this diff added no quantum-vulnerable use. It does not mean the migration is finished.

The tree is [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt) at `0d231bf`. cdxgen was not installed, so library names and Java keystores were not read. Semgrep and the key-file reader were.

## Counts

- new quantum-vulnerable: 3
- already in the baseline: 0
- confidentiality past end of 2031: 0 (comparison with ITSM.40.001 high-priority completion for federal systems, not a due date)
- omitted from tickets: 15, all of them in test trees
- classical defects off the ticket list: 0

## Tickets

1. **jwt: EdDSA at jwt/algorithms.py:1114 · token signing.** Ed25519. Confidentiality past the end of 2031 is not applicable: a signature is not a harvest-now-decrypt-later exposure. NIST: deprecated after 2030, disallowed after 2035, any approved size. Next: read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet.
2. **jwt: RSA at jwt/algorithms.py:683, and three more places in the same file · token signing.** The size was not on the call. The quantum class does not change with size. Same next step as the EdDSA ticket.
3. **jwt: ECDSA at jwt/algorithms.py:766 and jwt/algorithms.py:782 · token signing.** The curve was not on the call. Same next step.

The HTML file is [examples/pyjwt/report.html](../examples/pyjwt/report.html). Test keys under `tests/keys/` were read and left off the ticket list.

## What a team does with this

Run `pqcscan scan` on one repository. Commit `.pqcscan-baseline.json` with a reason a reviewer can read. Then add the Action at `Julian-Schwabecher/quantumcrypt@v0.2.0`. A missing baseline does not fail the job. After the file is committed, the job fails only when a quantum-vulnerable use is missing from it.
