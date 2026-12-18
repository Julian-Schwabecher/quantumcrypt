# Changelog

## 0.2.0

- Rules for Kotlin, Ruby, PHP, and Rust, and wider coverage for Python, Go, Java, C#, and JavaScript/TypeScript. Each bundled rule has a planted line in the labeled corpus.
- Local PEM, DER, and OpenSSH key and certificate files are inventoried. Apache, HAProxy, and `ssl_conf_command` join the nginx and OpenSSL config scan.
- Semgrep receives an explicit file list, so `tests/` is not dropped in silence and `# nosemgrep` cannot hide a line. Matched lines are read from disk.
- SHA-224, X448, brainpool, secp256k1, and JOSE `ES256` / `ES384` / `ES512` classify with the families they belong to. A baseline entry matches by id and records how many places were seen, so a second call in a listed file is new. A version 1 baseline still covers the whole file.
- SARIF fingerprints follow the line text, so an edit above a call does not close one alert and open another. The GitHub Action installs into its own virtualenv, can opt in to cdxgen, and writes the tickets into the job summary.
- `PQCSCAN_CBOMKIT=theia` calls cbomkit-theia 1.2 without the `keys` plugin that release removed.

## 0.1.0

First release. Semgrep rules for Python, Go, Java, C#, and JavaScript/TypeScript, an nginx and OpenSSL config scan, optional cdxgen and sslyze, and a pull-request gate that fails only on a quantum-vulnerable use missing from the baseline.
