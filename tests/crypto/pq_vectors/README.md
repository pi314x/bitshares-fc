# NIST ACVP test vectors for fc::pq

These files hold a small subset of the official NIST Automated Cryptographic Validation
Protocol (ACVP) test vectors. They cover only the parameter sets and interfaces BitShares
uses:

| File | Standard | Contents |
|---|---|---|
| `ml_dsa.txt` | FIPS 204 | ML-DSA-65 / 87: keyGen, sigGen (deterministic and hedged), sigVer; pure interface with context |
| `slh_dsa.txt` | FIPS 205 | SLH-DSA SHA2-128s / 128f / 192s, SHAKE-256s: keyGen, sigGen, sigVer; pure interface |
| `ml_kem.txt` | FIPS 203 | ML-KEM-1024: keyGen, encapsulation, decapsulation (incl. implicit rejection), key checks |

- Source: <https://github.com/usnistgov/ACVP-Server>, directory `gen-val/json-files`,
  commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (`internalProjection.json` files).
- Regenerate with `python3 extract_acvp.py <ACVP-Server>/gen-val/json-files .`.
- Format: records separated by `---`; one `key: hex` pair per line; `result: 1|0` is the
  expected verification result. A missing `rnd` means the deterministic variant.

The tests in `../pq_tests.cpp` check every vector against the vendored implementation and,
for verification, also against OpenSSL. Both must give the expected result.
