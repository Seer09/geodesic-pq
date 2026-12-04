# ACVP ML-KEM vector files

Verbatim copies of NIST's published ACVP-Server generation/validation files
(`gen-val/json-files`), fetched from the `usnistgov/ACVP-Server` repository
(branch `master`) and never edited:

| file | source directory | bytes | SHA-256 |
|---|---|---|---|
| `keygen_prompt.json` | `ML-KEM-keyGen-FIPS203` | 16 066 | `41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec` |
| `keygen_expected.json` | `ML-KEM-keyGen-FIPS203` | 544 032 | `f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f` |
| `encapdecap_prompt.json` | `ML-KEM-encapDecap-FIPS203` | 624 189 | `ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d` |
| `encapdecap_expected.json` | `ML-KEM-encapDecap-FIPS203` | 190 940 | `47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122` |

The `encapDecap` pair is marked `isSample: true` by NIST; it is the sample
pair published at that path. The files cover ML-KEM-512/768/1024. This
project implements ML-KEM-768 only: the harness runs every ML-KEM-768 test
(25 keyGen, 25 encapsulation, 10 decapsulation, 10 encapsulation-key check,
10 decapsulation-key check) and counts the other parameter sets as skipped.

Reproduce the digests with:

```powershell
Get-FileHash tests/vectors/acvp/*.json -Algorithm SHA256
```

These files are test inputs only; no library code depends on them at run
time.