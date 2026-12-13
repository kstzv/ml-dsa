# ML-DSA Signature Generation — Known Answer Tests (KATs)

## Overview

These tests are designed to verify the correctness of the ML-DSA signature generation implementation against the test vectors published by the National Institute of Standards and Technology (NIST) for FIPS 204.

The ML-DSA parameter sets are:

- ML-DSA-44
- ML-DSA-65
- ML-DSA-87

The generated digital signatures are compared byte-for-byte against the corresponding expected signatures provided by NIST.

## Test Vector Source

The original JSON test vectors were obtained from the official NIST Automated Cryptographic Validation Protocol (ACVP) Server repository.

- **Organization:** National Institute of Standards and Technology (NIST)
- **Repository:** [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server)
- **Dataset:** [ML-DSA-sigGen-FIPS204-tr1](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-sigGen-FIPS204-tr1)
- **Retrieval date:** December 13, 2026
- **Standard:** [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)

## Attribution

The original test vectors were provided by NIST.

These tests are intended for functional correctness testing and do not constitute official NIST validation or certification.
