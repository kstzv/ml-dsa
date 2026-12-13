# ML-DSA Signature Verification — Known Answer Tests (KATs)

## Overview

These tests are designed to verify the correctness of the ML-DSA signature verification implementation against the test vectors published by the National Institute of Standards and Technology (NIST) for FIPS 204.

The ML-DSA parameter sets are:

- ML-DSA-44
- ML-DSA-65
- ML-DSA-87

The verification results are compared against the corresponding expected results provided by NIST. The tests are intended to ensure that valid signatures are correctly accepted and invalid signatures are correctly rejected.

## Test Vector Source

The original JSON test vectors were obtained from the official NIST Automated Cryptographic Validation Protocol (ACVP) Server repository.

- **Organization:** National Institute of Standards and Technology (NIST)
- **Repository:** [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server)
- **Dataset:** [ML-DSA-sigVer-FIPS204](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-sigVer-FIPS204)
- **Retrieval date:** December 13, 2026
- **Standard:** [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)

## Attribution

The original test vectors were provided by NIST.

These tests are intended for functional correctness testing and do not constitute official NIST validation or certification.
