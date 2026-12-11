# ML-DSA userspace API smoke test

Copy the following files **into a single directory**:

- `test_api_userspace.c` and `Makefile` from this test directory;
- all `.c` and `.h` files from `portable/src/`;
- `ml_dsa_userspace_port.c` and `ml_dsa_userspace_port.h` from the userspace port.

## Build and run on Linux

```sh
gcc -std=c11 -O3 -DUSERSPACE -I. \
    test_api_userspace.c ml_dsa.c ml_dsa_create_keys.c \
    ml_dsa_get_verify_mem.c ml_dsa_matrix.c ml_dsa_sign_core.c \
    ml_dsa_sign_verify_common.c ml_dsa_verify_core.c \
    ml_dsa_userspace_port.c shake.c keccak_1600.c -o test_api
```

```sh
./test_api
```

## Test coverage

The test exercises all **9 public API functions** for ML-DSA-44, ML-DSA-65, and ML-DSA-87, including:

- key context creation and destruction;
- public and secret key export;
- secret key import;
- signature generation and verification;
- invalid signature rejection;
- verification pools with fixed and variable public keys.

## Expected results

- **Success:** messages prefixed with `[OK]` and a zero exit code.
- **Failure:** a message prefixed with `[FAIL]` and a non-zero exit code.

This is a quick functional smoke test, not a known-answer test (KAT), a constant-time test (dudect), or a stress test.
