# ML-DSA Timing-Leakage Testing

Timing-leakage tests for the portable ML-DSA implementation use [dudect](https://github.com/oreparaz/dudect).

## 1. Download and build dudect

From the directory containing the `ml-dsa` repository, run:

```sh
cd ml-dsa/portable/tests
git clone https://github.com/oreparaz/dudect.git
cd dudect
make
```

## 2. Copy the ML-DSA test suite

From the `ml-dsa/portable/tests/dudect` directory, copy the `dudect_test` directory into the dudect repository:

```sh
cp -r ../dudect_test .
```

The resulting directory layout is:

```text
ml-dsa/portable/tests/
├── dudect_test/                  # Original ML-DSA test suite
└── dudect/
    └── dudect_test/              # Copy used for testing
        └── ...                   # Individual test modules
```

## 3. Build and run the tests

Navigate to the copied test suite:

```sh
cd dudect_test
```

Each test module is located in its own subdirectory. Enter the directory of the module you want to test and build it using one of the following compilers.

### GCC (default)

```sh
make
```

### Clang

```sh
make CC=clang
```

Run the executable produced by the module's Makefile from the same directory. Repeat these steps for each test module and compiler.

Use a clean build when switching between GCC and Clang to ensure that previously compiled object files or executables are not reused.

## 4. Interpret the results

Dudect uses statistical timing measurements to detect evidence of timing leakage. The absence of detected leakage under the tested conditions does not constitute a formal proof of constant-time execution.
