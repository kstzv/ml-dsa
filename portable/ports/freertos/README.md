# Reference configuration

The ML-DSA FreeRTOS port and integration example target the following configuration:

- FreeRTOS demonstration project: `CORTEX_MPS2_QEMU_IAR_GCC`
- Target platform: Arm MPS2 AN385
- Processor: Arm Cortex-M3
- Architecture: Armv7-M
- FreeRTOS distribution: Official repository, obtained without pinning a specific release or revision
- Execution environment: QEMU system emulation
- Host operating system: Linux
- Toolchain: GNU Arm Embedded Toolchain (`arm-none-eabi-gcc`)
- Build system: GNU Make
- Emulator: `qemu-system-arm`

The reference application is designed to complete 1000 iterations for each supported parameter set:

- ML-DSA-44: 1000 iterations
- ML-DSA-65: 1000 iterations
- ML-DSA-87: 1000 iterations

Each of the 3000 iterations exercises all nine public API functions, including key generation, key export, key import, signing, verification, and destruction of signing and verification contexts.

**Validation status:** The test logic completed all 3000 iterations in a native host build using the supplied portable ML-DSA sources and a single-threaded shim for the FreeRTOS allocation and critical-section APIs. This is not a FreeRTOS or QEMU test. The target build and execution, actual heap and stack measurements, and compiler, emulator and FreeRTOS revisions remain to be validated and recorded.

The test application uses a deterministic entropy callback exclusively for reproducible testing. A cryptographically secure entropy source must be provided in production environments.

# Required software

- Git, including support for Git submodules
- GNU Make
- GNU Arm Embedded Toolchain providing `arm-none-eabi-gcc`
- QEMU with `qemu-system-arm`
- A POSIX-compatible host environment

No specific release of FreeRTOS, GCC or QEMU is required by the portable cryptographic core. Compatibility of the demonstration project and its dependencies must be validated for the selected revisions.

# Overview

This directory contains a FreeRTOS port and an integration example for the ML-DSA implementation. The cryptographic core is shared with the other supported environments, while the FreeRTOS-specific layer provides memory management, synchronization and entropy integration.

The primary purpose of this port is to demonstrate the portability of the common ML-DSA C implementation outside POSIX and Linux-kernel environments. FreeRTOS was selected as a representative operating system for embedded and memory-constrained targets. The port is intentionally kept thin so that platform-independent cryptographic code remains shared between all supported environments.

The port uses `pvPortMalloc()` and `vPortFree()` for dynamic allocation, volatile byte writes for explicit memory clearing, and FreeRTOS task critical sections for verification-pool slot acquisition and release. The critical sections cover only the slot flag, not the cryptographic operations. This example targets single-core FreeRTOS and calls the API from task context, not interrupt context. The port does not require C11 atomic operations or a separate atomic-selection macro.

FreeRTOS does not supply a universal cryptographically secure entropy source. The default `ml_dsa_entropy()` returns an error; applications must supply their own entropy callback for key generation and randomized (hedged) signing. Deterministic signing does not require an entropy callback. The demonstration's xorshift32 callback must never be used in production.

ML-DSA does not depend on MPS2-specific hardware. MPS2 AN385 is used only as the reference integration target. The Keccak state requires suitably aligned allocations; the port checks the heap alignment at compile time.

## API coverage

Every iteration performs the following operations:

1. Generate a new signing context with `ml_dsa_create_keys()`.
2. Export the public key with `ml_dsa_get_pk()` and the secret key with `ml_dsa_get_sk()`.
3. Destroy the original signing context with `ml_dsa_destroy_struct_keys()`.
4. Reconstruct the signing context with `ml_dsa_create_keys_object_from_imported_sk()`, alternating between the serialized secret key and the original 32-byte key-generation seed.
5. Re-export and compare both keys byte for byte against the originals.
6. Generate a signature using `ml_dsa_sign()` with the reconstructed context, then destroy that context.
7. Verify the signature using `ml_dsa_verify()` without a reusable pool.
8. Allocate a one-slot verification pool using `ml_dsa_alloc_verify_pool()`, alternating between fixed-public-key and variable-public-key modes. Reject a modified message, then successfully verify the original message using the same slot.
9. Destroy the verification pool with `destructor_verify_pool()` and release the remaining test buffers.

For each parameter set, 500 iterations use serialized-key import and 500 use seed import; 500 use deterministic signing and 500 use hedged signing; 500 use pure ML-DSA and 500 use HashML-DSA with SHAKE256; 500 use a fixed-public-key pool and 500 use a variable-public-key pool. All 1000 iterations also exercise standalone verification. Every iteration uses a new message, a new key pair, and a nonempty application context.

The test runs in a single FreeRTOS task and processes one parameter set at a time. It checks the functional API lifecycle and slot reuse following verification failure, not simultaneous task contention, allocation-failure recovery, all prehash algorithms, known-answer conformance, or constant-time behavior. It does not directly sign with the original generated context; signing is exercised with the reconstructed contexts.

# Stack and heap size

The test task is initially assigned 1024 `StackType_t` words (4096 bytes on Cortex-M3). This is a conservative starting configuration, not a measured minimum. Large keys, signatures and cryptographic workspaces are allocated on the FreeRTOS heap rather than on the task stack. Actual stack usage depends on the target architecture, compiler, optimization settings, diagnostic code and selected hash functions.

The test uses `heap_4.c`, which supports freeing allocated memory. Start with a 128 KiB FreeRTOS heap for the default streamed-matrix configuration. This is a suggested initial budget, not a measured requirement. For ML-DSA-87 the signing context alone includes 47 KiB of polynomial buffers (15 KiB for s1/s2, 8 KiB for t0, and 24 KiB for signing workspace); keys, signatures, other allocations, allocator overhead and FreeRTOS tasks require additional space.

The application destroys the original signing context before importing another, and destroys the imported context before allocating a verification pool. This avoids keeping multiple large cryptographic contexts alive simultaneously.

If `INCLUDE_uxTaskGetStackHighWaterMark` is enabled, the example prints the minimum unused task stack in bytes. It also prints the minimum ever free FreeRTOS heap in bytes. Both high-water statistics are cumulative since task or heap initialization, not independent measurements for each parameter set. Repeat measurements on the intended target and retain an appropriate safety margin. Check the linker script and available target RAM before increasing the configured heap.

# Building and running the QEMU example

## Obtaining FreeRTOS

The QEMU integration uses the `CORTEX_MPS2_QEMU_IAR_GCC` demonstration project from the official FreeRTOS distribution. This demo is only one example of integrating the ML-DSA FreeRTOS port; the portable cryptographic code does not depend on Arm MPS2 hardware or on a particular demo revision.

Clone the current FreeRTOS distribution without automatically downloading all its submodules:

```sh
git clone --depth 1 --no-recurse-submodules https://github.com/FreeRTOS/FreeRTOS.git
cd FreeRTOS
```

Initialize only the two submodules used by the QEMU demo: the FreeRTOS kernel and FreeRTOS-Plus-Trace (TraceRecorder).

```sh
git submodule update --init --depth 1 \
    FreeRTOS/Source \
    FreeRTOS-Plus/Source/FreeRTOS-Plus-Trace
```

These commands use the default branch and the matching submodule commits recorded by that checkout. No FreeRTOS release tag or manual `git checkout` is required. If the distribution has already been cloned, run only the submodule update command from the repository root.

The standalone `FreeRTOS-Kernel` repository does not contain this demonstration project. The version-unpinned procedure is not a guarantee that future FreeRTOS releases will preserve the demo's files, Makefile layout, TraceRecorder integration, or configuration. Record the actual revisions when validating the port.

## Adding the ML-DSA sources

From the FreeRTOS distribution root, navigate to the demonstration project:

```sh
cd FreeRTOS/Demo/CORTEX_MPS2_QEMU_IAR_GCC
mkdir -p ml_dsa
```

From your local ML-DSA repository, copy the following FreeRTOS-specific port files:

- `portable/ports/freertos/ml_dsa_freertos_port.c`
- `portable/ports/freertos/ml_dsa_freertos_port.h`

Additionally, copy all files from the `portable/src/` directory, which contains the shared platform-independent cryptographic implementation.

All these files must be placed in the newly created `ml_dsa/` directory within the FreeRTOS demonstration project:

```
FreeRTOS/Demo/CORTEX_MPS2_QEMU_IAR_GCC/ml_dsa/
```

The resulting directory must contain both the shared cryptographic sources and the FreeRTOS-specific port files.

The Linux userspace and Linux kernel port files must not be included in the FreeRTOS build.

## Configuring FreeRTOS

In the demonstration project's `FreeRTOSConfig.h`, set or adjust the existing definitions (do not introduce duplicate definitions):

```c
#define configTOTAL_HEAP_SIZE           ( ( size_t ) ( 128 * 1024 ) )
#define configSUPPORT_DYNAMIC_ALLOCATION 1
#define configCHECK_FOR_STACK_OVERFLOW   2
#define INCLUDE_uxTaskGetStackHighWaterMark 1
```

Also, keep in mind that the heap memory is not designed to accommodate full matrices; if you wish to test using options ML_DSA_FULL_MATRIX_BUFFER and/or ML_DSA_FULL_MATRIX_BUFFER_SIGN, 
You will need to calculate the required memory and increase the allocation accordingly configTOTAL_HEAP_SIZE.

Keep the demo's static task allocation and timer configuration. The example retains the original idle and timer task memory hooks. If the linker cannot fit the heap, examine the configured RAM region and reduce the heap or adjust the target configuration appropriately. If `configUSE_MALLOC_FAILED_HOOK` is enabled, allocation failure stops the example in the demo's fatal allocation hook.

## Configuring the Makefile

Modify the demonstration project's `build/gcc/Makefile`. Locate the existing CFLAGS definitions and add the following lines after them:

```makefile
# ML-DSA FreeRTOS port configuration
CFLAGS += -std=c11
CFLAGS += -DFREERTOS
CFLAGS += -DML_DSA_ATOMIC_FREERTOS
CFLAGS += -DML_DSA_FULL_MATRIX_BUFFER=0
CFLAGS += -DML_DSA_FULL_MATRIX_BUFFER_SIGN=0
```

The two matrix settings select the streamed-matrix configuration and limit memory consumption. They match the defaults in `ml_dsa_core_header.h`. Do not enable `USERSPACE`, `LINUX_KERNEL`, `TEST_IN`, or `TEST_EX` for this application. The FreeRTOS port selects its own synchronization implementation; no `ML_DSA_ATOMIC_FREERTOS` flag is needed.

Locate the section in which `SOURCE_FILES` and `INCLUDE_DIRS` are defined. Add the following block after the existing source-directory definitions and before the final object-file list is derived from `SOURCE_FILES`:

```makefile
# ML-DSA source directory, relative to build/gcc
ML_DSA_DIR = ../../ml_dsa
INCLUDE_DIRS += -I$(ML_DSA_DIR)
VPATH += $(ML_DSA_DIR)

SOURCE_FILES += $(ML_DSA_DIR)/keccak_1600.c
SOURCE_FILES += $(ML_DSA_DIR)/shake.c
SOURCE_FILES += $(ML_DSA_DIR)/ml_dsa.c
SOURCE_FILES += $(ML_DSA_DIR)/ml_dsa_create_keys.c
SOURCE_FILES += $(ML_DSA_DIR)/ml_dsa_get_verify_mem.c
SOURCE_FILES += $(ML_DSA_DIR)/ml_dsa_matrix.c
SOURCE_FILES += $(ML_DSA_DIR)/ml_dsa_sign_core.c
SOURCE_FILES += $(ML_DSA_DIR)/ml_dsa_sign_verify_common.c
SOURCE_FILES += $(ML_DSA_DIR)/ml_dsa_verify_core.c
SOURCE_FILES += $(ML_DSA_DIR)/ml_dsa_freertos_port.c
```

The supplied core includes SHAKE and SHA-3. The example uses only pure ML-DSA and SHAKE256 prehashing; it does not enable `SHA2_32` or `SHA2_64`. Do not use prehash selectors 7–12 in this build, since the optional SHA-2 modules are not included.

Keep the demo's existing `heap_4.c`, startup, linker and TraceRecorder settings.

## Installing the reference test application

This operation overwrites the demonstration project's existing `main.c`. Back up any local changes before continuing. From the `CORTEX_MPS2_QEMU_IAR_GCC` directory, run:

```sh
cp "$ML_DSA_REPO/portable/ports/freertos/examples/CORTEX_MPS2_QEMU_IAR_GCC/main.c" ./main.c
```

The application initializes the target, creates the ML-DSA test task and starts the FreeRTOS scheduler. The task supplies a test entropy callback and exercises the public API without modifying the portable cryptographic core. The original UART support, TraceRecorder initialization and FreeRTOS hooks from the demo are retained.

## Run the test

From the demonstration project directory, change to `build/gcc` and run:

```sh
cd build/gcc
make -j4
qemu-system-arm -machine mps2-an385 -cpu cortex-m3 -kernel ./output/RTOSDemo.out -monitor none -serial stdio -display none
```

The expected final success messages are (progress and memory diagnostics omitted):

```text
PASS ML-DSA-44
PASS ML-DSA-65
PASS ML-DSA-87
PASS: all ML-DSA parameter sets and all nine API functions
```

Progress is printed every 100 iterations. A failing API operation or comparison prints the parameter set, iteration, failing step and return value, then aborts the test. After the final results are displayed, press Ctrl+C to stop QEMU.

For subsequent changes to ML-DSA, copy the modified source/header files to `ml_dsa/` and rebuild with `make`; a fresh FreeRTOS clone is not necessary. If needed, use `make clean` before rebuilding.

Successful execution under QEMU would validate functional integration with FreeRTOS on the emulated Arm Cortex-M3 target. It would not replace cryptographic known-answer testing, concurrency testing, constant-time analysis, or validation on physical hardware, particularly for entropy, timing, memory usage, and hardware-dependent behavior.
