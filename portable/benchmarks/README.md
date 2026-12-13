# ML-DSA Benchmarks

## Overview

The purpose of these benchmarks is to evaluate the practical effectiveness of the architectural decisions behind this ML-DSA implementation.

The evaluation focuses on three primary aspects:

- **Stack usage** — determine whether the implementation achieves its design goal of minimal stack consumption.
- **Execution performance** — determine whether reduced stack usage and explicit memory management introduce a significant performance penalty compared to the portable C implementation provided by PQClean.
- **Memory consumption** — measure the amount of dynamically allocated memory required by the implementation, including reusable workspaces and verification pools.

The main objective is to evaluate the trade-offs between stack usage, execution performance, and overall memory consumption.

## Prerequisites

PQClean is used as the baseline implementation for comparative benchmarking.

Before running the comparative benchmarks, clone the [PQClean repository](https://github.com/PQClean/PQClean) into the following directory:

`ml-dsa/portable/benchmarks/pqclean/`

From the root directory of the ML-DSA repository, execute:

```bash
cd portable/benchmarks/pqclean/
git clone https://github.com/PQClean/PQClean
```

## Stack Usage

Stack consumption is evaluated using the GCC `-fstack-usage` option with `-O3` optimization enabled. Both implementations are compiled under identical optimization settings.

To reproduce the analysis, navigate to the `portable/benchmarks/stack/` directory and execute:

```bash
make userspace pq44 pq65 pq87
```

### KSTZV ML-DSA

Unlike conventional stack-heavy implementations, this implementation stores large polynomial vectors, temporary buffers, and cryptographic workspaces in explicitly allocated memory.

The largest individual stack frame reported by the compiler is 512 bytes. The estimated peak stack consumption along the identified signing call chain is:

| Function | Stack usage (bytes) |
|---|---:|
| `ml_dsa_sign()` | 288 |
| `get_mu()` | 512 |
| `ml_dsa_shake256()` | 48 |
| `ml_dsa_keccak_f1600()` | 184 |
| **Cumulative stack usage** | **1032** |

The estimated stack consumption along this call chain is approximately **1 KiB**, independently of the selected ML-DSA parameter set.

### PQClean Comparison

The following table presents the stack consumption of individual PQClean functions, without including additional stack frames from nested function calls.

| Parameter set | Key generation (bytes) | Signing (bytes) | Verification (bytes) |
|---|---:|---:|---:|
| ML-DSA-44 | 37,168 | 50,672 | 34,864 |
| ML-DSA-65 | 59,696 | 78,320 | 56,400 |
| ML-DSA-87 | 96,560 | 121,328 | 91,504 |

Even a single PQClean signing function consumes approximately 49–118 times more stack memory than the entire identified signing call chain of the KSTZV implementation.

### Conclusion

The results demonstrate that the primary architectural goal of minimizing stack consumption has been achieved for the tested build configuration.

By moving large intermediate data structures into explicitly allocated and reusable workspaces, the implementation maintains a small stack footprint across all three ML-DSA parameter sets.

This architectural approach is particularly beneficial for environments with limited stack capacity, including embedded systems, kernel-space applications, and multithreaded environments.

Reduced stack consumption does not necessarily imply reduced overall memory consumption. The cost of explicitly allocated memory and its impact on execution performance are evaluated separately.

**Note:** GCC `-fstack-usage` reports individual stack frames. Cumulative stack consumption is estimated through call-chain analysis rather than measured directly at runtime. The reported values are specific to the tested compiler, target architecture, and build configuration.

## Memory Consumption

This benchmark evaluates the memory requirements of KSTZV ML-DSA during key generation, secret-key import, signing, and signature verification, with particular emphasis on predictable memory consumption and reusable workspaces.

### Benchmark Configuration

From `portable/benchmarks/memory_analysis/`, execute:

```bash
make
./test
```

The following configuration is used:

```c
#define ML_DSA_FULL_MATRIX_BUFFER_SIGN 1
#define ML_DSA_FULL_MATRIX_BUFFER      0
```

Full matrix expansion is enabled for signing to provide a more representative comparison with conventional implementations such as PQClean, which expand matrix A before entering the rejection-sampling loop.

Unlike PQClean, KSTZV ML-DSA retains the expanded matrix throughout the lifetime of the signing context, avoiding repeated expansion across signing operations.

Full matrix storage is disabled for verification.

The reported values represent requested heap memory on a platform with 64-bit pointers, including structure padding but excluding stack usage, static data, allocator overhead, and caller-owned buffers.

### Key Generation, Key Import and Signing

All required internal memory is allocated during key generation or secret-key import and retained throughout the lifetime of the signing context.

| Memory component (bytes) | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---:|---:|---:|
| Persistent key data | 13,784 | 19,544 | 26,328 |
| Signing workspace | 31,240 | 50,696 | 83,464 |
| **Total allocated memory** | **45,024** | **70,240** | **109,792** |
| Expanded matrix (included) | 16,384 | 30,720 | 57,344 |
| Additional initialization heap | 0 | 0 | 0 |
| Additional heap during signing | 0 | 0 | 0 |

Disabling full matrix storage reduces persistent memory consumption at the cost of repeated matrix expansion during signing.

### Signature Verification

Two verification models are supported:

- **Standalone verification:** temporary memory is allocated and released during each operation.
- **Pooled verification:** preallocated workspaces are reused without additional internal heap allocations.

| Memory component (bytes) | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---:|---:|---:|
| Standalone verification | 10,848 | 15,456 | 20,128 |
| Memory per pool slot | 10,848 | 15,456 | 20,128 |
| Variable-PK pool overhead | 32 | 32 | 32 |
| Fixed-PK pool overhead | 4,128 | 6,176 | 8,224 |
| Additional heap during pooled verification | 0 | 0 | 0 |

Each pool slot provides an independent workspace for one concurrent verification operation. Fixed-public-key pools additionally retain shared precomputed public-key data.

### Verification Pool Scalability

The caller explicitly controls verification concurrency by selecting the number of slots during pool initialization.

The following table reports pool memory consumption in KiB, excluding the signing context.

| Slots | ML-DSA-44 variable / fixed PK | ML-DSA-65 variable / fixed PK | ML-DSA-87 variable / fixed PK |
|---:|---:|---:|---:|
| 1 | 10.63 / 14.63 | 15.13 / 21.13 | 19.69 / 27.69 |
| 4 | 42.41 / 46.41 | 60.41 / 66.41 | 78.66 / 86.66 |
| 8 | 84.78 / 88.78 | 120.78 / 126.78 | 157.28 / 165.28 |
| 16 | 169.53 / 173.53 | 241.53 / 247.53 | 314.53 / 322.53 |
| 32 | 339.03 / 343.03 | 483.03 / 489.03 | 629.03 / 637.03 |
| 64 | 678.03 / 682.03 | 966.03 / 972.03 | 1258.03 / 1266.03 |
| 128 | 1356.03 / 1360.03 | 1932.03 / 1938.03 | 2516.03 / 2524.03 |

Memory consumption scales linearly with pool capacity, allowing applications to establish a predefined memory budget and control the maximum number of concurrent verification operations.

### Comparison with Other Implementations

The following comparison includes the locally measured PQClean stack frames and the published low-memory signing figures for mldsa-native v2.1.0.

All values are expressed in KiB.

| Operation | Parameter set | KSTZV heap | PQClean stack frame | mldsa-native v2.1.0 (low RAM) |
|---|---|---:|---:|---:|
| Signing | ML-DSA-44 | 43.97 | 49.48 | ~9.57 |
| Signing | ML-DSA-65 | 68.59 | 76.48 | ~11.62 |
| Signing | ML-DSA-87 | 107.22 | 118.48 | ~13.87 |
| Verification | ML-DSA-44 | 10.59 | 34.05 | — |
| Verification | ML-DSA-65 | 15.09 | 55.08 | — |
| Verification | ML-DSA-87 | 19.66 | 89.36 | — |

Compared with PQClean, KSTZV ML-DSA requires substantially smaller verification workspaces. For example, an ML-DSA-87 variable-PK pool supporting four concurrent verification operations requires 78.66 KiB of heap memory, compared with 89.36 KiB for a single PQClean verification stack frame.

The low-memory configuration of mldsa-native demonstrates significantly lower signing memory requirements. However, KSTZV ML-DSA intentionally retains expanded matrices, key data, and reusable workspaces to avoid repeated initialization and internal memory allocation during signing.

These figures represent different memory accounting models and configurations rather than directly comparable measurements of total peak RAM consumption. The mldsa-native figures are approximate conversions from published decimal kilobytes. Updated verification figures are not provided in the cited v2.1.0 memory optimization table.

References:

- [PQClean ML-DSA](https://github.com/PQClean/PQClean/tree/master/crypto_sign)
- [mldsa-native v2.1.0](https://github.com/pq-code-package/mldsa-native/releases#release-v2.1.0)
- [mldsa-native release notes](https://github.com/pq-code-package/mldsa-native/blob/main/RELEASE.md)

### Architectural Trade-offs

Persistent memory allocation is a deliberate architectural compromise. Memory remains reserved throughout the lifetime of a signing context or verification pool, even when no operation is active.

In exchange, the implementation provides:

- Minimal stack consumption.
- Predictable memory requirements.
- Reusable cryptographic workspaces.
- No internal heap allocations during signing and pooled verification.
- Configurable verification concurrency.
- Explicit control over memory allocation and resource lifetime.

The primary objective is not absolute minimization of RAM consumption, but a balance between stack usage, execution performance, predictable memory management, and concurrency.

## Execution Performance

This benchmark evaluates the execution performance of KSTZV ML-DSA and examines whether its low-stack architecture and explicit memory management introduce a significant performance penalty.

### Benchmark Configuration

From `portable/benchmarks/speed/`, execute:

```bash
make
./test
```

Benchmark parameters:

- Compiler optimization: `-O3`.
- Language standard: C11.
- Iterations: 10,000 per parameter set.
- Message length: 32 bytes.
- Pure ML-DSA with an empty context.
- Hedged signing using system entropy.
- Verification without a preallocated pool.
- `ML_DSA_FULL_MATRIX_BUFFER_SIGN=1`.
- `ML_DSA_FULL_MATRIX_BUFFER=0`.

### Benchmark Results

All execution times are expressed in microseconds (µs).

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---:|---:|---:|
| Key generation | 94.171 | 154.282 | 251.931 |
| Signing | 168.216 | 260.780 | 288.515 |
| Public-key export | 0.024 | 0.034 | 0.052 |
| Verification | 71.989 | 118.515 | 199.787 |
| Context destruction | 3.430 | 4.991 | 6.707 |
| **Total** | **337.831** | **538.602** | **746.993** |

Key generation includes memory allocation and signing context initialization. Signing reuses the initialized workspace and expanded matrix, while standalone verification includes temporary workspace allocation and deallocation.

Context destruction includes the secure clearing of sensitive internal data and memory deallocation.

### Comparison with Published Benchmarks

The following table provides a comparison with publicly available QNSQY benchmark results obtained on an AMD Ryzen 7 7735HS processor running Fedora Linux.

The KSTZV ML-DSA benchmarks were conducted on an Acer Aspire A315-59 laptop equipped with a 12th Gen Intel Core i5-1235U processor (up to 4.40 GHz) and 16 GB of RAM, running Void Linux (x86-64) with Linux kernel 7.3.5_1

All values are expressed in microseconds.

| Parameter set | Operation | KSTZV | QNSQY |
|---|---|---:|---:|
| ML-DSA-44 | KeyGen | 94.171 | 229.5 |
| ML-DSA-44 | Sign | 168.216 | 261.5 |
| ML-DSA-44 | Verify | 71.989 | 168.5 |
| ML-DSA-65 | KeyGen | 154.282 | 377.4 |
| ML-DSA-65 | Sign | 260.780 | 869.3 |
| ML-DSA-65 | Verify | 118.515 | 272.4 |
| ML-DSA-87 | KeyGen | 251.931 | 593.1 |
| ML-DSA-87 | Sign | 288.515 | 641.6 |
| ML-DSA-87 | Verify | 199.787 | 452.3 |

Reference: [QNSQY — Post-Quantum Cryptography Benchmarks 2026](https://quantumsequrity.com/blog/pqc-benchmarks-2026).

These results are provided for general performance context only. Differences in hardware, compiler settings, measurement methodology, and implementation architecture prevent a strictly equivalent comparison.

### Conclusion

The benchmark demonstrates sub-millisecond execution of the complete tested operation sequence across all three ML-DSA parameter sets.

The combination of minimal stack consumption, reusable signing workspaces, and explicit memory management retains practical execution performance.

Further performance improvements may be achieved through preallocated verification pools and optional verification matrix caching, neither of which is enabled in this benchmark.

## Final Remarks and Independent Evaluation

The benchmarks presented in this document are intended to evaluate the practical effectiveness of the architectural decisions behind KSTZV ML-DSA, particularly the balance between minimal stack consumption, predictable memory management, execution performance, and configurable concurrency.

These results should not be regarded as definitive or universally applicable. Performance and memory characteristics may vary depending on the hardware, compiler, build configuration, and measurement methodology.

The author welcomes independent benchmarking, comparative studies, and further research into the overall efficiency and practical applicability of this implementation.

Reports of errors, methodological limitations, unfair comparison conditions, inaccurate measurements, or questionable assumptions are particularly appreciated.

Constructive and technically substantiated criticism of both the implementation and its architectural decisions is encouraged. The author remains open to revising the presented conclusions, benchmarking methodology, and design decisions in response to reproducible evidence and well-founded technical arguments.

The ultimate objective is not to demonstrate superiority over other implementations, but to objectively evaluate the proposed architecture, identify its strengths and limitations, and improve it where justified.
