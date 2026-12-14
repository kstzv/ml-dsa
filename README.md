# ML-DSA

A portability-oriented C11 implementation of the Module-Lattice-Based Digital Signature Algorithm (ML-DSA), based on [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204).

The implementation focuses on explicit memory management, reduced stack usage, reusable cryptographic contexts, and concurrent signature verification. Instead of repeatedly allocating temporary polynomial buffers and reconstructing key-dependent data, it separates context initialization from the operational paths of signing and verification.

> **Important — Bug Reports and Feedback**
>
> If you discover any bugs, security issues, portability problems, or other defects in this implementation, its platform ports, or documentation, please report them to the author.
>
> Your feedback is greatly appreciated and helps improve the reliability, security, and portability of this project. Thank you!

## Implementation Architecture

The implementation follows a **modular, execution-flow-oriented architecture**, designed to preserve the logical structure of the ML-DSA algorithm while separating high-level execution flow from low-level computational primitives.

The main module (`ml_dsa.c`) implements the public API and serves as the central orchestration layer of the implementation. Each API function represents a complete high-level operation, with its internal stages organized in the logical order of algorithm execution.

Supporting modules implement specialized internal functions responsible for individual computational stages, including key generation, matrix expansion and multiplication, signature generation and verification primitives, workspace allocation, and shared cryptographic operations. These functions are invoked by the main module at the corresponding stages of execution.

The architecture is based on several fundamental principles:

- **Centralized execution flow** — the main module provides a clear and sequential representation of high-level cryptographic operations.
- **Modular decomposition** — specialized computational routines are separated into dedicated supporting modules according to their functional responsibilities.
- **Separation of orchestration and computation** — the API layer defines the execution sequence, while supporting modules implement individual computational stages.
- **Explicit resource management** — memory allocation, workspace initialization, reuse, and destruction are organized around well-defined context lifecycles.
- **Platform independence** — platform-dependent operations are isolated from the cryptographic core through a dedicated abstraction layer.
- **Traceability** — the implementation structure facilitates code navigation, debugging, security review, and comparison of individual computational stages against FIPS 204.

This approach allows developers to study the implementation by starting with the corresponding API function in the main module and following its execution flow into the supporting modules whenever a deeper understanding of a particular computational stage is required.

For a detailed understanding of the implementation architecture, internal execution flows, memory organization, and interactions between modules, refer to the [ML-DSA Implementation Documentation](./ML-DSA_Documentation.pdf) available in this repository.

## Features

- All three standardized parameter sets: **ML-DSA-44, ML-DSA-65, and ML-DSA-87**.
- Pure ML-DSA and HashML-DSA, with application contexts of up to 255 bytes.
- Hedged (randomized) and deterministic signature generation.
- Key generation using platform entropy or an application-supplied entropy callback.
- Key reconstruction from a 32-byte seed or a serialized secret key, and export of public and secret keys.
- Reusable signing contexts with secret polynomial vectors retained in the NTT domain.
- Standalone verification and reusable verification pools with either per-call or fixed public keys.
- Atomic acquisition and release of verification slots for concurrent operations.
- No dynamic memory allocation in the core signing and pooled verification paths after successful initialization when using the supplied SHAKE/SHA3 backend.
- Independent compile-time options for full matrix caching during signing and fixed-key verification.
- In-tree Keccak-f[1600], SHAKE128, SHAKE256, and SHA3 implementations; optional SHA-2 prehash backends.
- Platform abstraction for allocation, memory clearing, entropy, atomics, and error handling.
- Support for known-answer test (KAT) builds and timing-analysis instrumentation.

## Supported parameter sets

All sizes are in bytes and refer to the serialized FIPS 204 representations, not the in-memory contexts.

| Parameter set | NIST security category | Matrix dimensions (k × l) | Public key | Secret key | Signature |
| :--- | :---: | :---: | ---: | ---: | ---: |
| ML-DSA-44 | 2 | 4 × 4 | 1,312 | 2,560 | 2,420 |
| ML-DSA-65 | 3 | 6 × 5 | 1,952 | 4,032 | 3,309 |
| ML-DSA-87 | 5 | 8 × 7 | 2,592 | 4,896 | 4,627 |

The key-generation seed is 32 bytes for every parameter set. The API accepts the selectors `44`, `65`, and `87`, or the aliases `4`, `6`, and `8`, respectively. These aliases are matrix row counts, not NIST security categories.

The corresponding buffer-size macros are `ML_DSA_44_SIZE_PK`, `ML_DSA_44_SIZE_SK`, `ML_DSA_44_SIZE_SIG`, and their `65` and `87` equivalents.

## Memory and Resource Management

### Reusable signing context

A signing context (`struct ml_dsa_keys`) owns both the expanded key material and a dedicated mutable workspace. Key generation or import prepares the context once; subsequent signing operations reuse it.

The secret vectors `s1`, `s2`, and `t0` are stored in the NTT domain, avoiding repeated forward transforms of these values for every signature. The encoded public key, matrix seed, secret signing seed and public-key hash are also retained.

The signing workspace contains a contiguous polynomial allocation, byte scratch storage, and a reusable SHAKE context with its own Keccak state. Temporary buffers are reused across the rejection-sampling stages rather than allocated for each intermediate result.

```mermaid
flowchart TD
    A[Key generation or secret-key import] --> B[Reusable signing context]
    B --> C[Expanded key material]
    B --> D[Mutable signing workspace]
    D --> E[Sign message 1]
    E --> F[Clear temporary signing data]
    F --> G[Sign message 2]
    G --> F
```

A signing context is **not** a concurrent signing pool. Each simultaneous signing operation requires its own context, or the application must serialize access to a shared context. Secret-key export also uses the mutable workspace and must not overlap with signing on that context.

For parallel signing with the same key, applications can export the encoded secret key once and initialize independent contexts from it. Each context owns its own expanded key material and workspace; this is not a shared-secret-key cache.

### Verification architecture

The verification API supports three operational modes:

| Mode | Pool | Public key | Main characteristics |
| :--- | :--- | :--- | :--- |
| Standalone | `NULL` | Supplied per call | Allocates and destroys a temporary workspace for each verification. |
| General-purpose pool | Required | Supplied per call | Reuses preallocated workspaces for different public keys of the same parameter set. |
| Fixed-public-key pool | Required | Supplied at pool creation | Reuses workspaces and precomputed public-key data across verifications. |

A verification pool (`struct ml_dsa_verify_ctx`) contains between 1 and `MAX_NUMBER_SLOTS` (128) independent slots. Each slot has its own mutable polynomial buffers, scratch storage, SHAKE context, and Keccak state. Backing allocations are contiguous across slots and partitioned into disjoint regions during initialization.

```mermaid
flowchart TD
    A[Application threads] --> B[Shared verification pool]
    B --> C[Atomic slot acquisition]
    C --> D[Slot 0]
    C --> E[Slot 1]
    C --> F[Slot N-1]
    G[Fixed-key public data] -.-> D
    G -.-> E
    G -.-> F
    D --> H[Release slot]
    E --> H
    F --> H
```

The pool does not create or manage threads. The application supplies the threads and calls `ml_dsa_verify()` concurrently. Slot ownership is acquired using atomic compare-and-exchange and released with an atomic store. If no slot is available, the userspace API returns `-ML_DSA_EAGAIN` rather than waiting or allocating a fallback workspace.

A fixed-key pool additionally retains the transformed public-key vector `NTT(t1 * 2^d)`, a copy of the public-key hash in each slot, and either the matrix seed or a shared expanded matrix. This eliminates repeated public-key decoding, hashing, and transformation. The expanded matrix, when enabled, is shared by all slots rather than duplicated per slot.

Each pool is bound to one ML-DSA parameter set. A fixed-key pool is also bound to one public key; create a new pool to change that key. Destroy a pool only after all operations using it have completed.

### Matrix expansion and memory trade-offs

By default, matrix coefficients are generated from the public seed `rho` using SHAKE128 and immediately consumed by NTT-domain matrix-vector multiplication. The complete matrix does not need to be stored in memory.

Alternatively, the matrix can be expanded once and retained for subsequent operations. Signing then avoids re-expanding the matrix on every rejection-sampling attempt, while fixed-key verification avoids re-expansion on every verification.

| Compile-time option | Default | Effect when set to `1` |
| :--- | :---: | :--- |
| `ML_DSA_FULL_MATRIX_BUFFER_SIGN` | `0` | Retains the expanded matrix in each signing context. |
| `ML_DSA_FULL_MATRIX_BUFFER` | `0` | Retains one shared expanded matrix in each fixed-key verification pool. |

These options are independent. The verification option does not cache matrices for standalone verification or general-purpose pools.

The matrix consists of `k * l * 256` signed 32-bit coefficients, giving the following additional memory requirements:

| Parameter set | Expanded matrix | Additional memory per cached signing context | Additional memory per cached fixed-key pool |
| :--- | ---: | ---: | ---: |
| ML-DSA-44 | 16 KiB | 16 KiB | 16 KiB |
| ML-DSA-65 | 30 KiB | 30 KiB | 30 KiB |
| ML-DSA-87 | 56 KiB | 56 KiB | 56 KiB |

The core signing context and per-slot verification storage have fixed payload sizes for a given parameter set. The following figures are derived from the backing allocations in the source code; they exclude structure descriptors, allocator overhead, call-stack usage, application buffers, and optional expanded matrices.

| Parameter set | Signing context payload | Verification payload per slot | Additional fixed-key vector per pool |
| :--- | ---: | ---: | ---: |
| ML-DSA-44 | 28,200 B | 10,504 B | 4,096 B |
| ML-DSA-65 | 39,080 B | 15,112 B | 6,144 B |
| ML-DSA-87 | 52,008 B | 19,784 B | 8,192 B |

For a pool with `n` slots, the verification payload scales linearly with `n`, while the optional shared public-key vector and matrix are allocated only once. Exact total memory consumption depends on the target ABI, build configuration, and allocator.

## Building and integration

The supplied Linux userspace port uses a C11 compiler, the C standard library, C11 atomics, and Linux `getrandom()`. The core includes its own SHAKE and SHA3 backend, so no external cryptographic library is required for the default build.

There are three examples of porting the implementation to three different environments: the user space of a Linux-based operating system, the Linux kernel, and FreeRTOS. For detailed information on using a port or creating your own port based on this implementation, please refer to the `ml-dsa/portable/ports/` directory.

### Platform abstraction

Platform-dependent operations are separated from the cryptographic core. The current source exposes hooks for memory allocation and release, explicit memory clearing, entropy generation, atomic slot operations, and error handling.

The supplied `USERSPACE` backend implements these operations for Linux userspace. The core header also defines integration points for `LINUX_KERNEL` and `FREERTOS`; these require their respective platform ports and should not be treated as verified build targets based solely on the presence of those selectors.

The current scalar Keccak backend uses native byte access to 64-bit lanes and assumes little-endian representation. Porting to other architectures requires checking byte order, integer representation, signed arithmetic behavior, atomic support, and memory-clearing semantics.

The current implementation supports little-endian architectures only. Big-endian architectures are not supported.

## Public API

The public interface is declared in `ml_dsa.h` and consists of nine functions:

| Function | Purpose |
| :--- | :--- |
| `ml_dsa_create_keys()` | Generate a key pair and allocate a signing context. |
| `ml_dsa_create_keys_object_from_imported_sk()` | Initialize a signing context from a seed or encoded secret key. |
| `ml_dsa_destroy_struct_keys()` | Clear key material and release the signing context. |
| `ml_dsa_sign()` | Generate a signature using a signing context. |
| `ml_dsa_verify()` | Verify a signature using a temporary workspace or pool slot. |
| `ml_dsa_get_pk()` | Export the encoded public key. |
| `ml_dsa_get_sk()` | Export the encoded secret key. |
| `ml_dsa_alloc_verify_pool()` | Allocate a general-purpose or fixed-key verification pool. |
| `destructor_verify_pool()` | Release the verification pool. |

For detailed information on using the API, please refer to file `ML_DSA_API_Usage_Guide.pdf`

### Signing randomness

The `deterministic` argument of `ml_dsa_sign()` selects the signing mode:

| Value | Mode | Randomness |
| :---: | :--- | :--- |
| `0` | Hedged signing | 32 fresh bytes from the entropy source. |
| `1` | Deterministic signing | A 32-byte zero string; the entropy source is not invoked. |

Passing `NULL` as the entropy callback selects the platform RNG when randomness is needed. A custom callback has the following signature:

```c
typedef int (*ml_dsa_entropy_fn)(void *buf, size_t len);
```

The callback must fill the requested buffer with cryptographically secure random bytes and return `0` on success or a nonzero value on failure. Entropy failures are propagated rather than silently falling back to deterministic signing. Applications using custom callbacks concurrently must provide appropriate thread safety.

### Pure ML-DSA and HashML-DSA

The `prehash` argument selects the message-processing mode for both signing and verification. A value of `0` selects Pure ML-DSA; nonzero values select HashML-DSA using the corresponding hash function.

| `prehash` | Algorithm | Digest bytes | Build requirement |
| :---: | :--- | ---: | :--- |
| 0 | Pure ML-DSA | — | Default |
| 1 | SHAKE128 | 32 | Default |
| 2 | SHAKE256 | 64 | Default |
| 3 | SHA3-224 | 28 | Default |
| 4 | SHA3-256 | 32 | Default |
| 5 | SHA3-384 | 48 | Default |
| 6 | SHA3-512 | 64 | Default |
| 7 | SHA-224 | 28 | `SHA2_32` |
| 8 | SHA-256 | 32 | `SHA2_32` |
| 9 | SHA-384 | 48 | `SHA2_64` |
| 10 | SHA-512 | 64 | `SHA2_64` |
| 11 | SHA-512/224 | 28 | `SHA2_64` |
| 12 | SHA-512/256 | 32 | `SHA2_64` |

Optional SHA-2 modes require the corresponding headers and backend implementations at build time. The default build rejects their selectors if the relevant backend is not enabled.

Always pass the original message to `ml_dsa_sign()` and `ml_dsa_verify()` in HashML-DSA mode. The library computes the prehash internally and incorporates its DER-encoded algorithm identifier into the message representative as specified by FIPS 204. Passing an already-hashed message would cause it to be hashed again.

The signer and verifier must use identical message bytes, context bytes, and prehash selectors. Select a prehash with security strength appropriate to the ML-DSA parameter set and application. The API accepts the selectors independently of the parameter set.

An empty application context is represented by `NULL, 0`. Nonempty contexts may contain arbitrary bytes, with a maximum length of `ML_DSA_SIZE_MAX_CONTEXT` (255 bytes).

### Return values and error handling

In the supplied Linux userspace port, context-creation functions return a valid pointer on success or `NULL` on failure. The destruction functions accept `NULL`.

Signing and verification return `0` on success; verification must be treated as unsuccessful for every nonzero return value. Key export returns the positive serialized byte count on success. Common negative error codes are:

| Error | Meaning |
| :--- | :--- |
| `-ML_DSA_EINVAL` | Invalid arguments, lengths, unsupported mode, or certain malformed encodings. |
| `-ML_DSA_ENOMEM` | Workspace allocation failure. |
| `-ML_DSA_EAGAIN` | No free verification slot, or signing rejection-sampling limit reached. |
| `-ML_DSA_SYSTEM_ENTROPY_FAILED` | Platform entropy generation failed. |
| `-ML_DSA_CALLBACK_ENTROPY_FAILED` | Application entropy callback failed. |
| `-ML_DSA_EBADSIG` | Signature failed a verification check. |

Not every malformed signature returns `-ML_DSA_EBADSIG`; some encoding failures return `-ML_DSA_EINVAL`. Only a return value of `0` indicates successful verification. A failed signing call may have modified the output buffer; do not use or transmit its contents.

Signing accepts an output buffer at least as large as the standardized signature size. Verification requires the exact standardized signature length and a matching public-key length, or a matching fixed-key pool.

## Source organization

| File | Responsibility |
| :--- | :--- |
| `ml_dsa.h` | Public API declarations. |
| `ml_dsa_core_header.h` | Parameter definitions, internal structures, NTT and modular arithmetic, platform selection. |
| `ml_dsa.c` | Public API, signing and verification orchestration, key serialization, pool lifecycle. |
| `ml_dsa_create_keys.c` | Key expansion, signing workspace allocation, secret sampling, public-key construction. |
| `ml_dsa_matrix.c` | On-demand matrix expansion, full matrix caching, NTT-domain multiplication. |
| `ml_dsa_sign_core.c` | Mask generation, response and hint construction, rejection checks, workspace clearing. |
| `ml_dsa_verify_core.c` | Signature and public-key decoding, hint validation, challenge reconstruction. |
| `ml_dsa_sign_verify_common.c` | Message representative, high-bit decomposition and challenge sampling. |
| `ml_dsa_get_verify_mem.c` | Contiguous verification workspace allocation and partitioning. |
| `shake.c`, `shake.h`, `keccak_1600.c` | Sponge functions and the Keccak-f[1600] permutation. |
| `ml_dsa_userspace_port.c`, `ml_dsa_userspace_port.h` | Linux userspace adaptation layer. |

## Testing and validation

The source includes conditional support for known-answer tests (KATs) and timing analysis:

- `TEST_EX` enables injection of signing randomness for external-interface test vectors.
- `TEST_IN` enables internal-interface test vectors, including a preformatted message or externally supplied message representative `mu`.
- `ML_DSA_DUDECT_TEST` exposes selected internal routines for timing tests using dudect.

`TEST_EX` and `TEST_IN` are test-only modes: they replace normal signing randomness with externally supplied test data, and `TEST_IN` changes message processing. **Do not enable them in production builds.**

Recommended validation includes FIPS 204 known-answer tests for all parameter sets and supported modes, malformed signature and key tests, import/export round trips, all four matrix configuration combinations, concurrent pool saturation and reuse tests, allocation-failure tests, and ASan/UBSan/TSan and side-channel analysis on the target platform.

If you are interested in a more detailed look at the tests, please refer to directory `ml-dsa/portable/tests/`.

## Security considerations

The implementation uses explicit memory clearing for secret key material and signing temporaries, including reusable polynomial buffers and SHAKE state. Public matrix data is intentionally excluded from secret-data clearing where appropriate. The default userspace clearing routine uses volatile byte writes; the guarantees should be evaluated for the target compiler and platform.

Secret-dependent arithmetic and rejection checks are designed with timing leakage in mind. However, the implementation must not be described as fully constant-time or side-channel resistant without further evidence. In particular, the source identifies data-dependent hint encoding accesses in rejected signing attempts as an area requiring cache/timing review. Rejection sampling itself has variable execution time.

The library does not authenticate public keys, manage application trust, protect secret keys at rest, or provide synchronization for a shared signing context. These responsibilities remain with the application.

FIPS 204 defines the algorithm and its encodings; implementing it does not by itself establish formal validation, independent security audit, or suitability for high-assurance production deployment. Evaluate the implementation and its platform integration before relying on it for security-critical applications.

If you are interested in a more detailed look at safety tests and a more in-depth description, please refer to directory `ml-dsa/portable/tests/dudect_test`.

## Project Status and Future Development

The current implementation is not intended to be the final stage of the project's development. Further architectural refinements, performance optimizations, memory usage improvements, portability enhancements, and security hardening are planned or under consideration.

Potential areas of future development include:

- Further optimization of computational primitives and internal execution flows.
- Architecture-specific optimizations while preserving the portable C11 implementation.
- Introduction of a dedicated signing pool for concurrent signature generation, if practical demand justifies it.
- Additional protection of potentially confidential inputs, including messages and signatures, and their intermediate values, as discussed in Section 3.6.3 of NIST FIPS 204.
- Further side-channel analysis, security testing, and improvements based on independent reviews and community feedback.

Future development will aim to preserve the fundamental architectural principles of the implementation: modularity, portability, explicit memory management, reduced stack usage, and efficient reuse of computational resources.

## References

- NIST, [FIPS 204 — Module-Lattice-Based Digital Signature Standard](https://doi.org/10.6028/NIST.FIPS.204), August 2024.
- NIST, [FIPS 202 — SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions](https://doi.org/10.6028/NIST.FIPS.202).

## License

This project is dual-licensed under either of the following licenses, at your option:

- GNU General Public License v2.0 (GPL-2.0)
- MIT License

See the repository's license files for the complete terms. Platform-specific integration may also be subject to the licensing requirements of its environment.

## Contact

- GitHub: https://github.com/kstzv
- Email: kstzavertaylo@gmail.com
