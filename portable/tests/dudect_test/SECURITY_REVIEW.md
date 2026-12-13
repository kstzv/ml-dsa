# ML-DSA Security Review and Side-Channel Testing

## 1. Scope and security objectives

This document describes the security-oriented design of this C11 ML-DSA implementation, the rationale for selecting functions for timing-leakage testing, and the limitations of the available evidence. It covers the supplied Linux userspace implementation and ML-DSA-44, ML-DSA-65, and ML-DSA-87 at the source-code level. Coverage of each parameter set by individual timing tests is reported only where evidence is available.

The algorithm is specified in NIST FIPS 204. Algorithmic conformance and implementation security are separate properties: passing known-answer tests does not establish resistance to side-channel attacks, and passing timing tests does not establish mathematical correctness or memory safety.

This is an implementation-level review, not an independent security audit, formal constant-time verification, or FIPS validation.

## 2. Threat model

The primary objective is to reduce unintended timing and memory-access leakage from operations involving long-term secret keys and ephemeral signing material. The relevant attacker may observe execution times or, in a stronger local threat model, cache activity. A fixed control-flow and memory-access pattern with respect to secrets is desirable where the algorithm permits it.

| Data | Classification and security relevance |
| --- | --- |
| Key-generation seed `xi`, secret expansion seed `rho_prime`, `K` | Secret. Disclosure may expose the signing key or its derivation. |
| `s1`, `s2`, `t0`, encoded secret key | Secret, including NTT-domain copies and intermediate products. |
| `rho_double_prime`, signing randomness `rnd`, mask `y` | Sensitive ephemeral material. Disclosure may undermine signature security. |
| `w`, `w1`, `z`, `r0`, `c*t0`, hints and challenges from rejected attempts | Sensitive intermediate signing data; not automatically public merely because analogous values occur in an accepted signature. |
| `rho`, matrix `A`, `t1`, public key, `tr` | Public or derived entirely from public-key data. |
| Accepted `c_tilde`, `z`, `h` | Public signature components after successful signing. |
| `k`, `l`, `eta`, `gamma1`, `gamma2`, `beta`, `omega`, input lengths and mode selectors | Public configuration or metadata under this threat model. |
| Message, context, `mu` | Not necessarily confidential in the signature security model; applications may nevertheless require protection of their content and metadata. |

Power and electromagnetic analysis, fault injection, speculative-execution attacks, arbitrary process-memory reads, and malicious or compromised entropy providers are not covered by the reported timing evidence. No masking or physical side-channel resistance is claimed.

## 3. Security-oriented implementation design

### 3.1 Secret-dependent arithmetic

The NTT and inverse NTT use fixed butterfly schedules, fixed twiddle-factor traversal and coefficient addresses derived from public loop indices. Montgomery and Barrett reductions and coefficient canonicalization use integer arithmetic. Decomposition uses parameter-set-specific arithmetic rather than secret-indexed lookup tables.

The branches selecting parameter-set constants or optional output pointers are not secret-dependent under the stated API contract. This is a source-level property; generated machine code and instruction latency remain compiler- and target-dependent. In particular, arithmetic involving signed right shifts and narrowing conversions must be validated on supported C11 targets.

### 3.2 Signing and rejection checks

The signing procedure implements the rejection-sampling structure of FIPS 204, Algorithm 7. The number of attempts is variable. The source uses a bounded retry loop (`counter <= 814`, i.e. at most 815 attempts) and increments `kappa` by `l` on rejection. Exhaustion returns an error and clears the signature output buffer.

`ml_dsa_get_z()` and `ml_dsa_get_r0()` accumulate coefficient-bound violations across all coefficients instead of terminating at the first violation. The `z` encoder also processes all coefficient groups independently of the accumulated rejection flag. This removes the direct early-exit channel that would disclose the position of the first offending coefficient.

This property does not make the entire signing procedure constant-time: the caller branches on the rejection result of each stage and may omit later stages. A bounded number of attempts is not the same as a fixed number of attempts. Moreover, `ml_dsa_get_h()` uses an output address dependent on the running hint weight. These remaining channels are discussed in Section 6.

### 3.3 Randomness and domain separation

The userspace entropy provider uses Linux `getrandom()`, handles interrupted calls and accumulates returned bytes until the requested length is filled. Caller-supplied entropy callbacks must provide cryptographically secure randomness and report failures accurately.

Key generation expands `xi || k || l` using SHAKE256 into `rho || rho_prime || K`. Signing derives the mask seed as `SHAKE256(K || rnd || mu, 64)`. The hedged mode uses fresh randomness; deterministic mode uses an all-zero `rnd`. Entropy failures are returned to the caller rather than silently substituting deterministic signing.

The pure and prehash variants use distinct domain separators, the context length and, for prehash mode, the selected hash OID. These are part of the message representative defined by FIPS 204. `TEST_IN` and `TEST_EX` inject test data and must not be enabled in production builds.

### 3.4 Memory management and secret destruction

The signing context owns a reusable polynomial workspace, a byte scratch buffer and a SHAKE state. Key generation and context construction allocate the required storage in advance. Normal signing and verification through a preallocated pool do not allocate temporary heap storage in the supplied implementation. Verification without a pool allocates and destroys a temporary workspace.

This design limits dynamic allocation on the operational path and reduces the need for large stack-resident secret arrays. It is not itself a side-channel countermeasure or a guarantee that secrets never reach the stack.

`ml_dsa_wipper_sign_struct()` clears temporary polynomial storage, `rho_double_prime`, `mu`, scratch bytes and the SHAKE state. Key destruction clears the secret vectors, `t0`, signing workspace and key descriptor before releasing their storage. Key export clears its temporary coefficient representation after serialization. Public matrix storage is intentionally excluded from the signing-workspace wipe.

The userspace `ml_dsa_memzero()` and `shake_ctx_zero()` explicitly overwrite every byte of their target memory with zero using volatile stores, ensuring zeroization of the designated buffers at the implementation level. Caller-owned secret buffers must be erased by the caller. Signature output must be used only after successful signing.

### 3.5 Input validation and concurrency

The API validates parameter-set identifiers, context length, signature and key lengths, output capacity and supported prehash selectors. Verification checks the `z` norm, hint offsets, ordering of hint indices, unused hint padding and the recomputed challenge. Expanded secret-key import checks decoded coefficient bounds and reconstructs `t0` and `tr` to check consistency. Such checks are not an authentication mechanism for an imported key.

The verification pool assigns disjoint polynomial, scratch and SHAKE buffers to each slot. Slots are acquired using atomic compare-and-exchange with acquire semantics and released with release semantics. All flags are initialized before the pool is returned. Fixed-key public precomputations may be shared across slots.

The implementation does not provide a signing pool. Parallel signing requires separate, independently initialized signing contexts for the same key. Otherwise, signing and secret-key export operations on a single context must be performed sequentially. Verification pools must be destroyed only after all active operations have completed.

## 4. Timing-leakage testing (dudect)

### 4.1 Method and interpretation

The development timing-test scope focuses on functions that transform secret key coefficients, perform secret-dependent arithmetic, generate ephemeral signing values, or validate secret-derived rejection conditions. The `ML_DSA_DUDECT_TEST` build macro makes selected internal helpers directly accessible to a test harness without exposing them in a normal build.

Dudect uses statistical comparison of timing distributions for distinct classes of inputs, commonly fixed versus random, using Welch's t-statistic. A reproducible increase in the magnitude of the statistic is evidence requiring investigation. A small statistic means that the experiment did not detect a difference; it is not proof of constant-time behavior. Results depend on the input classes, sample size, compiler, optimization settings, CPU, and measurement environment.

A sound harness keeps public parameters, sizes and mode selectors equal across classes when testing secret dependence. Functions that mutate their inputs require equivalent fresh setup for every sample. Rejection outcomes and malformed-key validity require separate controlled experiments, rather than an unqualified comparison of different API behaviors. Only the target operation should be timed, unless the experiment is explicitly testing an entire operation.

### 4.2 Selected functions and rationale

The following inventory combines the developer's reported dudect scope with the explicit `CT test` and `CT review` annotations and the test-only declarations in the supplied source. Selection for testing does not imply a passing result. The supplied snapshot does not contain the dudect harness or complete per-function logs.

| Function | Source | Why it is selected | Available evidence |
| --- | --- | --- | --- |
| `pack_s1_and_s2_44_87()` | `ml_dsa.c` | Packs eight secret coefficients into three bytes (`eta = 2`). Directly exposes secret-dependent arithmetic and bit packing to the compiler. | Marked `CT test`; developer reported GCC/Clang retest after replacement with no detected timing leakage (see 4.3). |
| `pack_s1_and_s2_65()` | `ml_dsa.c` | Packs two secret coefficients into one byte (`eta = 4`); distinct implementation from the 3-bit encoding. | Marked `CT test`; individual results unavailable. |
| `unpack_s1_and_s2_44_87()` | `ml_dsa.c` | Decodes secret 3-bit values and accumulates coefficient-validity checks. Tests for compiler-introduced branching and early termination. | Marked `CT test`; individual results unavailable. |
| `unpack_s1_and_s2_65()` | `ml_dsa.c` | Decodes secret 4-bit values and checks their range; requires separate testing of the `eta = 4` path. | Marked `CT test`; individual results unavailable. |
| `get_ctx_keys_from_seed()` | `ml_dsa.c` | Computes `A*s1 + s2`, splits `t`, creates public data and transforms secret vectors into NTT form. Covers composition of key-generation primitives. | Marked `CT review`, exposed for dudect; reported scope, individual results unavailable. |
| `get_ctx_keys_from_sk()` | `ml_dsa.c` | Decodes an expanded key, reconstructs public data and compares `t0` and `tr` with imported values. Checks secret-dependent validation and comparison paths. | Marked `CT review`, exposed for dudect; reported scope, individual results unavailable. |
| `get_rho_K_s1_s2()` | `ml_dsa_create_keys.c` | Expands the secret seed and rejection-samples secret polynomials. Sampling count and write indices vary with secret-derived XOF output. | Reported scope; individual results unavailable. |
| `ml_dsa_ntt()` | `ml_dsa_core_header.h` | Processes secret vectors and ephemeral masks through modular butterflies. Fixed traversal must remain independent of coefficient values in the compiled code. | NTT included in reported scope; individual results unavailable. |
| `ml_dsa_intt()` | `ml_dsa_core_header.h` | Processes secret-dependent products in key generation, signing and key export; includes inverse butterfly and Montgomery scaling operations. | NTT-family review target; separate execution record unavailable. |
| `ml_dsa_decompose()` | `ml_dsa_core_header.h` | Splits secret-derived coefficients into high and low parts. Tests both parameter-dependent arithmetic paths, including boundary cases. | Reported scope; individual results unavailable. |
| `mult_matrix()` | `ml_dsa_matrix.c` | Multiplies a public matrix by secret vectors (`s1` or `y`) in NTT form. Tests secret-dependent arithmetic while controlling the public matrix seed. | Reported scope; individual results and cached/streamed variant coverage unavailable. |
| `ml_dsa_get_z()` | `ml_dsa_sign_core.c` | Computes `z = y + c*s1`, checks its strict norm bound and packs coefficients. A premature return can disclose the position of a violation. | Source notes previous timing leakage was no longer observed after early-exit removal; individual logs unavailable. |
| `ml_dsa_get_r0()` | `ml_dsa_sign_core.c` | Computes the low bits of `w - c*s2` and checks a secret-derived norm. Full traversal reduces position-dependent rejection timing. | Marked `CT review`; reported scope, individual results unavailable. |
| `ml_dsa_get_h()` | `ml_dsa_sign_core.c` | Computes `c*t0`, derives hints, accumulates their weight and encodes sparse positions. Particularly important because output addresses depend on intermediate hint values. | Reported scope; no passing result established; residual cache/timing concern remains. |

The four explicitly marked serialization helpers and the two context-reconstruction helpers are exposed together by `ML_DSA_DUDECT_TEST`. The NTT family and other internal primitives can be exercised through suitable wrappers or their callers.

### 4.3 Reported regression observations

- Following the replacement of `pack_s1_and_s2_44_87()`, the developer reported stress/key-generation regression testing and dudect runs with both GCC and Clang. The reported t-statistics did not exceed 4, and timing leakage was not detected in those runs.
- The source comment in `ml_dsa_get_z()` records that previous timing leakage was no longer observed after removal of early exits. This is a regression observation, not a formal proof.

No exact sample counts, raw traces, CPU model, compiler versions, flags, per-function maximum statistics or full pass/fail matrix were supplied with this review. The observation for the packing regression must not be generalized to every function, parameter set, or supported platform. No new timing experiments were performed for this document.

### 4.4 Additional review targets and transitive coverage

| Function or group | Security relevance and recommended coverage |
| --- | --- |
| `ml_dsa_get_sk()`, `pack_t0()`, `unpack_t0()` | Secret-key export/import, inverse NTT and fixed-width encoding of secret coefficients. Review and test end-to-end export and both `t0` helpers; separate dudect execution is not documented. |
| `ml_dsa_montgomery_reduce()`, `ml_dsa_barrett_reduce()`, `ml_dsa_canonicalize()`, `ml_dsa_freeze()` | Arithmetic shared by the NTT, decomposition and signing checks. Test boundary inputs and inspect generated code. |
| `create_t0_t1()` | Secret-dependent Power2Round arithmetic; exercise through key reconstruction or in isolation. |
| `get_rho_double_prime()`, `ml_dsa_expand_mask()` | Derive and expand secret ephemeral signing material with SHAKE256. Isolate cryptographic processing from entropy-provider timing. |
| `ml_dsa_get_w1()`, `ml_dsa_get_c()`, `pack_for_c_44()`, `pack_for_c_65_87()` | Process intermediate `w1` and challenge material, including rejected attempts. The signing branch of `ml_dsa_get_w1()` receives `h == NULL`. |
| `ml_dsa_get_poly_c()` | SampleInBall uses rejection sampling and challenge-dependent memory accesses. A rejected attempt's challenge is not necessarily public. |
| `keccak_f1600()`, `shake_absorb()`, `shake_squeeze()`, SHAKE wrappers | Operate on secret-derived sponge states. Source uses fixed round schedules and public length-based indexing, but target-specific code inspection remains relevant. |
| `ml_dsa_sign()` | End-to-end coverage of rejection-stage timing, attempt counts and interactions between primitives. A component-level test cannot replace this experiment. |

These are review or recommended test targets, not additional claims of completed standalone dudect runs.

### 4.5 Why public-data operations are not primary secret-timing targets

`ml_dsa_verify()`, `ml_dsa_unpack_c_z()`, `ml_dsa_unpack_h()`, `ml_dsa_unpack_pk()` and `ml_dsa_get_c_prime()` process public signature and public-key data in ordinary verification. Early rejection of malformed signatures and early mismatch in the final challenge comparison therefore do not directly expose a private signing key. Similarly, `get_full_matrix()` rejection-samples the public seed `rho`.

These functions still require correctness, bounds, malformed-input, concurrency and resource-exhaustion testing. Verification timing and memory retention may also matter when the message is confidential or when an application requires uniform error behavior. Public-data classification is not a general exemption from security testing.

## 5. Complementary testing

Known-answer tests establish agreement with expected algorithm outputs for the covered vectors and modes. Sanitizers and stress tests can identify memory errors, undefined behavior, races and lifetime problems within exercised paths. They do not substitute for timing tests or establish exhaustive safety. Conversely, dudect does not check mathematical correctness, memory bounds or thread synchronization.

For release evidence, retain the test harness, exact source revision, compiler versions and flags, target architecture and CPU, parameter set, matrix mode, input-class definitions, measurement count, maximum absolute t-statistic, and results of independent repeated runs. Include the corresponding KAT, sanitizer, and stress-test logs separately. Test-only and production build differences, including inlining and link-time optimization, should be accounted for.

## 6. Review of data-dependent operations and their security rationale

Four functions contain data-dependent control flow or memory accesses that are retained in the current implementation. The presence of such behavior is not, by itself, evidence that an attacker can recover secret coefficients, a secret seed, or a signing key. The relevant question is what information the observable behavior actually reveals and whether that information is correlated with protected values.

The following analysis distinguishes observable execution behavior from disclosure of intermediate values and from exploitable secret-key leakage. It applies to the timing and memory-access threat model in Section 2. No exploitable secret-key disclosure attributable solely to the identified behavior has been established in this review. This is a source-level assessment, not a proof of leakage independence or a report of new timing experiments.

### 6.1 Sparse hint generation — `ml_dsa_get_h()`

This function implements hint generation and sparse hint encoding during signing (FIPS 204, Algorithms 7, 20 and 39). It is called only after the candidate response `z` and the low-order component `r0` have passed their respective norm checks.

The function processes all `k * 256` coefficients, irrespective of the rejection result. It accumulates violations of the bound on `c*t0` and of the maximum hint weight `omega` rather than returning immediately. The address `out[omega_counter]`, however, depends on the cumulative number of generated hints. The counter is reset after a rejection condition is detected, so the sequence of addresses can also depend on when such a condition occurs.

The information exposed by this particular address pattern is related to the generation of the sparse hint vector, its cumulative weight and the rejection condition. It is not a direct readout of the coefficients of `s1`, `s2`, `t0`, or the secret seed `K`. For accepted signing attempts, the final hint vector is explicitly included in the public signature; ordinary hint positions and weights therefore do not constitute secret signature components. An execution trace can nevertheless contain more information than the final encoded hints, including the point at which a rejection condition was detected.

There is also a relevant algorithmic distinction. The security proof of Dilithium does not require the low-order public-key component `t0` to remain unknown to the attacker: the underlying security analysis can be formulated with the uncompressed vector `t = A*s1 + s2` available. This observation is discussed in *Uncompressing Dilithium's public key* (https://eprint.iacr.org/2024/1373). It supports distinguishing operations involving `t0` from those involving the private short vectors `s1` and `s2`. It does not establish that all intermediate computations involving `t0` are safe to disclose, particularly in combination with other side-channel observations.

For rejected attempts, the hint vector is not part of the public signature. Consequently, public disclosure of accepted hints cannot alone justify disclosure of rejected hints or of the reset pattern. However, no concrete relationship demonstrating recovery of protected key material from this function's sparse-output address pattern alone has been established here. The function is therefore retained as an explicitly documented data-dependent operation, rather than described as either strictly constant-time or a demonstrated vulnerability.

### 6.2 Signing rejection stages — `ml_dsa_sign()`

ML-DSA signing uses a rejection-sampling loop (FIPS 204, Algorithm 7). Each iteration generates a new ephemeral mask `y`, computes a candidate challenge and response, and checks the required bounds before releasing a signature. The implementation retries if `ml_dsa_get_z()`, `ml_dsa_get_r0()` or `ml_dsa_get_h()` reports rejection.

The total number of iterations is variable. Moreover, an early rejection at the `z` stage avoids computing the later stages, and rejection at the `r0` stage avoids hint generation. Timing can therefore reveal not only the number of attempts but potentially the stage at which a candidate was rejected.

A distinction must be made between rejection of a complete vector and rejection at an individual coefficient. In `ml_dsa_get_z()` and `ml_dsa_get_r0()`, all coefficients are processed before returning the aggregate rejection result. The signing loop acts on that result without intentionally exposing the position or value of an individual coefficient that violated a bound. This removes the direct source-level early-exit pattern that would otherwise reveal the position of the first violation.

The response rejection check also has a useful idealized statistical property. For a fixed challenge `c` and a fixed short secret vector `s1`, the shift `c*s1` has coefficients bounded in absolute value by `beta`. If the mask coefficients are independently and uniformly sampled from the specified interval and the challenge is treated as independent of that mask in the analysis, the accepted response interval is contained in every shifted mask interval. Its size is the same for every permissible shift. Under those assumptions, the probability of the aggregate `z` rejection event does not depend on the value of the shift. This illustrates why observing rejection alone is not equivalent to observing the rejected response coefficients.

The actual challenge is derived from the mask-dependent commitment, and later rejection stages involve additional intermediate values. The idealized argument for the `z` check does not prove independence of the entire sequence of stage-specific outcomes for an actual SHAKE-based implementation. Nor does the fact that rejection sampling is specified by FIPS 204 guarantee that arbitrary additional observations of rejected attempts are safe.

No direct disclosure of secret coefficient values follows merely from observing the retry count or stage reached, and no practical key-recovery result based solely on this implementation's stage timing has been established here. The variable signing time is therefore documented as an algorithm-related property whose detailed leakage behavior remains distinct from the fixed-traversal arithmetic of the individual checks. Strict constant-time execution of the complete signing routine is not claimed.

### 6.3 Secret coefficient sampling — `get_rho_K_s1_s2()`

This function derives `rho`, `rho_prime` and `K` from the key-generation seed and uses SHAKE256 to sample the short secret vectors `s1` and `s2` (FIPS 204, Algorithms 6, 15, 31 and 33). Its sampling loop consumes four-bit candidates and accepts or rejects them according to the public parameter `eta`.

For each candidate, the implementation computes an acceptance flag, writes a candidate coefficient at `ptr[count_coef]` and increments `count_coef` only when the candidate is accepted. The coefficient transformation itself does not require a source-level branch on which valid coefficient was generated. The write index and loop termination nevertheless depend on the acceptance history. An observer of this behavior could potentially distinguish acceptance from rejection, including the number and positions of rejected candidates.

The important property is that the acceptance history does not distinguish among the possible accepted coefficients in the ideal uniform-stream model:

| Secret coefficient | Accepted nibble values (`eta = 2`, ML-DSA-44/87) |
| --- | --- |
| +2 | 0, 5, 10 |
| +1 | 1, 6, 11 |
| 0 | 2, 7, 12 |
| -1 | 3, 8, 13 |
| -2 | 4, 9, 14 |

Nibble 15 is rejected. Each valid coefficient corresponds to exactly three of the fifteen accepted nibble values. For an independently uniform four-bit candidate, the conditional probability of each accepted coefficient is therefore `3/15 = 1/5`, regardless of how many preceding candidates were rejected.

For ML-DSA-65 (`eta = 4`), nibbles 0 through 8 are accepted and mapped to `4 - nibble`, giving the nine coefficients from +4 to -4. Nibbles 9 through 15 are rejected. Each valid coefficient corresponds to exactly one accepted nibble, giving a conditional probability of `1/9`.

More generally, for independent uniform candidates and a fixed parameter set, let `S` denote the sequence of accepted coefficients and `R` the complete sequence of acceptance and rejection flags up to completion of sampling. The conditional distribution of `S` given `R` remains the same as its unconditional distribution. Hence `I(S; R) = 0` in this idealized model: even knowledge of the entire acceptance history does not distinguish among the accepted coefficient values. This is the mathematical rationale for retaining the sampler's acceptance-dependent indexing rather than treating the rejection history itself as a direct coefficient leak.

This argument is specific to the information carried by the acceptance flags. In ML-DSA-44/87, rejection does reveal that a particular XOF nibble was 15; in ML-DSA-65, it reveals that the nibble belonged to the range 9 through 15. The actual stream is deterministic given `rho_prime`, so the trace is partial information about a secret-derived stream and can in principle constrain candidate seeds. The uniform-stream calculation does not establish zero information about `rho_prime` or the original seed `xi`, nor does it cover operand-value leakage, compiler transformations or physical side channels. No practical seed-recovery or coefficient-recovery mechanism from the identified acceptance trace alone has been established in this review.

### 6.4 Challenge sampling — `ml_dsa_get_poly_c()`

This function implements `SampleInBall` (FIPS 204, Algorithm 29). Given the challenge digest `c_tilde`, it uses SHAKE256, rejection sampling and a partial shuffle to construct a polynomial `c` of fixed weight `tau`, with nonzero coefficients equal to +1 or -1.

Its execution includes a variable number of candidate draws and challenge-dependent accesses to `poly_c[j]`. These operations depend on the challenge digest, not directly on `s1`, `s2`, `t0` or `K`. For a fixed `c_tilde` and parameter set, the sampler's output and the source-level access pattern are determined without consulting those key components.

During verification, `c_tilde` is provided by the public signature. During successful signing, the digest of the accepted attempt is also part of the public signature. An observer who knows that digest can reproduce the sampler's behavior without access to the private key. Therefore, this challenge-dependent behavior in verification and in the accepted signing attempt does not reveal additional secret-key information through the sampling pattern itself.

During rejected signing attempts, the digest is not released. Although challenge generation does not directly multiply by the private short vectors, it depends on the ephemeral mask through `w = A*y`, and that mask is derived from secret signing material. The challenge from a rejected attempt cannot therefore be classified as public without qualification. Its leakage may become relevant in combination with observations of the corresponding rejected response `z` or other sensitive intermediate computations.

This distinction is supported by the published work *Rejected Signatures' Challenges Pose New Challenges: Key Recovery of CRYSTALS-Dilithium via Side-Channel Attacks* (https://eprint.iacr.org/2025/214), which demonstrates key recovery using combined leakage concerning rejected challenges and responses in a physical power-analysis setting. Such a result is not a demonstration of key recovery from this implementation's challenge-sampling timing or memory-access pattern alone. It does, however, justify retaining a clear distinction between accepted and rejected challenges and avoiding a blanket claim that challenge leakage is harmless.

A standalone timing test can detect dependence on the challenge digest but cannot establish whether that dependence is exploitable in combination with other leakage. No direct secret-key disclosure attributable solely to the identified sampling pattern has been established here.

### 6.5 Other implementation considerations

The preceding rationale does not replace normal implementation assurance. Compiler-generated code should be checked when changing compilers, optimization settings or targets. Candidate signature bytes must not be consumed unless signing succeeds; the caller is responsible for discarding output on failure. Explicit zeroization and context ownership are described in Section 3.4, and the concurrency contract is described in Section 3.5. The supplied SHAKE byte layout assumes little-endian lanes, and signed shifts and narrowing conversions require validation on supported targets. These considerations are separate from the four data-dependent operations discussed above.

### 6.6 Author's position and openness to further review

The four functions discussed in this section retain data-dependent behavior for which the security rationale depends on the nature of the observable information and the assumed threat model. No exploitable secret-key leakage attributable solely to the identified execution patterns has been established in this review. Nevertheless, these functions remain open to discussion and further independent security analysis. Their current design is not presented as a formal constant-time guarantee.

The author welcomes objective evidence, reproducible measurements, sound cryptographic arguments and constructive criticism concerning the implementation or its leakage behavior. Should credible evidence demonstrate security-relevant secret leakage, or a weakness in the rationale presented above, the author will revisit the affected functions and implement constant-time alternatives, including fixed-address processing where necessary, with the resulting changes subjected to renewed correctness and leakage testing.

## 7. Security assessment

The implementation incorporates security-oriented measures: fixed-traversal arithmetic, removal of early exits in key signing checks, reusable workspaces, explicit secret cleanup, entropy-error propagation, input validation and atomic verification-slot ownership. The developer's selected timing tests target important secret-processing functions rather than treating only the public API as a black box.

The available evidence supports a limited statement that timing leakage was not detected in the specifically reported regression runs. It does not support a blanket claim that the library, key generation or signing is constant-time or immune to side-channel attacks. In particular, sparse hint generation, rejection stages, secret sampling and rejected challenge processing remain important assurance boundaries.

## References and source traceability

- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard* (2024), https://doi.org/10.6028/NIST.FIPS.204; Sections 3.4, 3.6, 5, 6 and 7; Algorithms 6, 7, 8, 20, 21, 24, 25, 29, 31, 32, 33, 34, 35 and 36; Appendix C.
- `ml_dsa.c`: public API, key import/export, signing control flow, verification-pool management and CT annotations.
- `ml_dsa_core_header.h`: arithmetic primitives, key/workspace structures and `ML_DSA_DUDECT_TEST` declarations.
- `ml_dsa_create_keys.c`, `ml_dsa_matrix.c`: key generation, Power2Round, matrix expansion and multiplication.
- `ml_dsa_sign_core.c`, `ml_dsa_sign_verify_common.c`, `ml_dsa_verify_core.c`: signing, shared sampling, encoding and verification operations.
- `ml_dsa_get_verify_mem.c`, `ml_dsa_userspace_port.c`, `ml_dsa.h`: memory allocation, synchronization, wiping, entropy and API contracts.
- `shake.c`, `keccak_1600.c`: SHAKE/SHA3 and Keccak-f[1600].
- Dudect: https://github.com/oreparaz/dudect (timing-leakage testing methodology).
- Developer-reported regression observations: GCC and Clang retests following the `pack_s1_and_s2_44_87()` replacement; no raw test artifacts attached to this review.
