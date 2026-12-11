// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

// Internal ML-DSA types, parameters and arithmetic primitives.
#ifndef ML_DSA_CORE_HEADER_H
#define ML_DSA_CORE_HEADER_H


// FIPS 204 parameters and implementation limits.
// Seed and digest lengths in bytes.
#define ML_DSA_32_BYTES 32
#define ML_DSA_64_BYTES 64

// Secret sampling bounds (eta).
#define ML_DSA_44_87_ETA 2
#define ML_DSA_65_ETA    4

// Ring modulus and polynomial degree.
#define ML_DSA_Q 8380417
#define ML_DSA_N 256

// Power2Round parameters.
#define ML_DSA_D                  13
#define ML_DSA_POWER2ROUND_BASE   (1 << ML_DSA_D)
#define ML_DSA_POWER2ROUND_HALF   (1 << (ML_DSA_D - 1))

// Rejection bounds (beta).
#define ML_DSA_44_BETA 78
#define ML_DSA_65_BETA 196
#define ML_DSA_87_BETA 120

// Maximum hint weights (omega).
#define ML_DSA_OMEGA_44 80
#define ML_DSA_OMEGA_65 55
#define ML_DSA_OMEGA_87 75

// Mask sampling bounds (gamma1).
#define ML_DSA_44_GAMMA1          (1U << 17)
#define ML_DSA_65_87_GAMMA1       (1U << 19)

// Encoded z coefficient widths in bits.
#define ML_DSA_44_GAMMA1_BITS         18
#define ML_DSA_65_87_GAMMA1_BITS      20

// Packed z polynomial sizes in bytes.
#define ML_DSA_44_POLYZ_PACKED_BYTES    576
#define ML_DSA_65_87_POLYZ_PACKED_BYTES 640

// High/low-bit decomposition bounds (gamma2).
#define ML_DSA_44_GAMMA2    	 ((ML_DSA_Q - 1) / 88)
#define ML_DSA_65_87_GAMMA2 	 ((ML_DSA_Q - 1) / 32)
#define ML_DSA_Q_HALF_MINUS_ONE  ((ML_DSA_Q - 1) / 2) // (q - 1) / 2 = 4190208

// Encoded signature sizes in bytes.
#define ML_DSA_44_SIZE_SIG 2420
#define ML_DSA_65_SIZE_SIG 3309
#define ML_DSA_87_SIZE_SIG 4627

// Encoded public-key sizes in bytes.
#define ML_DSA_44_SIZE_PK 1312
#define ML_DSA_65_SIZE_PK 1952
#define ML_DSA_87_SIZE_PK 2592

// Encoded secret-key sizes in bytes.
#define ML_DSA_44_SIZE_SK 2560
#define ML_DSA_65_SIZE_SK 4032
#define ML_DSA_87_SIZE_SK 4896

// Scratch space and message context limits.
#define ML_DSA_SIZE_SCRATCH_BUFFER 1088
#define ML_DSA_SIZE_MAX_CONTEXT    255
#define ML_DSA_PREHASH_OID_SIZE    10 // Fixed OID prefix; the final byte selects the hash.

// ML-DSA error codes.
#define ML_DSA_EINVAL                  22
#define ML_DSA_ENOMEM                  12
#define ML_DSA_EAGAIN          		   11
#define ML_DSA_SYSTEM_ENTROPY_FAILED   134
#define ML_DSA_CALLBACK_ENTROPY_FAILED 135
#define ML_DSA_EBADSIG                 136

// Maximum verification pool size.
#define MAX_NUMBER_SLOTS 128

// Optional pre-expanded verification matrix.
#ifndef ML_DSA_FULL_MATRIX_BUFFER
#define ML_DSA_FULL_MATRIX_BUFFER 0
#endif

// Optional pre-expanded signing matrix.
#ifndef ML_DSA_FULL_MATRIX_BUFFER_SIGN
#define ML_DSA_FULL_MATRIX_BUFFER_SIGN 0
#endif

// Platform port selection.
#if defined(USERSPACE)

#include <ml_dsa_userspace_port.h>

#elif defined(LINUX_KERNEL)

#include "ml_dsa_linux_kernel_port.h"

// #define shake_ctx       ml_dsa_shake_ctx
// #define shake128        ml_dsa_shake128
// #define shake256        ml_dsa_shake256
// #define shake_squeeze   ml_dsa_shake_squeeze
// #define sha3_224        ml_dsa_sha3_224
// #define sha3_256        ml_dsa_sha3_256
// #define sha3_384        ml_dsa_sha3_384
// #define sha3_512        ml_dsa_sha3_512

// #define shake_ctx_get_mem ml_dsa_shake_ctx_get_mem
// #define shake_ctx_init    ml_dsa_shake_ctx_init
// #define shake_ctx_zero    ml_dsa_shake_ctx_zero
// #define shake_absorb      ml_dsa_shake_absorb
// #define shake_finalize    ml_dsa_shake_finalize
// #define sha_finalize      ml_dsa_sha_finalize

#elif defined(FREERTOS)

#include "ml_dsa_freertos_port.h"

#else
#error "No ML-DSA port selected."
#endif // Platform port selection

// Injected randomness for known-answer tests.
#if defined(TEST_EX) || defined(TEST_IN)
extern u8 test_rnd[ML_DSA_32_BYTES];
#endif

// Internal test vectors with optional externally supplied mu.
#if defined(TEST_IN)
#define MSG_MAX_SIZE    8192
extern u8 test_mes_prime[MSG_MAX_SIZE];
extern u8 test_mu[ML_DSA_64_BYTES];
extern bool external_mu;
#endif

// Optional SHA-2 prehash backends.
#if defined(SHA2_32)

#include "sha2_32.h"

#endif

#if defined(SHA2_64)

#include "sha2_64.h"

#endif

// Keccak-f[1600] state size in 64-bit words.
#include "shake.h"
#define ML_DSA_SIZE_MEM_KECCAK 25

// Expose internal functions for dudect testing.
#if defined(ML_DSA_DUDECT_TEST)
    #define STATIC
    #define STATIC_INLINE
#else
    #define STATIC static
    #define STATIC_INLINE static inline
#endif


// Common DER-encoded hash OID prefix (excluding the final byte).
static const u8 oid_hash_base[10] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02 };

// Prehash algorithm identifiers.
// 0 - Pure ML-DSA (no prehash)
// 1 - SHAKE128
// 2 - SHAKE256
// 3 - SHA3-224
// 4 - SHA3-256
// 5 - SHA3-384
// 6 - SHA3-512
// 7 - SHA2-224
// 8 - SHA2-256
// 9 - SHA2-384
// 10 - SHA2-512
// 11 - SHA2-512-224
// 12 - SHA2-512-256

// Entropy callback: fill len bytes at buf; return 0 on success.
// Return nonzero on failure.
typedef int (*ml_dsa_entropy_fn)(void *buf, size_t len);

// Platform memory allocation hooks.
extern void *ml_dsa_alloc(size_t size_alloc);
extern void ml_dsa_free(void *ptr);

// Platform memory wipe and entropy hooks.
extern void ml_dsa_memzero(void *ptr, size_t len);
extern int ml_dsa_entropy(void *buf, size_t len);

// Platform-specific error handling.
struct ml_dsa_keys *err_ml_dsa_create_keys(const int err);
int err_ml_dsa_sign(const int err);
int err_ml_dsa_verify(const int err);
struct ml_dsa_verify_ctx *err_ml_dsa_alloc_verify_pool(const int err);
int err_ml_dsa_get_pk(const int err);
int err_ml_dsa_get_sk(const int err);
struct ml_dsa_keys *err_ml_dsa_create_keys_object_from_imported_sk(const int err);

// Atomic verification slot management.
bool ml_dsa_try_acquire_slot(ml_dsa_atomic_t *slot);
void ml_dsa_release_slot(ml_dsa_atomic_t *slot);
void ml_dsa_atomic_init_slot(ml_dsa_atomic_t *slot);

// Parameter-set matrix dimensions (k rows, l columns).
enum ml_dsa_level_k {
	ML_DSA_44_K = 4,
	ML_DSA_65_K = 6,
	ML_DSA_87_K = 8,
};

// Matrix column counts by parameter set.
enum ml_dsa_level_l {
	ML_DSA_44_L = 4,
	ML_DSA_65_L = 5,
	ML_DSA_87_L = 7,
};

// Reusable signing scratch space; polynomial pointers may alias one allocation.
struct ml_dsa_workspace {
	// Base of the contiguous polynomial workspace.
	s32 *temp_vector_buffer;
	// Matrix-vector product w.
	s32 *vect_w;
	// Mask vector y (reused for z).
	s32 *vect_y;
	// Challenge polynomial c.
	s32 *poly_c;
	#if ML_DSA_FULL_MATRIX_BUFFER_SIGN
	// Cached public matrix in the NTT domain.
	s32 *full_matrix_buffer_sing;
	#endif
	u8 deterministic;
	// Per-signature mask seed and message representative.
	u8 rho_double_prime[ML_DSA_64_BYTES];
	u8 mu[ML_DSA_64_BYTES];
	u8 *scratch_buffer; // Byte scratch space (ML_DSA_SIZE_SCRATCH_BUFFER bytes).
	struct ml_dsa_shake_ctx *shake;
	size_t len_messege;
};

// Key material and reusable signing workspace.
struct ml_dsa_keys {
	enum ml_dsa_level_k k;   // Matrix row count.
	enum ml_dsa_level_l l;   // Matrix column count.
	u8 eta;                  // Secret coefficient bound.
	u8 c_tilde_bytes;        // Challenge digest length in bytes.
	u8 rho[ML_DSA_32_BYTES]; // Public matrix seed.
	u8 K[ML_DSA_32_BYTES];   // Secret seed for deriving rho_double_prime.
	u8 tr[ML_DSA_64_BYTES];  // 64-byte hash of the encoded public key.
	u8 *pk;      			 // Encoded public key.
	
	// Secret vectors s1 and s2 in the NTT domain (shared allocation).
	s32 *s1;                 
	s32 *s2;
	
	// Low bits of t in the NTT domain.
	s32 *t0;
	
	struct ml_dsa_workspace *workspace; // Reusable signing workspace.
};

// Per-slot verification state and scratch buffers.
struct ml_dsa_verify_workspace {
	ml_dsa_atomic_t is_free; // Atomic slot availability flag.
	// Link to the next workspace.
	struct ml_dsa_verify_workspace *next;
    enum ml_dsa_level_k k;
    enum ml_dsa_level_l l;

    // Challenge polynomial and reusable vector buffers.
    s32 *poly_c;
    s32 *temp_vector_1;
    s32 *temp_vector_2;
 
    #if ML_DSA_FULL_MATRIX_BUFFER
    #else
    // Public matrix seed when the full matrix is not cached.
    u8 rho[ML_DSA_32_BYTES];
    #endif
    
    // Public-key hash, message representative and challenge digest.
    u8 tr[ML_DSA_64_BYTES];
    u8 mu[ML_DSA_64_BYTES];
    u8 c_tilde[ML_DSA_64_BYTES];
    // Scratch space for decoding, matrix expansion and encoding.
    u8 *scratch_buffer;
    
    struct ml_dsa_shake_ctx *shake;
};

// Verification pool with optional fixed public-key data.
struct ml_dsa_verify_ctx {
	// Contiguous array of verification workspaces.
	struct ml_dsa_verify_workspace *work;
	size_t size_pool;
	// Whether the pool is bound to a public key.
	bool fixed_pk;
	// Cached scaled public-key vector in the NTT domain.
	s32 *t1;
	#if ML_DSA_FULL_MATRIX_BUFFER
    // Shared expanded public matrix.
    s32 *matrix_buffer;
    #endif
};
	

// Key generation and public-key encoding.
extern struct ml_dsa_keys *ml_dsa_alloc_struct_keys(enum ml_dsa_level_k k, enum ml_dsa_level_l l);
extern void ml_dsa_destroy_struct_keys(struct ml_dsa_keys *ctx);
extern int get_rho_K_s1_s2(struct ml_dsa_keys *ctx, ml_dsa_entropy_fn entropy, bool get_seed, u8 *seed, size_t size_seed);
extern int create_t0_t1(struct ml_dsa_keys *ctx, s32 *t);
extern int ml_dsa_create_public_data(struct ml_dsa_keys *ctx);

// Matrix expansion and NTT-domain matrix-vector multiplication.
extern int mult_matrix(const u8 *seed_matrix, s32 *vect, s32 *result, struct ml_dsa_shake_ctx *shake, u8 *scratch_buffer, enum ml_dsa_level_k k, enum ml_dsa_level_l l, s32 *full_matrix_buffer);
extern void get_full_matrix(u8 *rho, enum ml_dsa_level_k k, enum ml_dsa_level_l l, struct ml_dsa_shake_ctx *shake, s32 *matrix_buffer, u8 *scratch_buffer);


// Shared signing and verification primitives.
extern void get_mu(struct ml_dsa_shake_ctx *shake, u8 *mu, u8 *tr, const u8 *msg, size_t msg_len, const u8 *context, size_t context_len, u8 prehash);
extern void ml_dsa_get_w1(const s32 *w, s32 *w1, const u8 *h, enum ml_dsa_level_k k);
extern void ml_dsa_get_poly_c(s32 *poly_c, u8 *c, struct ml_dsa_shake_ctx *shake, enum ml_dsa_level_k k);

// Signing primitives.
extern int get_rho_double_prime(struct ml_dsa_keys *ctx, u8 deterministic, ml_dsa_entropy_fn entropy);
extern void ml_dsa_expand_mask(struct ml_dsa_keys *ctx, u32 kappa);
extern bool ml_dsa_get_z(struct ml_dsa_keys *ctx, u8 *out);
extern bool ml_dsa_get_r0(struct ml_dsa_keys *ctx);
extern bool ml_dsa_get_h(struct ml_dsa_keys *ctx, u8 *out);
extern void ml_dsa_get_c(struct ml_dsa_keys *ctx, u8 *c);
extern void ml_dsa_wipper_sign_struct(struct ml_dsa_workspace *workspace, enum ml_dsa_level_k k, enum ml_dsa_level_l l);

// Verification primitives.
extern int ml_dsa_unpack_c_z(struct ml_dsa_verify_workspace *ctx, const u8 *sig_msg);
extern void ml_dsa_unpack_pk(s32 * t1, const u8 *pk_msg, enum ml_dsa_level_k k);
extern int ml_dsa_unpack_h(struct ml_dsa_verify_workspace *ctx, const u8 *sign);
extern int ml_dsa_pack_w1(struct ml_dsa_verify_workspace *ctx);
extern int ml_dsa_get_c_prime(struct ml_dsa_verify_workspace *ctx);

// Verification workspace allocation and destruction.
extern struct ml_dsa_verify_workspace *ml_dsa_alloc_verify_works_struct(enum ml_dsa_level_k k, enum ml_dsa_level_l l, size_t number_slots);
extern void destructor_verify_works_struct(struct ml_dsa_verify_workspace *ctx, size_t size_pool);

// Barrett-style modular reduction.
// Reduction constants for q = 8380417.
// Processes secret-dependent values.
#define ML_DSA_BARRETT_ROUND 4194304
#define CONST_K   23
// Reduce using a rounded quotient approximation.
static inline s32 ml_dsa_barrett_reduce(s32 val)
{
	s32 temp = val + ML_DSA_BARRETT_ROUND;
	temp >>= CONST_K;
	temp *= ML_DSA_Q;
	return val - temp;
}

// Montgomery-form NTT twiddle factors in butterfly traversal order.
static const s32 ml_dsa_zetas_mont[ML_DSA_N] = {
    0,    25847, -2608894, -518909,   237124, -777960, -876248,   466468,
    1826347,  2353451, -359251, -2091905,  3119733, -2884855,  3111497,  2680103,
    2725464,  1024112, -1079900,  3585928, -549488, -1119584,  2619752, -2108549,
    -2118186, -3859737, -1399561, -3277672,  1757237, -19422,  4010497,   280005,
    2706023,    95776,  3077325,  3530437, -1661693, -3592148, -2537516,  3915439,
    -3861115, -3043716,  3574422, -2867647,  3539968, -300467,  2348700, -539299,
    -1699267, -1643818,  3505694, -3821735,  3507263, -2140649, -1600420,  3699596,
    811944,   531354,   954230,  3881043,  3900724, -2556880,  2071892, -2797779,
    -3930395, -1528703, -3677745, -3041255, -1452451,  3475950,  2176455, -1585221,
    -1257611,  1939314, -4083598, -1000202, -3190144, -3157330, -3632928,   126922,
    3412210, -983419,  2147896,  2715295, -2967645, -3693493, -411027, -2477047,
    -671102, -1228525, -22981, -1308169, -381987,  1349076,  1852771, -1430430,
    -3343383,   264944,   508951,  3097992,    44288, -1100098,   904516,  3958618,
    -3724342, -8578,  1653064, -3249728,  2389356, -210977,   759969, -1316856,
    189548, -3553272,  3159746, -1851402, -2409325, -177440,  1315589,  1341330,
    1285669, -1584928, -812732, -1439742, -3019102, -3881060, -3628969,  3839961,
    2091667,  3407706,  2316500,  3817976, -3342478,  2244091, -2446433, -3562462,
    266997,  2434439, -1235728,  3513181, -3520352, -3759364, -1197226, -3193378,
    900702,  1859098,   909542,   819034,   495491, -1613174, -43260, -522500,
    -655327, -3122442,  2031748,  3207046, -3556995, -525098, -768622, -3595838,
    342297,   286988, -2437823,  4108315,  3437287, -3342277,  1735879,   203044,
    2842341,  2691481, -2590150,  1265009,  4055324,  1247620,  2486353,  1595974,
    -3767016,  1250494,  2635921, -3548272, -2994039,  1869119,  1903435, -1050970,
    -1333058,  1237275, -3318210, -1430225, -451100,  1312455,  3306115, -1962642,
    -1279661,  1917081, -2546312, -1374803,  1500165,   777191,  2235880,  3406031,
    -542412, -2831860, -1671176, -1846953, -2584293, -3724270,   594136, -3776993,
    -2013608,  2432395,  2454455, -164721,  1957272,  3369112,   185531, -1207385,
    -3183426,   162844,  1616392,  3014001,   810149,  1652634, -3694233, -1799107,
    -3038916,  3523897,  3866901,   269760,  2213111, -975884,  1717735,   472078,
    -426683,  1723600, -1803090,  1910376, -1667432, -1104333, -260646, -3833893,
    -2939036, -2235985, -420899, -2286327,   183443, -976891,  1612842, -3545687,
    -554416,  3919660, -48306, -1362209,  3937738,  1400424, -846154,  1976782
};

// Montgomery reduction: compute val * 2^-32 modulo q.
static inline s32 ml_dsa_montgomery_reduce(s64 val)
{
	s32 t;

	t = (s32)((s64)(s32)val * 58728449);
	return (s32)((val - (s64)t * 8380417) >> 32);
}

// In-place forward NTT; processes secret-dependent values.
static inline void ml_dsa_ntt(s32 w[ML_DSA_N])
{
    size_t m = 0;
    s32 t;
    
    // Decimation-in-time butterflies.
    for (size_t len = 128; len > 0; len >>= 1)
    {
		for (size_t start = 0; start < ML_DSA_N; start += 2 * len)
		{
			 m++;
			 s32 z = ml_dsa_zetas_mont[m];
			 for (size_t j = start; j < start + len; ++j)
			 {
				 t = ml_dsa_montgomery_reduce((s64)z * (s64)w[j + len]);
				 w[j + len] = w[j] - t;
				 w[j] = w[j] + t;
			 }
		 }
	 }
}
 
// In-place inverse NTT with Montgomery scaling; processes secret-dependent values.
static inline void ml_dsa_intt(s32 w[ML_DSA_N])
{
    size_t m = 256;
    s32 t;
    
    // Inverse butterflies in reverse twiddle order.
    for (size_t len = 1; len < 256; len <<= 1)
    {
		for (size_t start = 0; start < ML_DSA_N; start += 2 * len)
		{
			 m--;
			 s32 z = -ml_dsa_zetas_mont[m];
			 for (size_t j = start; j < start + len; ++j)
			 {
				 t = w[j];
				 w[j] = t + w[j + len];
				 w[j + len] = t - w[j + len];
				 w[j + len] = ml_dsa_montgomery_reduce((s64)z * (s64)w[j + len]);
			 }
		 }
	 }
	 
	 // Apply inverse transform normalization and Montgomery scaling.
	 for(size_t i = 0; i < ML_DSA_N; i++)
	 {
		 w[i] = ml_dsa_montgomery_reduce(41978 *  (s64)w[i]);
	 }
}

// Map coefficients in [-q, q) to [0, q); processes secret-dependent values.
static inline void ml_dsa_canonicalize(s32 w[ML_DSA_N])
{
    for (size_t i = 0; i < ML_DSA_N; i++)
    {
        w[i] += (w[i] >> 31) & ML_DSA_Q;
    }
}

// FIPS 204, Algorithm 36: Decompose; processes secret-dependent values.
static inline void ml_dsa_decompose(s32 *r, s32 gamma2, s32 *r1, s32 *r0)
{
    s32 high = (*r + 127) >> 7;

    if (gamma2 == ML_DSA_65_87_GAMMA2) 
    {
        high = (high * 1025 + (1 << 21)) >> 22;
        high &= 15;
    }else 
    {
        high = (high * 11275 + (1 << 23)) >> 24;
        volatile s32 mask = (43 - high) >> 31;
		high ^= mask & high;
    }

    s32 low = *r - high * 2 * gamma2;
    low -= ((ML_DSA_Q_HALF_MINUS_ONE - low) >> 31) & ML_DSA_Q;

    if (r1 != NULL) { *r1 = high; }
	if (r0 != NULL) { *r0 = low; }
}				 

// Reduce a coefficient to its canonical representative modulo q.
static inline s32 ml_dsa_freeze(s32 val)
{
    val = ml_dsa_barrett_reduce(val);
    val += (val >> 31) & ML_DSA_Q;
    return val;
}	


// Expose selected internal helpers to dudect.
#ifdef ML_DSA_DUDECT_TEST

STATIC_INLINE size_t pack_s1_and_s2_65(const s32 *s, u8 *buffer, u8 lng_loops);
STATIC_INLINE size_t pack_s1_and_s2_44_87(const s32 *s, u8 *buffer, u8 lng_loops);
STATIC_INLINE size_t unpack_s1_and_s2_65(s32 *s, const u8 *buffer, u8 lng_loops);
STATIC_INLINE size_t unpack_s1_and_s2_44_87(s32 *s, const u8 *buffer, u8 lng_loops);

STATIC_INLINE int get_ctx_keys_from_seed(struct ml_dsa_keys *ctx);
STATIC_INLINE int get_ctx_keys_from_sk(struct ml_dsa_keys *ctx, u8 *sk_buffer);		

#endif	 

#endif // ML_DSA_CORE_HEADER_H
