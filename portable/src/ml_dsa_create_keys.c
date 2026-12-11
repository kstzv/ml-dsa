// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

// ML-DSA key generation and signing workspace allocation
#include "ml_dsa_core_header.h"

// Forward declarations.
struct ml_dsa_keys *ml_dsa_alloc_struct_keys(enum ml_dsa_level_k k, enum ml_dsa_level_l l);
void ml_dsa_destroy_struct_keys(struct ml_dsa_keys *ctx);
int get_rho_K_s1_s2(struct ml_dsa_keys *ctx, ml_dsa_entropy_fn entropy, bool get_seed, u8 *seed, size_t size_seed);
int create_t0_t1(struct ml_dsa_keys *ctx, s32 *t);

static inline void ml_dsa_pack_t1(u8 *out, const s32 *t);
	
// Allocate the key context and reusable signing workspace.
struct ml_dsa_keys *ml_dsa_alloc_struct_keys(enum ml_dsa_level_k k, enum ml_dsa_level_l l)
{
	struct ml_dsa_keys *ctx;
	ctx = ml_dsa_alloc(sizeof(struct ml_dsa_keys));
	if(!ctx) { goto err_1; }
	ml_dsa_memzero(ctx, sizeof(struct ml_dsa_keys));
	
	ctx->k = k;
	ctx->l = l;
	
	// Set eta and the encoded challenge length for the parameter set.
	if(ctx->k == ML_DSA_44_K && ctx->l == ML_DSA_44_L) { ctx->eta = ML_DSA_44_87_ETA; ctx->c_tilde_bytes = ML_DSA_32_BYTES; }
	else if(ctx->k == ML_DSA_65_K && ctx->l == ML_DSA_65_L) { ctx->eta = ML_DSA_65_ETA; ctx->c_tilde_bytes = ML_DSA_32_BYTES + 16; }
	else if(ctx->k == ML_DSA_87_K && ctx->l == ML_DSA_87_L) { ctx->eta = ML_DSA_44_87_ETA; ctx->c_tilde_bytes = ML_DSA_64_BYTES; }
	
	// Public key: rho (32 bytes) followed by k packed t1 polynomials.
	ctx->pk = ml_dsa_alloc(ML_DSA_32_BYTES + 320 * k);
	if(!ctx->pk) { goto err_2; }
	
	// Store s1 and s2 in a single contiguous allocation.
	ctx->s1 = ml_dsa_alloc((l * ML_DSA_N + k * ML_DSA_N) * sizeof(s32));
	if(!ctx->s1) { goto err_3; }
	ctx->s2 = ctx->s1 + l * ML_DSA_N;
	
	// Allocate the low-order part of the public-key vector.
	ctx->t0 = ml_dsa_alloc(k * ML_DSA_N * sizeof(s32));
	if(!ctx->t0) { goto err_4; }
	
	// Allocate the workspace descriptor before its backing buffers.
	ctx->workspace = ml_dsa_alloc(sizeof(struct ml_dsa_workspace));
	if(!ctx->workspace) { goto err_5; }
	ml_dsa_memzero(ctx->workspace, sizeof(struct ml_dsa_workspace));
	
	size_t size_s32 = k * ML_DSA_N * sizeof(s32); 	  // Temporary vector (k polynomials).
	size_s32 += k * ML_DSA_N * sizeof(s32); 		  // Vector w (k polynomials).
	size_s32 += l * ML_DSA_N * sizeof(s32); 		  // Vector y (l polynomials).
	size_s32 += ML_DSA_N * sizeof(s32); 		  	  // Challenge polynomial c.
	#if ML_DSA_FULL_MATRIX_BUFFER_SIGN
	size_s32 += k * l * ML_DSA_N * sizeof(s32);       // Optional pre-expanded matrix A.
	#endif
	// Partition one allocation into polynomial and matrix buffers.
	ctx->workspace->temp_vector_buffer = ml_dsa_alloc(size_s32);
	if(!ctx->workspace->temp_vector_buffer) { goto err_6; }
	ctx->workspace->vect_w = ctx->workspace->temp_vector_buffer + (k * ML_DSA_N);
	ctx->workspace->vect_y = ctx->workspace->vect_w + (k * ML_DSA_N);
	ctx->workspace->poly_c = ctx->workspace->vect_y + (l * ML_DSA_N);
	#if ML_DSA_FULL_MATRIX_BUFFER_SIGN
	ctx->workspace->full_matrix_buffer_sing = ctx->workspace->poly_c + ML_DSA_N;
	#endif
	ml_dsa_memzero(ctx->workspace->temp_vector_buffer, size_s32);
	
	// Allocate reusable byte scratch space.
	ctx->workspace->scratch_buffer = ml_dsa_alloc(ML_DSA_SIZE_SCRATCH_BUFFER);
	if(!ctx->workspace->scratch_buffer) { goto err_7; }
	
	// Allocate the SHAKE context and its Keccak state separately.
	ctx->workspace->shake = ml_dsa_alloc(sizeof(struct ml_dsa_shake_ctx));
	if(!ctx->workspace->shake) { goto err_8; }
	
	u64 *temp_mem_keccak = ml_dsa_alloc(ML_DSA_SIZE_MEM_KECCAK * sizeof(u64));
	if(ml_dsa_shake_ctx_get_mem(ctx->workspace->shake, temp_mem_keccak, ML_DSA_SIZE_MEM_KECCAK) != 0) { goto err_9; }
	ml_dsa_shake_ctx_zero(ctx->workspace->shake);
	
	return ctx;
	
	// Unwind partial allocations in reverse order.
	err_9:
		ml_dsa_free(ctx->workspace->shake);
	err_8:
		ml_dsa_free(ctx->workspace->scratch_buffer);
	err_7:
		ml_dsa_free(ctx->workspace->temp_vector_buffer);
	err_6:
		ml_dsa_free(ctx->workspace);
	err_5:
		ml_dsa_free(ctx->t0);
	err_4:
		ml_dsa_free(ctx->s1);
	err_3:
		ml_dsa_free(ctx->pk);
	err_2:
		ml_dsa_free(ctx);
	err_1:
		return NULL;
}

// Derive rho, K, s1 and s2 from the key-generation seed.
// Processes secret-dependent data.
int get_rho_K_s1_s2(struct ml_dsa_keys *ctx, ml_dsa_entropy_fn entropy, bool get_seed, u8 *seed, size_t size_seed)
{
	if(get_seed == 1 && (!seed || size_seed != ML_DSA_32_BYTES)) { return ML_DSA_EINVAL; }
	if(!ctx) { return ML_DSA_EINVAL; }
	// Seed with parameter-set suffix and expanded seed material.
	u8 first_seed[ML_DSA_32_BYTES + 2];
	u8 out_first_seed[ML_DSA_32_BYTES * 2 + ML_DSA_64_BYTES];
	
	// Use an imported seed, system entropy or caller-provided entropy.
	if(get_seed == 1) 
	{ 
		memcpy(first_seed, seed, ML_DSA_32_BYTES); 
	}else if(entropy == NULL)
	{ 
		if(ml_dsa_entropy(first_seed, ML_DSA_32_BYTES) != 0) 
		{ 
			ml_dsa_memzero(first_seed, ML_DSA_32_BYTES);
			return ML_DSA_SYSTEM_ENTROPY_FAILED; 
		} 
	}else
	{ 
		if(entropy(first_seed, ML_DSA_32_BYTES) != 0) 
		{ 
			ml_dsa_memzero(first_seed, ML_DSA_32_BYTES);
			return ML_DSA_CALLBACK_ENTROPY_FAILED; 
		} 
	}
	
	// Domain-separate the seed by the matrix dimensions k and l.
	first_seed[32] = ctx->k;
	first_seed[33] = ctx->l;
	
	// Expand xi || k || l into rho || rho_prime || K using SHAKE256.
	ml_dsa_shake_ctx_init(ctx->workspace->shake, out_first_seed, ML_DSA_32_BYTES * 2 + ML_DSA_64_BYTES, first_seed, ML_DSA_32_BYTES + 2);
	ml_dsa_shake256(ctx->workspace->shake);
	ml_dsa_shake_ctx_zero(ctx->workspace->shake);
	memcpy(ctx->rho, out_first_seed, ML_DSA_32_BYTES);
	memcpy(ctx->K, out_first_seed + ML_DSA_32_BYTES + ML_DSA_64_BYTES, ML_DSA_32_BYTES);
	
	// Prepare rho_prime || nonce for ExpandS (FIPS 204, Algorithm 33).
	u8 s1_s2_seed[ML_DSA_64_BYTES + 2];
	s1_s2_seed[65] = 0;
	memcpy(s1_s2_seed, out_first_seed + ML_DSA_32_BYTES, ML_DSA_64_BYTES);
	
	// Rejection thresholds for uniform sampling in [-eta, eta].
	u8 limit;
	if(ctx->eta == ML_DSA_44_87_ETA) { limit = 15; }
	else { limit = 9; }
	
	// Generate l polynomials for s1, followed by k polynomials for s2.
	for(u8 i = 0; i < ctx->k + ctx->l; i++)
	{
		// Use a distinct little-endian nonce for each polynomial.
		s1_s2_seed[64] = i;
		
		ml_dsa_shake_ctx_zero(ctx->workspace->shake);
		ml_dsa_shake_ctx_init(ctx->workspace->shake, ctx->workspace->scratch_buffer, ML_DSA_SIZE_SCRATCH_BUFFER, s1_s2_seed, ML_DSA_64_BYTES + 2);
		ml_dsa_shake256(ctx->workspace->shake);
		
		// Select the destination polynomial in the contiguous secret buffer.
		s32 *ptr;
		if(i < ctx->l) { ptr = ctx->s1 + ML_DSA_N * i; }
		else { ptr = ctx->s2 + (i - ctx->l) * ML_DSA_N; }
		
		// Rejection-sample nibbles (FIPS 204, Algorithms 15 and 31).
		size_t count_coef, count_buff;
		count_coef = 0;
		count_buff = 0;
		while(count_coef < ML_DSA_N)
		{
			u8 val_0;
			u8 val_1;
			val_0 = ctx->workspace->scratch_buffer[count_buff] & 0x0F;
			val_1 = ctx->workspace->scratch_buffer[count_buff] >> 4;
			
			// For eta = 2, reduce accepted nibbles modulo 5.
			if(ctx->eta == ML_DSA_44_87_ETA)
			{
				u8 accepted = (u8)(val_0 < limit);
				val_0 = val_0 - (205 * val_0 >> 10) * 5;
				s32 coef = 2 - (s32)val_0;
				ptr[count_coef] = coef * (s32)accepted;
				count_coef += accepted;
			}else if(ctx->eta == ML_DSA_65_ETA)
			{
				u8 accepted = (u8)(val_0 < limit);
				s32 coef = 4 - (s32)val_0;
				ptr[count_coef] = coef * (s32)accepted;
				count_coef += accepted;
			}

			// Stop before processing the second nibble if the polynomial is full.
			if(count_coef == ML_DSA_N) { break; }

			if(ctx->eta == ML_DSA_44_87_ETA)
			{
				u8 accepted = (u8)(val_1 < limit);
				val_1 = val_1 - (205 * val_1 >> 10) * 5;
				s32 coef = 2 - (s32)val_1;
				ptr[count_coef] = coef * (s32)accepted;
				count_coef += accepted;
			}else if(ctx->eta == ML_DSA_65_ETA)
			{
				u8 accepted = (u8)(val_1 < limit);
				s32 coef = 4 - (s32)val_1;
				ptr[count_coef] = coef * (s32)accepted;
				count_coef += accepted;
			}
			
			count_buff++;
			// Squeeze more bytes when the current XOF block is exhausted.
			if(count_buff >= ML_DSA_SIZE_SCRATCH_BUFFER) 
			{ 
				ml_dsa_shake256(ctx->workspace->shake); 
				count_buff = 0; 
			}
		}
	}
	
	// Wipe temporary seed material.
	ml_dsa_memzero(first_seed, ML_DSA_32_BYTES + 2);
	ml_dsa_memzero(out_first_seed, ML_DSA_32_BYTES * 2 + ML_DSA_64_BYTES);
	ml_dsa_memzero(s1_s2_seed, ML_DSA_64_BYTES + 2);
	
	return 0;
}

// Power2Round (FIPS 204, Algorithm 35): split t into t1 and t0.
// Processes secret-dependent data; t1 is stored in vect_w.
int create_t0_t1(struct ml_dsa_keys *ctx, s32 *t)
{
	if(!ctx || !t || !ctx->t0 || !ctx->workspace->vect_w) { return ML_DSA_EINVAL; }
	
	for(size_t j = 0; j < ctx->k; j++)
	{
		s32 *temp_t0 = ctx->t0 + ML_DSA_N * j;
		s32 *temp_t1 = ctx->workspace->vect_w + ML_DSA_N * j;
		s32 *temp_t = t + ML_DSA_N * j;
		for(size_t i = 0; i < ML_DSA_N; i++)
		{
			// Canonicalize modulo q before splitting at d = 13.
			s32 val = ml_dsa_barrett_reduce(temp_t[i]);
			val += (val >> 31) & ML_DSA_Q;
			temp_t1[i] = (val + 4095) >> 13;
			temp_t0[i] = val - (temp_t1[i] << 13);
		}
	}
	
	return 0;
}
	
// Encode pk = rho || t1 and compute tr = SHAKE256(pk, 64 bytes).
int ml_dsa_create_public_data(struct ml_dsa_keys *ctx)
{
    if (!ctx || !ctx->workspace->vect_w) { return ML_DSA_EINVAL; }

    memcpy(ctx->pk, ctx->rho, ML_DSA_32_BYTES);
    u8 *out = ctx->pk + ML_DSA_32_BYTES;

    for (size_t j = 0; j < ctx->k; j++) 
    {
        ml_dsa_pack_t1(out, ctx->workspace->vect_w + j * ML_DSA_N);
        out += 320;
    }
    
    ml_dsa_shake_ctx_zero(ctx->workspace->shake);
	ml_dsa_shake_ctx_init(ctx->workspace->shake, ctx->tr, ML_DSA_64_BYTES, ctx->pk, ML_DSA_32_BYTES + ctx->k * 320);
	ml_dsa_shake256(ctx->workspace->shake);

    return 0;
}	
	
// Pack four 10-bit t1 coefficients into five bytes (320 bytes per polynomial).
static inline void ml_dsa_pack_t1(u8 *out, const s32 *t)
{
    for (size_t i = 0; i < ML_DSA_N / 4; i++) 
    {
        u32 t0 = (u32)t[4*i + 0];
        u32 t1 = (u32)t[4*i + 1];
        u32 t2 = (u32)t[4*i + 2];
        u32 t3 = (u32)t[4*i + 3];

        out[5*i + 0] = (u8)(t0);
        out[5*i + 1] = (u8)((t0 >> 8) | (t1 << 2));
        out[5*i + 2] = (u8)((t1 >> 6) | (t2 << 4));
        out[5*i + 3] = (u8)((t2 >> 4) | (t3 << 6));
        out[5*i + 4] = (u8)(t3 >> 2);
    }
}
