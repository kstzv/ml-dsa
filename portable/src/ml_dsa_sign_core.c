// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

// Internal ML-DSA signing primitives.
#include "ml_dsa_core_header.h"

// Internal function declarations
int get_rho_double_prime(struct ml_dsa_keys *ctx, u8 deterministic, ml_dsa_entropy_fn entropy);
void ml_dsa_expand_mask(struct ml_dsa_keys *ctx, u32 kappa);
bool ml_dsa_get_z(struct ml_dsa_keys *ctx, u8 *out);
bool ml_dsa_get_r0(struct ml_dsa_keys *ctx);
bool ml_dsa_get_h(struct ml_dsa_keys *ctx, u8 *out);
void ml_dsa_get_c(struct ml_dsa_keys *ctx, u8 *c);
void ml_dsa_wipper_sign_struct(struct ml_dsa_workspace *workspace, enum ml_dsa_level_k k, enum ml_dsa_level_l l);

// Parameter-set-specific encoding helpers
static inline size_t pack_for_c_44(struct ml_dsa_keys *ctx);
static inline size_t pack_for_c_65_87(struct ml_dsa_keys *ctx);
static inline void pack_z_44(s32 *coefs, u8 *buffer);
static inline void pack_z_65_87(s32 *coefs, u8 *buffer);

// Derive rho'' = H(K || rnd || mu, 64). Handles secret data
int get_rho_double_prime(struct ml_dsa_keys *ctx, u8 deterministic, ml_dsa_entropy_fn entropy)
{
	// Start the hash input with the secret signing seed K
	memcpy(ctx->workspace->scratch_buffer, ctx->K, ML_DSA_32_BYTES);
	
	#if defined(TEST_EX) || defined(TEST_IN)
	
	// Inject test randomness for KAT builds
	memcpy(ctx->workspace->scratch_buffer + ML_DSA_32_BYTES, test_rnd, ML_DSA_32_BYTES);
	(void)deterministic; 
	(void)entropy; 
	
	#else
	
	// Use zero randomness for deterministic signing or fresh entropy otherwise
	if (deterministic == 1) { ml_dsa_memzero(ctx->workspace->scratch_buffer + ML_DSA_32_BYTES, ML_DSA_32_BYTES); }
	else if(entropy == NULL)
	{
		if (ml_dsa_entropy(ctx->workspace->scratch_buffer + ML_DSA_32_BYTES, ML_DSA_32_BYTES) != 0) 
		{ 
			ml_dsa_memzero(ctx->workspace->scratch_buffer, ML_DSA_SIZE_SCRATCH_BUFFER);
			return ML_DSA_SYSTEM_ENTROPY_FAILED; 
		}
	}else
	{
		if (entropy(ctx->workspace->scratch_buffer + ML_DSA_32_BYTES, ML_DSA_32_BYTES) != 0) 
		{ 
			ml_dsa_memzero(ctx->workspace->scratch_buffer, ML_DSA_SIZE_SCRATCH_BUFFER);
			return ML_DSA_CALLBACK_ENTROPY_FAILED; 
		}
	}
	
	#endif
	
	// Append the message representative mu
	memcpy(ctx->workspace->scratch_buffer + ML_DSA_64_BYTES, ctx->workspace->mu, ML_DSA_64_BYTES);
	
	// Derive the mask seed rho'' and wipe the hash input
	ml_dsa_shake_ctx_zero(ctx->workspace->shake);
	ml_dsa_shake_ctx_init(ctx->workspace->shake, ctx->workspace->rho_double_prime, ML_DSA_64_BYTES, ctx->workspace->scratch_buffer, ML_DSA_64_BYTES * 2);
	ml_dsa_shake256(ctx->workspace->shake);
	ml_dsa_memzero(ctx->workspace->scratch_buffer, ML_DSA_SIZE_SCRATCH_BUFFER);
	
	return 0;
}

// ExpandMask (FIPS 204, Algorithm 34). Handles secret data
void ml_dsa_expand_mask(struct ml_dsa_keys *ctx, u32 kappa)
{
	u32 gamma1;
    u32 coefficient_bits;
    size_t shake_outlen;
    
    if (ctx->l == ML_DSA_44_L) 
    { 
		gamma1 = ML_DSA_44_GAMMA1; 
		coefficient_bits = ML_DSA_44_GAMMA1_BITS; 
		shake_outlen = ML_DSA_44_POLYZ_PACKED_BYTES;
	}else if(ctx->l == ML_DSA_65_L || ctx->l == ML_DSA_87_L)
	{
		gamma1 = ML_DSA_65_87_GAMMA1;
		coefficient_bits = ML_DSA_65_87_GAMMA1_BITS;
		shake_outlen = ML_DSA_65_87_POLYZ_PACKED_BYTES;
	}else { return; }
	
	u8 *buffer = ctx->workspace->scratch_buffer;
	for (u32 r = 0; r < (u32)ctx->l; ++r)
	{
		// Append the two-byte little-endian nonce to rho''.
		u32 nonce = kappa + r;
		for (size_t i = 0; i < ML_DSA_64_BYTES; ++i)
		{
			buffer[i] = ctx->workspace->rho_double_prime[i];
		}
		
		buffer[64] = (u8)nonce;
        buffer[65] = (u8)(nonce >> 8);
        
		// Reuse the scratch buffer for XOF input and output
        ml_dsa_shake_ctx_zero(ctx->workspace->shake);
        ml_dsa_shake_ctx_init(ctx->workspace->shake, buffer, shake_outlen, buffer, 66);
        ml_dsa_shake256(ctx->workspace->shake);
        
		// Decode packed coefficients into the interval [1 - gamma1, gamma1]
        u32 accumulator = 0;
        u32 bits_in_accumulator = 0;
        size_t byte_position = 0;
        u32 mask = (1U << coefficient_bits) - 1U;
        for (size_t i = 0; i < ML_DSA_N; ++i)
        {
			while (bits_in_accumulator < coefficient_bits)
			{
				accumulator |= (u32)buffer[byte_position++] << bits_in_accumulator;
				bits_in_accumulator += 8;
			}
			
			u32 value = accumulator & mask;
			accumulator >>= coefficient_bits;
            bits_in_accumulator -= coefficient_bits;
            ctx->workspace->vect_y[(size_t)r * ML_DSA_N + i] = (s32)gamma1 - (s32)value;
		}
	}
}

// Compute and encode z = y + c*s1; return true on rejection, handles secret data
bool ml_dsa_get_z(struct ml_dsa_keys *ctx, u8 *out)
{
	bool ret = 0;
	
	s32 gamma;
	s32 beta;
	size_t bytes_counter;
	void (*pack_z)(s32 *, u8 *);
	s32 temp_mass[4];
	u8 *temp_out = out;
	if(ctx->k == ML_DSA_44_K) 
	{ 
		gamma = ML_DSA_44_GAMMA1;
		beta = ML_DSA_44_BETA;
		bytes_counter = 9;
		pack_z = pack_z_44;
		 
	}else 
	{ 
		gamma = ML_DSA_65_87_GAMMA1; 
		bytes_counter = 10;
		pack_z = pack_z_65_87;
		if(ctx->k == ML_DSA_65_K) { beta = ML_DSA_65_BETA; }
		else { beta = ML_DSA_87_BETA; }
	}
	
	// Compute c*s1 in the NTT domain
	for(size_t i = 0; i < ctx->l; i++)
		{
			for(size_t j = 0; j < ML_DSA_N; j++)
			{
				ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N] = ml_dsa_montgomery_reduce((s64)ctx->workspace->poly_c[j] * (s64)ctx->s1[j + i * ML_DSA_N]);
			}
		}
		
		// Convert c*s1 to coefficient representation
		for(size_t i = 0; i < ctx->l; i++) { ml_dsa_intt(ctx->workspace->temp_vector_buffer + i * ML_DSA_N); }
		
		// Enforce the strict infinity-norm bound gamma1 - beta
		const s32 bound = gamma - beta;
		s32 z;
		u32 upper, lower;
		
		// CT review: previous timing leakage was not observed after removing early exits
		for(size_t i = 0; i < ctx->l; i++)
		{
			size_t j = 0;
			while(j < ML_DSA_N)
			{
				ctx->workspace->vect_y[j + i * ML_DSA_N] += ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N];
				z = ctx->workspace->vect_y[j + i * ML_DSA_N];
				temp_mass[0] = gamma - z;

				upper = (u32)(bound - 1 - z);
				lower = (u32)(z + bound - 1);
				ret |= (upper | lower) >> 31;
				j++;

				ctx->workspace->vect_y[j + i * ML_DSA_N] += ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N];
				z = ctx->workspace->vect_y[j + i * ML_DSA_N];
				temp_mass[1] = gamma - z;

				upper = (u32)(bound - 1 - z);
				lower = (u32)(z + bound - 1);
				ret |= (upper | lower) >> 31;
				j++;

				ctx->workspace->vect_y[j + i * ML_DSA_N] += ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N];
				z = ctx->workspace->vect_y[j + i * ML_DSA_N];
				temp_mass[2] = gamma - z;

				upper = (u32)(bound - 1 - z);
				lower = (u32)(z + bound - 1);
				ret |= (upper | lower) >> 31;
				j++;

				ctx->workspace->vect_y[j + i * ML_DSA_N] += ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N];
				z = ctx->workspace->vect_y[j + i * ML_DSA_N];
				temp_mass[3] = gamma - z;

				upper = (u32)(bound - 1 - z);
				lower = (u32)(z + bound - 1);
				ret |= (upper | lower) >> 31;
				j++;

				// Encode four mapped coefficients regardless of rejection status
				pack_z(temp_mass, temp_out);
				temp_out += bytes_counter;
			}
		}
		
		return ret;
}

// Pack four 18-bit mapped z coefficients into nine bytes. Handles secret data
static inline void pack_z_44(s32 *coefs, u8 *buffer)
{
	u8 i, j;
	i = 0;
	j = 0;
	buffer[i]   = (u8)coefs[j]; 
	buffer[++i] = (u8)((u32)coefs[j] >> 8); 
	buffer[++i] = (u8)((u32)coefs[j] >> 16);
	buffer[i]  |= (u8)((u32)coefs[++j] << 2);
	buffer[++i] = (u8)((u32)coefs[j] >> 6);
	buffer[++i] = (u8)((u32)coefs[j] >> 14);
	buffer[i]  |= (u8)((u32)coefs[++j] << 4);
	buffer[++i] = (u8)((u32)coefs[j] >> 4);
	buffer[++i] = (u8)((u32)coefs[j] >> 12);
	buffer[i]  |= (u8)((u32)coefs[++j] << 6);
	buffer[++i] = (u8)((u32)coefs[j] >> 2);
	buffer[++i] = (u8)((u32)coefs[j] >> 10);
}

// Pack four 20-bit mapped z coefficients into ten bytes. Handles secret data
static inline void pack_z_65_87(s32 *coefs, u8 *buffer)
{
	u8 i, j;
	i = 0;
	j = 0;
	buffer[i]   = (u8)coefs[j]; 
	buffer[++i] = (u8)((u32)coefs[j] >> 8);
	buffer[++i] = (u8)((u32)coefs[j] >> 16);
	buffer[i]  |= (u8)((u32)coefs[++j] << 4);
	buffer[++i] = (u8)((u32)coefs[j] >> 4);
	buffer[++i] = (u8)((u32)coefs[j] >> 12);
	buffer[++i] = (u8)coefs[++j]; 
	buffer[++i] = (u8)((u32)coefs[j] >> 8);
	buffer[++i] = (u8)((u32)coefs[j] >> 16);
	buffer[i]  |= (u8)((u32)coefs[++j] << 4);
	buffer[++i] = (u8)((u32)coefs[j] >> 4);
	buffer[++i] = (u8)((u32)coefs[j] >> 12);
}

// Check LowBits(w - c*s2) and update w in place. Handles secret data
bool ml_dsa_get_r0(struct ml_dsa_keys *ctx)
{
	bool ret = 0;
	
	s32 gamma;
	s32 beta;
	s32 temp = 0;
	if(ctx->k == ML_DSA_44_K)
	{
		gamma = ML_DSA_44_GAMMA2;
		beta = ML_DSA_44_BETA;
	}else if(ctx->k == ML_DSA_65_K)
	{
		gamma = ML_DSA_65_87_GAMMA2;
		beta = ML_DSA_65_BETA;
	}else if(ctx->k == ML_DSA_87_K)
	{
		gamma = ML_DSA_65_87_GAMMA2;
		beta = ML_DSA_87_BETA;
	}else { return 1; }
	
	const u32 bound = (u32)(gamma - beta - 1);
    u32 upper, lower;
	
	// Compute c*s2 in the NTT domain
	for(size_t i = 0; i < ctx->k; i++)
	{
		for(size_t j = 0; j < ML_DSA_N; j++)
		{
			ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N] = ml_dsa_montgomery_reduce((s64)ctx->workspace->poly_c[j] * (s64)ctx->s2[j + i * ML_DSA_N]);
		}
	}
	
	// Convert c*s2 to coefficient representation
	for(size_t i = 0; i < ctx->k; i++) { ml_dsa_intt(ctx->workspace->temp_vector_buffer + i * ML_DSA_N); }
	
	for(size_t i = 0; i < ctx->k; i++)
	{
		// CT review: accumulate bound violations without early exit
		for(size_t j = 0; j < ML_DSA_N; j++)
		{
			ctx->workspace->vect_w[j + i * ML_DSA_N] -= ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N];

            ml_dsa_decompose(&ctx->workspace->vect_w[j + i * ML_DSA_N], gamma, NULL, &temp);

            upper = bound - (u32)temp;
            lower = bound + (u32)temp;

            ret |= (upper | lower) >> 31;
		}
	}
	
	return ret;
}

// Generate and encode hints; return true on rejection. Handles secret data
// Side-channel review: hint writes depend on cumulative hint weight
// Accepted hints are public; leakage from rejected attempts
// has not been established as harmless
// Review under the target cache/timing threat model
bool ml_dsa_get_h(struct ml_dsa_keys *ctx, u8 *out)
{
	bool ret = 0;
	u8 hint_end_offsets[8]; // Maximum k across supported parameter sets
	
	// Compute c*t0 in the NTT domain.
	for(u8 i = 0; i < ctx->k; i++)
	{
		for(size_t j = 0; j < ML_DSA_N; j++)
		{
			ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N] = ml_dsa_montgomery_reduce((s64)ctx->workspace->poly_c[j] * (s64)ctx->t0[j + i * ML_DSA_N]);
		}
	}
	
	// Convert c*t0 to coefficient representation.
	for(u8 i = 0; i < ctx->k; i++) { ml_dsa_intt(ctx->workspace->temp_vector_buffer + i * ML_DSA_N); }
	
	// Пасхалка: плаваючі зорі плачуть тільки серед кривавих потоків
	s32 gamma2;
	u8 omega;
	if(ctx->k == ML_DSA_44_K) 
	{
		gamma2 = ML_DSA_44_GAMMA2;
		omega = ML_DSA_OMEGA_44;
	}else if(ctx->k == ML_DSA_65_K)
	{
		gamma2 = ML_DSA_65_87_GAMMA2;
		omega = ML_DSA_OMEGA_65;
	}else if(ctx->k == ML_DSA_87_K)
	{
		gamma2 = ML_DSA_65_87_GAMMA2;
		omega = ML_DSA_OMEGA_87;
	}else { return 1; }
	
	// Initialize the sparse hint encoding, including unused bytes.
	ml_dsa_memzero(out, (size_t)omega + ctx->k);
	
	// MakeHint and HintBitPack (FIPS 204, Algorithms 39 and 20).
	s32 z = 0;
	s32 r = 0;
	u8 omega_counter = 0;
	for(u8 i = 0; i < ctx->k; i++)
	{
		for(size_t j = 0; j < ML_DSA_N; j++)
		{
			r = ctx->workspace->vect_w[j + i * ML_DSA_N] + ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N];
			z = r + ((-1) * ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N]);
			// Спотворення зламаних дивовижностей
			r = ml_dsa_freeze(r);
			z = ml_dsa_freeze(z);
			
			ml_dsa_decompose(&r, gamma2, &r, NULL);
			ml_dsa_decompose(&z, gamma2, &z, NULL);
			
			// Reject if the absolute value of a c*t0 coefficient reaches gamma2
			ret |= ((ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N] >= gamma2) || (ctx->workspace->temp_vector_buffer[j + i * ML_DSA_N] <= -gamma2));
			u8 pos_one = (r != z) * j; 		// Zero contribution when no hint is needed
			out[omega_counter] += pos_one;  // Accumulate the hint index at the current position
			omega_counter += (r != z); 		// Advance only when a hint is present
			ret |= omega_counter > omega;   // Reject if the hint weight exceeds omega
			
			omega_counter *= !ret; 			// Reset the write index on rejection to keep writes in bounds
		}
		hint_end_offsets[i] = omega_counter; // Store the cumulative hint weight
	}
	
	// Append the per-polynomial end offsets
	memcpy(out + omega, hint_end_offsets, ctx->k);
	return ret;
} 

// Derive c_tilde = H(mu || w1Encode(w1)). Handles secret-dependent data
void ml_dsa_get_c(struct ml_dsa_keys *ctx, u8 *c)
{
	size_t counter_bytes = 0;
	memcpy(ctx->workspace->scratch_buffer, ctx->workspace->mu, ML_DSA_64_BYTES);
	counter_bytes += ML_DSA_64_BYTES;
	
	// Append the parameter-set-specific encoding of w1
	if(ctx->k == ML_DSA_44_K) { counter_bytes += pack_for_c_44(ctx); }
	else { counter_bytes += pack_for_c_65_87(ctx); }
	
	size_t size_c = 0;
	if(ctx->k == ML_DSA_44_K) { size_c = ML_DSA_32_BYTES; }
	else if(ctx->k == ML_DSA_65_K) { size_c = ML_DSA_32_BYTES + 16; }
	else if(ctx->k == ML_DSA_87_K) { size_c = ML_DSA_64_BYTES; }
	
	ml_dsa_shake_ctx_zero(ctx->workspace->shake);
	ml_dsa_shake_ctx_init(ctx->workspace->shake, c, size_c, ctx->workspace->scratch_buffer, counter_bytes);
	ml_dsa_shake256(ctx->workspace->shake);
}

// Encode four 6-bit w1 coefficients into three bytes (ML-DSA-44)
static inline size_t pack_for_c_44(struct ml_dsa_keys *ctx)
{
    size_t counter_bytes = 0;
    u8 *temp_buff = ctx->workspace->scratch_buffer + ML_DSA_64_BYTES;
    const s32 *w = ctx->workspace->temp_vector_buffer;

    for (size_t i = 0; i < (size_t)ctx->k * ML_DSA_N; i += 4)
    {
        temp_buff[counter_bytes++] = (u8)(w[i] | (w[i + 1] << 6));
        temp_buff[counter_bytes++] = (u8)((w[i + 1] >> 2) | (w[i + 2] << 4));
        temp_buff[counter_bytes++] = (u8)((w[i + 2] >> 4) | (w[i + 3] << 2));
    }
    return counter_bytes;
}

// Encode two 4-bit w1 coefficients per byte (ML-DSA-65/87)
static inline size_t pack_for_c_65_87(struct ml_dsa_keys *ctx)
{
    size_t counter_bytes = 0;
    u8 *temp_buff = ctx->workspace->scratch_buffer + ML_DSA_64_BYTES;
    const s32 *w = ctx->workspace->temp_vector_buffer;

    for (size_t i = 0; i < (size_t)ctx->k * ML_DSA_N; i += 2)
    {
        temp_buff[counter_bytes++] = (u8)(w[i] | (w[i + 1] << 4));
    }
    return counter_bytes;
}

// Wipe polynomial temporaries, scratch storage and SHAKE state
void ml_dsa_wipper_sign_struct(struct ml_dsa_workspace *workspace, enum ml_dsa_level_k k, enum ml_dsa_level_l l)
{
	if(!workspace) { return; }
	
	if(workspace->temp_vector_buffer) 
	{
		size_t size_s32 = k * ML_DSA_N * sizeof(s32); 		  
		size_s32 += k * ML_DSA_N * sizeof(s32); 		 
		size_s32 += l * ML_DSA_N * sizeof(s32); 		 
		size_s32 += ML_DSA_N * sizeof(s32); 		
		// Exclude the optional public matrix from the wipe
		ml_dsa_memzero(workspace->temp_vector_buffer, size_s32);
	}
	
	ml_dsa_memzero(workspace->rho_double_prime, ML_DSA_64_BYTES);
	ml_dsa_memzero(workspace->mu, ML_DSA_64_BYTES);
	
	if(workspace->scratch_buffer) { ml_dsa_memzero(workspace->scratch_buffer, ML_DSA_SIZE_SCRATCH_BUFFER); } 
	
	if(workspace->shake) { ml_dsa_shake_ctx_zero(workspace->shake); }
}















