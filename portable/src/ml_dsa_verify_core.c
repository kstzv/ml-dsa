// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

// Internal ML-DSA signature verification routines
#include "ml_dsa_core_header.h"

// Internal verification interface.
int ml_dsa_unpack_c_z(struct ml_dsa_verify_workspace *ctx, const u8 *sig_msg);
void ml_dsa_unpack_pk(s32 * t1, const u8 *pk_msg, enum ml_dsa_level_k k);
int ml_dsa_unpack_h(struct ml_dsa_verify_workspace *ctx, const u8 *sign);
int ml_dsa_pack_w1(struct ml_dsa_verify_workspace *ctx);
int ml_dsa_get_c_prime(struct ml_dsa_verify_workspace *ctx);

// Parameter-specific response decoders.
static inline int bit_unpack_z_65_87(struct ml_dsa_verify_workspace *ctx, const u8 *ptr_z);
static inline int bit_unpack_z_44(struct ml_dsa_verify_workspace *ctx, const u8 *ptr_z);

// Decode c_tilde and z from the signature (FIPS 204, Algorithm 27).
int ml_dsa_unpack_c_z(struct ml_dsa_verify_workspace *ctx, const u8 *sig_msg)
{
	if(ctx->k == ML_DSA_44_K) 
	{ 
		memcpy(ctx->c_tilde, sig_msg, ML_DSA_32_BYTES);
		return bit_unpack_z_44(ctx, sig_msg + ML_DSA_32_BYTES);
	}else if(ctx->k == ML_DSA_65_K) 
	{ 
		memcpy(ctx->c_tilde, sig_msg, (ML_DSA_32_BYTES + 16));
		return bit_unpack_z_65_87(ctx, sig_msg + (ML_DSA_32_BYTES + 16));
	}else if(ctx->k == ML_DSA_87_K) 
	{ 
		memcpy(ctx->c_tilde, sig_msg, ML_DSA_64_BYTES);
		return bit_unpack_z_65_87(ctx, sig_msg + ML_DSA_64_BYTES);
	}else { return -ML_DSA_EINVAL; }
}

// Decode four 18-bit coefficients per nine bytes (ML-DSA-44).
static inline int bit_unpack_z_44(struct ml_dsa_verify_workspace *ctx, const u8 *ptr_z)
{
    const u32 upper = 2 * ML_DSA_44_GAMMA1 - ML_DSA_44_BETA;

    for (u8 i = 0; i < ctx->l; i++)
    {
        size_t coef_ctr = 0;
        s32 *out = ctx->temp_vector_1 + i * ML_DSA_N;

        while (coef_ctr < ML_DSA_N)
        {
            u32 t[4];

            t[0] = (u32)ptr_z[0] | ((u32)ptr_z[1] << 8) | (((u32)ptr_z[2] & 0x03) << 16);

            t[1] = ((u32)ptr_z[2] >> 2) | ((u32)ptr_z[3] << 6) | (((u32)ptr_z[4] & 0x0F) << 14);

            t[2] = ((u32)ptr_z[4] >> 4) | ((u32)ptr_z[5] << 4) | (((u32)ptr_z[6] & 0x3F) << 12);

            t[3] = ((u32)ptr_z[6] >> 6) | ((u32)ptr_z[7] << 2) | ((u32)ptr_z[8] << 10);

            // Enforce |z| < gamma1 - beta in the encoded domain.
            for (size_t j = 0; j < 4; j++)
            {
                if (t[j] <= ML_DSA_44_BETA || t[j] >= upper) { return -ML_DSA_EBADSIG; }
                out[coef_ctr + j] = (s32)ML_DSA_44_GAMMA1 - (s32)t[j];
            }

            coef_ctr += 4;
            ptr_z += 9;
        }
    }

    return 0;
}

// Decode two 20-bit coefficients per five bytes (ML-DSA-65/87).
static inline int bit_unpack_z_65_87(struct ml_dsa_verify_workspace *ctx, const u8 *ptr_z)
{
	s32 upper;
	// Select the strict coefficient bound for the parameter set.
	if(ctx->k == ML_DSA_65_K) { upper = (s32)ML_DSA_65_87_GAMMA1 - (s32)ML_DSA_65_BETA; }
	else if(ctx->k == ML_DSA_87_K) { upper = (s32)ML_DSA_65_87_GAMMA1 - (s32)ML_DSA_87_BETA; }
	else { return -ML_DSA_EINVAL; }
	
	for(u8 i = 0; i < ctx->l; i++)
	{
		size_t coef_ctr = 0;
		s32 temp;
		while(coef_ctr < ML_DSA_N)
		{
			temp = ptr_z[0];
			temp |= (ptr_z[1] << 8);
			temp |= ((ptr_z[2] & 0x0F) << 16);
			
			ctx->temp_vector_1[coef_ctr + i * ML_DSA_N] = (s32)ML_DSA_65_87_GAMMA1 - temp;
			if((ctx->temp_vector_1[coef_ctr + i * ML_DSA_N] <= -upper) || (ctx->temp_vector_1[coef_ctr + i * ML_DSA_N] >= upper)) { return -ML_DSA_EBADSIG; }
			coef_ctr++;
			
			temp = (ptr_z[2] >> 4);
			temp |= (ptr_z[3] << 4);
			temp |= (ptr_z[4] << 12);
			
			ctx->temp_vector_1[coef_ctr + i * ML_DSA_N] = (s32)ML_DSA_65_87_GAMMA1 - temp;
			if((ctx->temp_vector_1[coef_ctr + i * ML_DSA_N] <= -upper) || (ctx->temp_vector_1[coef_ctr + i * ML_DSA_N] >= upper)) { return -ML_DSA_EBADSIG; }
			coef_ctr++;
			
			ptr_z += 5;
		}
	}
	return 0;
}

// Decode the public-key vector as t1 * 2^d (FIPS 204, Algorithm 23).
void ml_dsa_unpack_pk(s32 * t1, const u8 *pk_msg, enum ml_dsa_level_k k)
{
    // Skip rho; decode and scale only t1.

    const u8 *ptr = pk_msg + ML_DSA_32_BYTES;

    for(u8 i = 0; i < k; i++)
    {
        // Decode four 10-bit coefficients per five bytes.
        size_t j = 0;
        while(j < ML_DSA_N)
        {
            t1[j + i * ML_DSA_N] = (s32)(*ptr);
            ptr++;
            t1[j + i * ML_DSA_N] |= (s32)(((*ptr) & 0x03) << 8);
            
            t1[j + i * ML_DSA_N] <<= ML_DSA_D;
            j++;

            t1[j + i * ML_DSA_N] = (s32)(*ptr >> 2);
            ptr++;
            t1[j + i * ML_DSA_N] |= (s32)(((*ptr) & 0x0F) << 6);
            
            t1[j + i * ML_DSA_N] <<= ML_DSA_D;
            j++;

            t1[j + i * ML_DSA_N] = (s32)(*ptr >> 4);
            ptr++;
            t1[j + i * ML_DSA_N] |= (s32)(((*ptr) & 0x3F) << 4);
            
            t1[j + i * ML_DSA_N] <<= ML_DSA_D;
            j++;

            t1[j + i * ML_DSA_N] = (s32)(*ptr >> 6);
            ptr++;
            t1[j + i * ML_DSA_N] |= (s32)((*ptr) << 2);
            
            t1[j + i * ML_DSA_N] <<= ML_DSA_D;
            j++;
            ptr++;
        }
    }
}

// Decode sparse hints into the scratch buffer (FIPS 204, Algorithm 21).
int ml_dsa_unpack_h(struct ml_dsa_verify_workspace *ctx, const u8 *sign)
{
	if(!ctx || !sign) { return -ML_DSA_EINVAL; }
	
	// Locate hint indices and cumulative polynomial offsets.
	u8 omega;
	const u8 *ptr_h;
	const u8 *k;
	if(ctx->k == ML_DSA_44_K) 
	{ 
		omega = ML_DSA_OMEGA_44; 
		ptr_h = sign + (ML_DSA_44_SIZE_SIG - (ML_DSA_OMEGA_44 + ctx->k)); 
		k = sign + (ML_DSA_44_SIZE_SIG - ctx->k); 
		ml_dsa_memzero(ctx->scratch_buffer, ML_DSA_SIZE_SCRATCH_BUFFER);
	}else if(ctx->k == ML_DSA_65_K) 
	{ 
		omega = ML_DSA_OMEGA_65;
		ptr_h = sign + (ML_DSA_65_SIZE_SIG - (ML_DSA_OMEGA_65 + ctx->k)); 
		k = sign + (ML_DSA_65_SIZE_SIG - ctx->k); 
		ml_dsa_memzero(ctx->scratch_buffer, ML_DSA_SIZE_SCRATCH_BUFFER + 512);
	}else if(ctx->k == ML_DSA_87_K) 
	{ 
		omega = ML_DSA_OMEGA_87; 
		ptr_h = sign + (ML_DSA_87_SIZE_SIG - (ML_DSA_OMEGA_87 + ctx->k)); 
		k = sign + (ML_DSA_87_SIZE_SIG - ctx->k); 
		ml_dsa_memzero(ctx->scratch_buffer, 2 * ML_DSA_SIZE_SCRATCH_BUFFER);
	}else { return -ML_DSA_EINVAL; }

    // Validate offsets and reconstruct the dense hint vector.
    u8 units_ctr = 0;
    for(u8 i = 0; i < ctx->k; i++)
    {
        if(k[i] > omega || k[i] < units_ctr) { return -ML_DSA_EINVAL; }

        u8 first = units_ctr;
        while(units_ctr < k[i])
        {
            // Require strictly increasing indices within each polynomial.
            if(units_ctr > first && ptr_h[units_ctr - 1] >= ptr_h[units_ctr]) { return -ML_DSA_EINVAL; }

            ctx->scratch_buffer[ptr_h[units_ctr] + i * ML_DSA_N] = 1;
            units_ctr++;
        }
    }
    
    // Reject nonzero padding in the unused hint index bytes.
    while (units_ctr < omega)
    {
		if(ptr_h[units_ctr] != 0) { return -ML_DSA_EINVAL; }
		units_ctr++;
	}

    return 0;
}

// Encode w1 into the scratch buffer (FIPS 204, Algorithm 28).
int ml_dsa_pack_w1(struct ml_dsa_verify_workspace *ctx)
{
	if(!ctx) { return -ML_DSA_EINVAL; }
	
	if(ctx->k == ML_DSA_44_K)
	{
		// Pack four 6-bit coefficients into three bytes.
		size_t coef_counter = 0;
		size_t bytes_counter = 0;
		while(coef_counter < ctx->k * ML_DSA_N)
		{
			ctx->scratch_buffer[bytes_counter++] = (u8)(ctx->temp_vector_1[coef_counter] | (ctx->temp_vector_1[coef_counter + 1] << 6));
			coef_counter++;
			ctx->scratch_buffer[bytes_counter++] = (u8)((ctx->temp_vector_1[coef_counter] >> 2) | (ctx->temp_vector_1[coef_counter + 1] << 4));
			coef_counter++;
			ctx->scratch_buffer[bytes_counter++] = (u8)((ctx->temp_vector_1[coef_counter] >> 4) | (ctx->temp_vector_1[coef_counter + 1] << 2));
			coef_counter += 2;
		}
	}else if(ctx->k == ML_DSA_65_K || ctx->k == ML_DSA_87_K)
	{
		// Pack two 4-bit coefficients into one byte.
		size_t coef_counter = 0;
		size_t bytes_counter = 0;
		while(coef_counter < ctx->k * ML_DSA_N)
		{
			ctx->scratch_buffer[bytes_counter++] = (u8)(ctx->temp_vector_1[coef_counter] | (ctx->temp_vector_1[coef_counter + 1] << 4));
			coef_counter += 2;
		}
	}else { return -ML_DSA_EINVAL; }
	
	return 0;
}

// Recompute the challenge hash and compare it with c_tilde.
int ml_dsa_get_c_prime(struct ml_dsa_verify_workspace *ctx)
{
	if(!ctx) { return -ML_DSA_EINVAL; }
	
	// Select the encoded w1 length and challenge hash length.
	size_t size_w1_bytes;
	size_t size_lambda;
    if(ctx->k == ML_DSA_44_K) { size_w1_bytes = 768; size_lambda = ML_DSA_32_BYTES; }
	else if(ctx->k == ML_DSA_65_K) { size_w1_bytes = 768; size_lambda = ML_DSA_32_BYTES + 16; }
	else if(ctx->k == ML_DSA_87_K) { size_w1_bytes = 1024; size_lambda = ML_DSA_64_BYTES; }
	else { return -ML_DSA_EINVAL; }
	
	// Assemble the first SHAKE256 rate block from mu and encoded w1.
	u8 first_rate[136];
	memcpy(first_rate, ctx->mu, ML_DSA_64_BYTES);
	memcpy(first_rate + ML_DSA_64_BYTES, ctx->scratch_buffer, 136 - ML_DSA_64_BYTES);
	
	// Absorb the remaining w1 bytes and overwrite mu with the challenge hash.
	ml_dsa_shake_ctx_zero(ctx->shake);
	ml_dsa_shake_ctx_init(ctx->shake, ctx->mu, size_lambda, first_rate, 136);
	ctx->shake->rate = 136;
	ml_dsa_shake_absorb(ctx->shake);
	ctx->shake->in = ctx->scratch_buffer + (136 - ML_DSA_64_BYTES);
	ctx->shake->inlen = size_w1_bytes - (136 - ML_DSA_64_BYTES);
	ml_dsa_shake256(ctx->shake);
	
	// Both challenge hashes are public; reject on the first mismatch.
	for(u8 i = 0; i < size_lambda; i++)
	{
		if(ctx->mu[i] != ctx->c_tilde[i]) { return -ML_DSA_EBADSIG; }
	}
	
	return 0;
}
