// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

// Shared ML-DSA signing and verification routines
#include "ml_dsa_core_header.h"

void get_mu(struct ml_dsa_shake_ctx *shake, u8 *mu, u8 *tr, const u8 *msg, size_t msg_len, const u8 *context, size_t context_len, u8 prehash);
void ml_dsa_get_w1(const s32 *w, s32 *w1, const u8 *h, enum ml_dsa_level_k k);
void ml_dsa_get_poly_c(s32 *poly_c, u8 *c, struct ml_dsa_shake_ctx *shake, enum ml_dsa_level_k k);

// Compute mu = SHAKE256(tr || M', 64) for pure or prehash ML-DSA.
void get_mu(struct ml_dsa_shake_ctx *shake, u8 *mu, u8 *tr, const u8 *msg, size_t msg_len, const u8 *context, size_t context_len, u8 prehash)
{
	// Buffer for three SHAKE256 rate blocks (3 * 136 bytes).
	u8 first_rate[408]; 
	ml_dsa_memzero(first_rate, 408);
	
	// Encode tr, the domain separator, and the context length.
	memcpy(first_rate, tr, ML_DSA_64_BYTES); 
	first_rate[ML_DSA_64_BYTES] = (bool)prehash;        
	first_rate[ML_DSA_64_BYTES + 1] = (u8)context_len;
	
	// Append the application context.
	size_t counter_ptr = ML_DSA_64_BYTES + 2;
	if(context_len) { memcpy(first_rate + counter_ptr, context, context_len); }
	counter_ptr += context_len;
	
	if(prehash != 0)
	{
		u8 last_byte;
		size_t hash_len;

		ml_dsa_shake_ctx_zero(shake);
		
		// Select the final OID byte and prehash output length.
		if(prehash == 1) { last_byte = 0x0B; hash_len = 32; } 
		else if(prehash == 2) { last_byte = 0x0C; hash_len = 64; }
		else if(prehash == 3) { last_byte = 0x07; hash_len = 28; }
		else if(prehash == 4) { last_byte = 0x08; hash_len = 32; }
		else if(prehash == 5) { last_byte = 0x09; hash_len = 48; }
		else if(prehash == 6) { last_byte = 0x0A; hash_len = 64; }
		else if(prehash == 7) { last_byte = 0x04; hash_len = 28; }
		else if(prehash == 8) { last_byte = 0x01; hash_len = 32; }
		else if(prehash == 9) { last_byte = 0x02; hash_len = 48; }
		else if(prehash == 10) { last_byte = 0x03; hash_len = 64; }
		else if(prehash == 11) { last_byte = 0x05; hash_len = 28; }
		else if(prehash == 12) { last_byte = 0x06; hash_len = 32; }
		else { goto exit; } // Prehash selector is validated by the caller.

		ml_dsa_shake_ctx_init(shake, mu, hash_len, msg, msg_len);
		
		#if defined(SHA2_32)
		struct sha2_32_ctx sha2_ctx;
		#endif
		
		#if defined(SHA2_64)
		struct sha2_64_ctx sha2_ctx_64;
		#endif

		// Compute the prehash using the selected hash implementation.
		switch(prehash)
		{
			case 1: ml_dsa_shake128(shake); break;
			case 2: ml_dsa_shake256(shake); break;
			case 3: ml_dsa_sha3_224(shake); break;
			case 4: ml_dsa_sha3_256(shake); break;
			case 5: ml_dsa_sha3_384(shake); break;
			case 6: ml_dsa_sha3_512(shake); break;
			#if defined(SHA2_32)
			case 7: sha224(&sha2_ctx, msg, msg_len, mu); break;
			case 8: sha256(&sha2_ctx, msg, msg_len, mu); break;
			#endif
			#if defined(SHA2_64)
			case 9: sha384(&sha2_ctx_64, msg, msg_len, mu); break;
			case 10: sha512(&sha2_ctx_64, msg, msg_len, mu); break;
			case 11: sha512_224(&sha2_ctx_64, msg, msg_len, mu); break;
			case 12: sha512_256(&sha2_ctx_64, msg, msg_len, mu); break;
			#endif
		}

		// Append the hash OID and message digest.
		memcpy(first_rate + counter_ptr, oid_hash_base, ML_DSA_PREHASH_OID_SIZE);
		counter_ptr += ML_DSA_PREHASH_OID_SIZE;
		first_rate[counter_ptr++] = last_byte;

		memcpy(first_rate + counter_ptr, mu, hash_len);
		counter_ptr += hash_len;

		ml_dsa_shake_ctx_zero(shake);
		ml_dsa_shake_ctx_init(shake, mu, ML_DSA_64_BYTES, first_rate, counter_ptr);
		ml_dsa_shake256(shake);
		
		#if defined(SHA2_32)
		ml_dsa_memzero(&sha2_ctx, sizeof(struct sha2_32_ctx));
		#endif
		
		#if defined(SHA2_64)
		ml_dsa_memzero(&sha2_ctx_64, sizeof(struct sha2_64_ctx));
		#endif
		
		goto exit;
	}
	
	// Hash short messages directly from the staging buffer.
	if(408 - counter_ptr >= msg_len) 
	{
		if(msg_len) { memcpy(first_rate + counter_ptr, msg, msg_len); }
		counter_ptr += msg_len;
		
		ml_dsa_shake_ctx_zero(shake);
		ml_dsa_shake_ctx_init(shake, mu, ML_DSA_64_BYTES, first_rate, counter_ptr);
		ml_dsa_shake256(shake);
		goto exit;
	}
	
	// Absorb the prefix, then process the remaining message in place.
	memcpy(first_rate + counter_ptr, msg, 408 - counter_ptr); 
	ml_dsa_shake_ctx_zero(shake);
	ml_dsa_shake_ctx_init(shake, mu, ML_DSA_64_BYTES, first_rate, 408);
	shake->rate = 136;
	ml_dsa_shake_absorb(shake);
	counter_ptr = 408 - counter_ptr;
	shake->in = msg + counter_ptr;
	shake->inlen = msg_len - counter_ptr;
	ml_dsa_shake256(shake);
	
	exit:
		// Clear the staging buffer and Keccak state.
		ml_dsa_memzero(first_rate, 408);
		ml_dsa_shake_ctx_zero(shake);
		return;
}

// Extract high bits or apply verification hints.
// Processes secret-dependent coefficients during signing.
void ml_dsa_get_w1(const s32 *w, s32 *w1, const u8 *h, enum ml_dsa_level_k k)
{
	// Number of high-bit values: m = (q - 1) / (2 * gamma2).
	s32 m, gamma2;
	if(k == ML_DSA_44_K) { gamma2 = ML_DSA_44_GAMMA2; m = 44; } 
	else { gamma2 = ML_DSA_65_87_GAMMA2; m = 16; } 

    for (size_t i = 0; i < k * ML_DSA_N; i++)
    {
        s32 r = w[i];
        s32 high, low;

        ml_dsa_decompose(&r, gamma2, &high, &low);

        // UseHint: adjust the high bits modulo m when the hint is set.
        if (h != NULL && h[i] == 1)
        {
            if (low > 0)
            {
                high = (high == m - 1) ? 0 : high + 1;
            }
            else
            {
                high = (high == 0) ? m - 1 : high - 1;
            }
        }

        w1[i] = high;
    }
}

// SampleInBall (FIPS 204, Algorithm 29): sample a sparse challenge polynomial.
void ml_dsa_get_poly_c(s32 *poly_c, u8 *c, struct ml_dsa_shake_ctx *shake, enum ml_dsa_level_k k)
{
	ml_dsa_memzero(poly_c, ML_DSA_N * sizeof(s32));
	
	// Select the challenge weight and seed length.
	u8 tau, size_c;
	if(k == ML_DSA_44_K) { tau = 39; size_c = 32; }
	else if(k == ML_DSA_65_K) { tau = 49; size_c = 48; }
	else if(k == ML_DSA_87_K) { tau = 60; size_c = 64; }
	else { return; }

	// Squeeze one SHAKE256 rate block at a time.
	u8 temp_buff[136];
	ml_dsa_shake_ctx_zero(shake);
	ml_dsa_shake_ctx_init(shake, temp_buff, 136, c, size_c);
	ml_dsa_shake256(shake);
	
	// Reserve the first eight bytes for coefficient signs.
	u8 bit_sing[8];
	memcpy(bit_sing, temp_buff, 8);
	
	size_t pos = 8;

	for (u16 i = 256 - tau; i < 256; i++)
	{
		u8 j;
		// Rejection sampling: 0 <= j <= i.
        do {
            if (pos == sizeof(temp_buff)) { ml_dsa_shake256(shake); pos = 0; }
            j = temp_buff[pos++];
        } while (j > i);

		// Partial Fisher-Yates shuffle to select distinct positions.
		poly_c[i] = poly_c[j];

		// Extract the next sign bit.
		u8 h_index = i + tau - 256;

		u8 h = (bit_sing[h_index >> 3] >> (h_index & 7)) & 1;

		// Map the sign bit to +1 or -1.
		poly_c[j] = 1 - ((s32)h << 1);
	}
}
