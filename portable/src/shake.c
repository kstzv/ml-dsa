// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

// SHAKE and SHA3 sponge operations over Keccak-f[1600]
#include "shake.h"

// Internal SHA3 padding routine.
void ml_dsa_sha_finalize(struct ml_dsa_shake_ctx *ctx);

// Bind a caller-provided 25-lane Keccak state without allocating memory.
int ml_dsa_shake_ctx_get_mem(struct ml_dsa_shake_ctx *ctx, u64 *state, size_t size_mem)
{
	if(!ctx || !state || size_mem != 25) { return -1; }
	ctx->state = state;
	return 0;
}

// Set input and output buffers; the Keccak state is not cleared here.
void ml_dsa_shake_ctx_init(struct ml_dsa_shake_ctx *ctx, u8 *out, size_t outlen, const u8 *in, size_t inlen)
{
    ctx->rate = 0;
    ctx->pos = 0;

    ctx->in = in;
    ctx->inlen = inlen;

    ctx->out = out;
    ctx->outlen = outlen;
}

// Wipe the 200-byte state and reset metadata, retaining the state pointer.
void ml_dsa_shake_ctx_zero(struct ml_dsa_shake_ctx *ctx)
{
    if (ctx == NULL || ctx->state == NULL) { return; }

    volatile u8 *p = (volatile u8 *)ctx->state;
    size_t len = 200;
    while (len--) { *p++ = 0; }
    ctx->in = NULL;
    ctx->inlen = 0;
    ctx->out = NULL;
    ctx->outlen = 0;
    ctx->pos = 0;
    ctx->rate = 0;
}

// SHAKE128: 168-byte rate and variable-length output.
void ml_dsa_shake128(struct ml_dsa_shake_ctx *ctx)
{
    ctx->rate = 168;

    // A nonzero position selects continued squeezing.
    if (ctx->pos != 0) 
    {
        ml_dsa_shake_squeeze(ctx);
        return;
    }

    ml_dsa_shake_absorb(ctx);
    ml_dsa_shake_finalize(ctx);

    ctx->pos = 0;

    ml_dsa_shake_squeeze(ctx);
}

// SHAKE256: 136-byte rate and variable-length output.
void ml_dsa_shake256(struct ml_dsa_shake_ctx *ctx)
{
    ctx->rate = 136;

    if (ctx->pos != 0) 
    {
        ml_dsa_shake_squeeze(ctx);
        return;
    }

    ml_dsa_shake_absorb(ctx);
    ml_dsa_shake_finalize(ctx);

    ctx->pos = 0;

    ml_dsa_shake_squeeze(ctx);
}

// SHA3-224: 144-byte rate and 28-byte digest.
void ml_dsa_sha3_224(struct ml_dsa_shake_ctx *ctx)
{
    ctx->rate = 144;

    if (ctx->pos != 0) 
    {
        ml_dsa_shake_squeeze(ctx);
        return;
    }
    
    ctx->outlen = 28;

    ml_dsa_shake_absorb(ctx);
    ml_dsa_sha_finalize(ctx);

    ctx->pos = 0;

    ml_dsa_shake_squeeze(ctx);
}

// SHA3-256: 136-byte rate and 32-byte digest.
void ml_dsa_sha3_256(struct ml_dsa_shake_ctx *ctx)
{
    ctx->rate = 136;

    if (ctx->pos != 0) 
    {
        ml_dsa_shake_squeeze(ctx);
        return;
    }
    
    ctx->outlen = 32;

    ml_dsa_shake_absorb(ctx);
    ml_dsa_sha_finalize(ctx);

    ctx->pos = 0;

    ml_dsa_shake_squeeze(ctx);
}

// SHA3-384: 104-byte rate and 48-byte digest.
void ml_dsa_sha3_384(struct ml_dsa_shake_ctx *ctx)
{
    ctx->rate = 104;

    if (ctx->pos != 0) 
    {
        ml_dsa_shake_squeeze(ctx);
        return;
    }
    
    ctx->outlen = 48;

    ml_dsa_shake_absorb(ctx);
    ml_dsa_sha_finalize(ctx);

    ctx->pos = 0;

    ml_dsa_shake_squeeze(ctx);
}

// SHA3-512: 72-byte rate and 64-byte digest.
void ml_dsa_sha3_512(struct ml_dsa_shake_ctx *ctx)
{
    ctx->rate = 72;

    if (ctx->pos != 0) 
    {
        ml_dsa_shake_squeeze(ctx);
        return;
    }
    
    ctx->outlen = 64;

    ml_dsa_shake_absorb(ctx);
    ml_dsa_sha_finalize(ctx);

    ctx->pos = 0;

    ml_dsa_shake_squeeze(ctx);
}

// XOR input into the rate portion, permuting after each full block.
// Advances the input cursor and retains the partial-block position.
void ml_dsa_shake_absorb(struct ml_dsa_shake_ctx *ctx)
{
    u8 *s = (u8 *)ctx->state;

    while (ctx->inlen > 0)
    {
        size_t n = ctx->rate - ctx->pos;

        if (n > ctx->inlen) { n = ctx->inlen; }

        for (size_t i = 0; i < n; i++) { s[ctx->pos + i] ^= ctx->in[i]; }

        ctx->pos += n;
        ctx->in += n;
        ctx->inlen -= n;

        if (ctx->pos == ctx->rate)
        {
            ml_dsa_keccak_f1600(ctx->state);
            ctx->pos = 0;
        }
    }
}

// Apply the SHAKE domain suffix (0x1F) and final padding bit.
void ml_dsa_shake_finalize(struct ml_dsa_shake_ctx *ctx)
{
    u8 *s = (u8 *)ctx->state;

    s[ctx->pos] ^= 0x1F;
    s[ctx->rate - 1] ^= 0x80;

    ml_dsa_keccak_f1600(ctx->state);
}

// Apply the SHA3 domain suffix (0x06) and final padding bit.
void ml_dsa_sha_finalize(struct ml_dsa_shake_ctx *ctx)
{
    u8 *s = (u8 *)ctx->state;

    s[ctx->pos] ^= 0x06;
    s[ctx->rate - 1] ^= 0x80;

    ml_dsa_keccak_f1600(ctx->state);
}

// Extract bytes from the rate portion, permuting at block boundaries.
// Retains the squeeze position without advancing the configured output pointer.
void ml_dsa_shake_squeeze(struct ml_dsa_shake_ctx *ctx)
{
    u8 *s = (u8 *)ctx->state;
    
    size_t local_outlen = ctx->outlen;
    u8 *local_ptr_out = ctx->out;

    while (local_outlen > 0)
    {
        if (ctx->pos == ctx->rate)
        {
            ml_dsa_keccak_f1600(ctx->state);
            ctx->pos = 0;
        }

        size_t n = ctx->rate - ctx->pos;

        if (n > local_outlen) { n = local_outlen; }

        for (size_t i = 0; i < n; i++) { local_ptr_out[i] = s[ctx->pos + i]; }

        ctx->pos += n;
        local_ptr_out += n;
        local_outlen -= n;
    }
}



