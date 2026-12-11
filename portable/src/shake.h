// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

#ifndef SHAKE_H
#define SHAKE_H

#include "ml_dsa_core_header.h"

// Sponge context with caller-owned state and I/O buffers.
struct ml_dsa_shake_ctx {
    // Keccak-f[1600] state: 25 lanes of 64 bits.
    u64 *state;
    // Sponge rate in bytes.
    size_t rate;
    // Current byte offset within the rate portion.
    size_t pos;

    // Input cursor and remaining byte count.
    const u8 *in;
    size_t inlen;

    // Output buffer and requested byte count.
    u8 *out;
    size_t outlen;
};

// Bind external state storage; size_mem is measured in 64-bit lanes.
int ml_dsa_shake_ctx_get_mem(struct ml_dsa_shake_ctx *ctx, u64 *state, size_t size_mem);
// Configure I/O and reset cursors without wiping the state.
void ml_dsa_shake_ctx_init(struct ml_dsa_shake_ctx *ctx, u8 *out, size_t outlen, const u8 *in, size_t inlen);
// Clear the state and metadata while preserving the state binding.
void ml_dsa_shake_ctx_zero(struct ml_dsa_shake_ctx *ctx);
// Extendable-output functions; repeated calls can continue squeezing.
void ml_dsa_shake128(struct ml_dsa_shake_ctx *ctx);
void ml_dsa_shake256(struct ml_dsa_shake_ctx *ctx);
// Fixed-length SHA3 digest functions.
void ml_dsa_sha3_224(struct ml_dsa_shake_ctx *ctx);
void ml_dsa_sha3_256(struct ml_dsa_shake_ctx *ctx);
void ml_dsa_sha3_384(struct ml_dsa_shake_ctx *ctx);
void ml_dsa_sha3_512(struct ml_dsa_shake_ctx *ctx);

// Low-level sponge operations; set the rate before absorption.
void ml_dsa_shake_absorb(struct ml_dsa_shake_ctx *ctx);
void ml_dsa_shake_finalize(struct ml_dsa_shake_ctx *ctx);
void ml_dsa_shake_squeeze(struct ml_dsa_shake_ctx *ctx);

// In-place 24-round Keccak-f[1600] permutation.
void ml_dsa_keccak_f1600(u64 s[25]);

#endif
