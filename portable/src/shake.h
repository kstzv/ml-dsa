// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

#ifndef SHAKE_H
#define SHAKE_H

#include "ml_dsa_core_header.h"

// Sponge context with caller-owned state and I/O buffers.
struct shake_ctx {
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
int shake_ctx_get_mem(struct shake_ctx *ctx, u64 *state, size_t size_mem);
// Configure I/O and reset cursors without wiping the state.
void shake_ctx_init(struct shake_ctx *ctx, u8 *out, size_t outlen, const u8 *in, size_t inlen);
// Clear the state and metadata while preserving the state binding.
void shake_ctx_zero(struct shake_ctx *ctx);
// Extendable-output functions; repeated calls can continue squeezing.
void shake128(struct shake_ctx *ctx);
void shake256(struct shake_ctx *ctx);
// Fixed-length SHA3 digest functions.
void sha3_224(struct shake_ctx *ctx);
void sha3_256(struct shake_ctx *ctx);
void sha3_384(struct shake_ctx *ctx);
void sha3_512(struct shake_ctx *ctx);

// Low-level sponge operations; set the rate before absorption.
void shake_absorb(struct shake_ctx *ctx);
void shake_finalize(struct shake_ctx *ctx);
void shake_squeeze(struct shake_ctx *ctx);

// In-place 24-round Keccak-f[1600] permutation.
void keccak_f1600(u64 s[25]);

#endif
