// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

// ML-DSA public API
#ifndef ML_DSA_H
#define ML_DSA_H

#include "ml_dsa_core_header.h"

// Generate a key pair and allocate its signing workspace.
// level: 44, 65, or 87 (aliases: 4, 6, or 8); NULL entropy uses the platform RNG.
struct ml_dsa_keys *ml_dsa_create_keys(u8 level, ml_dsa_entropy_fn entropy);
// Create a key context from a 32-byte seed or an encoded secret key.
struct ml_dsa_keys *ml_dsa_create_keys_object_from_imported_sk(u8 *sk_buffer, size_t size_buffer, u8 level);
// Wipe secret key material and release the key context.
void ml_dsa_destroy_struct_keys(struct ml_dsa_keys *ctx);

// Sign using a reusable key context; do not share it across concurrent operations.
// prehash = 0 selects pure ML-DSA; deterministic = 1 disables signing randomness.
int ml_dsa_sign(struct ml_dsa_keys *ctx, const u8 *msg, size_t msg_len, const u8 *context, size_t context_len, u8 *sig, size_t sig_len, u8 prehash, u8 deterministic, ml_dsa_entropy_fn entropy);
// Verify using a pool slot or a temporary workspace if ctx is NULL.
// For a fixed-key pool, pass pk = NULL and pk_len = 0.
int ml_dsa_verify(struct ml_dsa_verify_ctx *ctx, const u8 *pk, size_t pk_len, const u8 *msg, size_t msg_len, const u8 *context, size_t context_len, const u8 *sig, size_t sig_len, u8 prehash);

// Export the encoded public key; return the byte count on success.
int ml_dsa_get_pk(struct ml_dsa_keys *ctx, u8 *buffer, size_t size_buffer);
// Export the encoded secret key; return the byte count on success.
// Uses the signing workspace; serialize access to the key context.
int ml_dsa_get_sk(struct ml_dsa_keys *ctx, u8 *buffer, size_t size_buffer);

// Allocate a reusable verification pool with an optional fixed public key.
// Pass pk = NULL for per-call public keys.
struct ml_dsa_verify_ctx *ml_dsa_alloc_verify_pool(u8 level, size_t number_slots, u8 *pk, size_t size_pk);
// Release the verification pool after all active operations have completed.
void destructor_verify_pool(struct ml_dsa_verify_ctx *ctx);

#endif // ML_DSA_H

