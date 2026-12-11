// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

// Verification workspace allocation and cleanup.
#include "ml_dsa_core_header.h"

struct ml_dsa_verify_workspace *ml_dsa_alloc_verify_works_struct(enum ml_dsa_level_k k, enum ml_dsa_level_l l, size_t number_slots);
void destructor_verify_works_struct(struct ml_dsa_verify_workspace *ctx, size_t size_pool);

// Allocate contiguous backing storage for all verification slots.
struct ml_dsa_verify_workspace *ml_dsa_alloc_verify_works_struct(enum ml_dsa_level_k k, enum ml_dsa_level_l l, size_t number_slots)
{
	if(number_slots == 0 || number_slots > MAX_NUMBER_SLOTS) { return NULL; }
	
	// Size scratch storage for the selected parameter set.
	size_t size_scratch_buffer;
	if(k == ML_DSA_44_K) { size_scratch_buffer = ML_DSA_SIZE_SCRATCH_BUFFER; }
	else if(k == ML_DSA_65_K) { size_scratch_buffer = ML_DSA_SIZE_SCRATCH_BUFFER + 512; }
	else if(k == ML_DSA_87_K) { size_scratch_buffer = ML_DSA_SIZE_SCRATCH_BUFFER * 2; }
	else { return NULL; }
	
	// Validate matrix dimensions.
	if(l != ML_DSA_44_L && l != ML_DSA_65_L && l != ML_DSA_87_L) { return NULL; }
	
	if(k == ML_DSA_44_K && l != ML_DSA_44_L) { return NULL; }
	if(k == ML_DSA_65_K && l != ML_DSA_65_L) { return NULL; }
	if(k == ML_DSA_87_K && l != ML_DSA_87_L) { return NULL; }
	
	// Allocate and zero the workspace descriptors.
	struct ml_dsa_verify_workspace *ctx;
	ctx = ml_dsa_alloc(sizeof(struct ml_dsa_verify_workspace) * number_slots);
	if(!ctx) { return NULL; }
	ml_dsa_memzero(ctx, sizeof(struct ml_dsa_verify_workspace) * number_slots);
	
	// Each slot holds one challenge polynomial and two k-polynomial vectors.
	ctx->poly_c = ml_dsa_alloc(((ML_DSA_N + (ML_DSA_N * k * 2)) * sizeof(s32)) * number_slots);
	if(!ctx->poly_c) { goto err_1; }
	ml_dsa_memzero(ctx->poly_c, ((ML_DSA_N + (ML_DSA_N * k * 2)) * sizeof(s32)) * number_slots);
	ctx->temp_vector_1 = ctx->poly_c + ML_DSA_N;
	ctx->temp_vector_2 = ctx->temp_vector_1 + ML_DSA_N * k;
	
	// Allocate per-slot byte scratch space in a single block.
	ctx->scratch_buffer = ml_dsa_alloc(size_scratch_buffer * number_slots);
	if(!ctx->scratch_buffer) { goto err_2; }
	ml_dsa_memzero(ctx->scratch_buffer, size_scratch_buffer * number_slots);
	
	// Allocate SHAKE contexts and their Keccak states separately.
	ctx->shake = ml_dsa_alloc(sizeof(struct ml_dsa_shake_ctx) * number_slots);
	if(!ctx->shake) { goto err_3; }
	ml_dsa_memzero(ctx->shake, sizeof(struct ml_dsa_shake_ctx) * number_slots);
	
	ctx->shake->state = ml_dsa_alloc(ML_DSA_SIZE_MEM_KECCAK * sizeof(u64) * number_slots);
	if(!ctx->shake->state) { goto err_4; }
	ml_dsa_memzero(ctx->shake->state, ML_DSA_SIZE_MEM_KECCAK * sizeof(u64) * number_slots);
	int ret = ml_dsa_shake_ctx_get_mem(ctx->shake, ctx->shake->state, ML_DSA_SIZE_MEM_KECCAK);
	if(ret != 0) { goto err_5; }
	
	ctx->k = k;
	ctx->l = l;
	ctx->next = NULL;
	// TODO: Initialize the atomic slot flag (is_free).
	
	// A single slot requires no further partitioning.
	if(number_slots == 1) { return ctx; }
	
	// Offsets into the backing allocations, starting at the second slot.
	s32 s32_conter = (ML_DSA_N + (ML_DSA_N * k * 2));
	size_t scratch_buffer_conter = size_scratch_buffer;
	u8 shake_counter = 1;
	u64 shake_mem_conter = ML_DSA_SIZE_MEM_KECCAK;
	
	// Assign disjoint buffer slices to the remaining slots.
	for(size_t i = 1; i < number_slots; i++)
	{
		struct ml_dsa_verify_workspace *inside_ctx = &ctx[i];
		
		inside_ctx->poly_c = ctx->poly_c + s32_conter;
		s32_conter += ML_DSA_N;
		
		inside_ctx->temp_vector_1 = ctx->poly_c + s32_conter;
		s32_conter += ML_DSA_N * k;
		
		inside_ctx->temp_vector_2 = ctx->poly_c + s32_conter;
		s32_conter += ML_DSA_N * k;
		
		inside_ctx->scratch_buffer = ctx->scratch_buffer + scratch_buffer_conter;
		scratch_buffer_conter += size_scratch_buffer;
		
		inside_ctx->shake = ctx->shake + shake_counter;
		shake_counter++;
		
		(void)ml_dsa_shake_ctx_get_mem(inside_ctx->shake, ctx->shake->state + shake_mem_conter, ML_DSA_SIZE_MEM_KECCAK);
		shake_mem_conter += ML_DSA_SIZE_MEM_KECCAK;
		
		inside_ctx->k = k;
		inside_ctx->l = l;
		// TODO: Initialize the atomic slot flag (is_free).
	}
	
	// Link workspace descriptors in allocation order.
	for(size_t i = 0; i + 1 < number_slots; i++)
	{
		ctx[i].next = &ctx[i + 1];
	}
	ctx[number_slots - 1].next = NULL;
	
	return ctx;
	
	// Release successfully allocated blocks in reverse order.
	err_5:
		ml_dsa_free(ctx->shake->state);
	err_4:
		ml_dsa_free(ctx->shake);
	err_3:
		ml_dsa_free(ctx->scratch_buffer);
	err_2:
		ml_dsa_free(ctx->poly_c);
	err_1:
		ml_dsa_free(ctx);
	return NULL;
}

// Wipe and free the backing allocations of the entire pool.
// ctx must point to the first slot; no slot may be in use.
void destructor_verify_works_struct(struct ml_dsa_verify_workspace *ctx, size_t size_pool)
{
	if(!ctx) { return; }
	
	// The first slot retains the base pointers of the shared allocations.
	if(ctx->poly_c)
	{
		ml_dsa_memzero(ctx->poly_c, ((ML_DSA_N + (ML_DSA_N * ctx->k * 2)) * sizeof(s32)) * size_pool);
		ml_dsa_free(ctx->poly_c);
	}
	
	// Recover the original per-slot scratch size.
	if(ctx->scratch_buffer)
	{
		size_t size_scratch_buffer = ML_DSA_SIZE_SCRATCH_BUFFER;
		if(ctx->k == ML_DSA_65_K) { size_scratch_buffer = ML_DSA_SIZE_SCRATCH_BUFFER + 512; }
		else if(ctx->k == ML_DSA_87_K) { size_scratch_buffer = ML_DSA_SIZE_SCRATCH_BUFFER * 2; }
		ml_dsa_memzero(ctx->scratch_buffer, size_scratch_buffer * size_pool);
		ml_dsa_free(ctx->scratch_buffer);
	}
	
	if(ctx->shake->state)
	{
		ml_dsa_memzero(ctx->shake->state, (ML_DSA_SIZE_MEM_KECCAK * sizeof(u64)) * size_pool);
		ml_dsa_free(ctx->shake->state);
	}
	
	if(ctx->shake)
	{
		ml_dsa_memzero(ctx->shake, sizeof(struct ml_dsa_shake_ctx) * size_pool);
		ml_dsa_free(ctx->shake);
	}
	
	ml_dsa_memzero(ctx, sizeof(struct ml_dsa_verify_workspace) * size_pool);
	ml_dsa_free(ctx);
}
	







