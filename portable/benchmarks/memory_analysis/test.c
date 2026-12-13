// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

// Memory accounting test for ML-DSA
#include <stdio.h>
#include <ml_dsa.h>

// Counts requested heap bytes, including structure padding, but excluding
// allocator overhead, stack, static data and caller-owned buffers.
// Compile with the same port and matrix flags as the ML-DSA library.

static const size_t KB = 1024;

static void print_memory(const char *name, size_t bytes)
{
	printf("\t%-48s %zu bytes (%zu KiB and %zu bytes)\n", name, bytes, bytes / KB, bytes % KB);
}

// ml_dsa_alloc_struct_keys() in ml_dsa_create_keys.c
static size_t count_keys_memory(size_t k, size_t l)
{
	size_t total = 0;

	total += sizeof(struct ml_dsa_keys);
	total += ML_DSA_32_BYTES + 320 * k;           // packed pk
	total += (l + k) * ML_DSA_N * sizeof(s32);    // s1 and s2: one allocation
	total += k * ML_DSA_N * sizeof(s32);          // t0
	return total;
}

static size_t count_sign_workspace(size_t k, size_t l)
{
	size_t total = 0;

	total += sizeof(struct ml_dsa_workspace);

	// One allocation: temp_vector_buffer, vect_w, vect_y, poly_c,
	// and optionally full_matrix_buffer_sing.
	total += k * ML_DSA_N * sizeof(s32);          // temp_vector_buffer
	total += k * ML_DSA_N * sizeof(s32);          // vect_w
	total += l * ML_DSA_N * sizeof(s32);          // vect_y
	total += ML_DSA_N * sizeof(s32);              // poly_c
	#if ML_DSA_FULL_MATRIX_BUFFER_SIGN
	total += k * l * ML_DSA_N * sizeof(s32);      // full matrix A
	#endif

	total += ML_DSA_SIZE_SCRATCH_BUFFER;
	total += sizeof(struct ml_dsa_shake_ctx);
	total += ML_DSA_SIZE_MEM_KECCAK * sizeof(u64);
	return total;
}

// ml_dsa_alloc_verify_works_struct() in ml_dsa_get_verify_mem.c
static size_t count_verify_slot(size_t k)
{
	size_t total = 0;

	// The actual allocator uses five contiguous blocks for all slots.
	// Their requested sizes are linear in number_slots.
	total += sizeof(struct ml_dsa_verify_workspace);
	total += ML_DSA_N * sizeof(s32);              // poly_c
	total += k * ML_DSA_N * sizeof(s32);          // temp_vector_1
	total += k * ML_DSA_N * sizeof(s32);          // temp_vector_2

	if(k == ML_DSA_44_K) { total += ML_DSA_SIZE_SCRATCH_BUFFER; }
	else if(k == ML_DSA_65_K) { total += ML_DSA_SIZE_SCRATCH_BUFFER + 512; }
	else if(k == ML_DSA_87_K) { total += ML_DSA_SIZE_SCRATCH_BUFFER * 2; }

	total += sizeof(struct ml_dsa_shake_ctx);
	total += ML_DSA_SIZE_MEM_KECCAK * sizeof(u64);
	return total;
}

// ml_dsa_alloc_verify_pool() in ml_dsa.c
static size_t count_verify_persistent(size_t k, size_t l, bool fixed_pk)
{
	size_t total = sizeof(struct ml_dsa_verify_ctx);

	if(fixed_pk)
	{
		total += k * ML_DSA_N * sizeof(s32);      // shared unpacked t1 (NTT)
		#if ML_DSA_FULL_MATRIX_BUFFER
		total += k * l * ML_DSA_N * sizeof(s32);  // shared matrix A, same block as t1
		#endif
	}
	#if !ML_DSA_FULL_MATRIX_BUFFER
	(void)l;
	#endif
	return total;
}

static void count_memory(unsigned level, size_t k, size_t l, size_t pk_bytes, size_t sk_bytes, size_t sig_bytes)
{
	const size_t total_keys_memory = count_keys_memory(k, l);
	const size_t total_sign_workspace = count_sign_workspace(k, l);
	const size_t total_sign_memory = total_keys_memory + total_sign_workspace;
	const size_t total_per_slot_memory = count_verify_slot(k);
	const size_t total_persistent_memory = count_verify_persistent(k, l, false);
	const size_t total_fixed_pk_memory = count_verify_persistent(k, l, true);
	const size_t total_temp_memory = 0; // no additional heap blocks for key generation

	printf("\n======================================================================\n");
	printf("ML-DSA-%u (k = %zu, l = %zu)\n", level, k, l);

	printf("\n1. Key generation and signing\n");
	print_memory("Persistent key data:", total_keys_memory);
	print_memory("Persistent signing workspace:", total_sign_workspace);
	print_memory("Additional temporary initialization heap:", total_temp_memory);
	print_memory("Total key generation / signing context:", total_sign_memory);
	print_memory("Additional heap during signing:", 0);

	printf("\n2. Verification without a pool\n");
	print_memory("Temporary heap per verification:", total_per_slot_memory);

	printf("\n3. Verification pool\n");
	print_memory("Persistent memory (variable public key):", total_persistent_memory);
	print_memory("Persistent memory (fixed public key):", total_fixed_pk_memory);
	print_memory("Memory per verification slot:", total_per_slot_memory);
	print_memory("Additional heap during pooled verification:", 0);

	for(size_t slots = 1; slots <= MAX_NUMBER_SLOTS; )
	{
		const size_t variable_pool = total_persistent_memory + total_per_slot_memory * slots;
		const size_t fixed_pool = total_fixed_pk_memory + total_per_slot_memory * slots;

		printf("\n\tPool with %zu slot(s):\n", slots);
		print_memory("Variable public key:", variable_pool);
		print_memory("Fixed public key:", fixed_pool);
		print_memory("Signer + variable-PK pool:", total_sign_memory + variable_pool);
		print_memory("Signer + fixed-PK pool:", total_sign_memory + fixed_pool);

		if(slots > MAX_NUMBER_SLOTS / 2) { break; }
		slots *= 2;
	}

	printf("\n4. Full matrix payload (already counted if allocated)\n");
	print_memory("Matrix A (one copy):", k * l * ML_DSA_N * sizeof(s32));
	printf("\tSigning: %s\n", ML_DSA_FULL_MATRIX_BUFFER_SIGN ? "allocated in signer" : "not allocated");
	printf("\tVerification: %s\n", ML_DSA_FULL_MATRIX_BUFFER ? "allocated once in fixed-PK pool only" : "not allocated");

	printf("\n5. Caller-owned serialized buffers (not added to totals)\n");
	print_memory("Public key (export/input):", pk_bytes);
	print_memory("Secret key (export/import):", sk_bytes);
	print_memory("Signature:", sig_bytes);
	print_memory("All three buffers, if kept simultaneously:", pk_bytes + sk_bytes + sig_bytes);
}

int main()
{
	printf("\nML-DSA memory consumption\n");
	printf("Requested heap bytes; sizeof includes structure padding.\n");
	printf("Stack, static data, allocator overhead and caller buffers are excluded.\n");
	printf("A signing context retains its key generation workspace.\n");
	printf("A verification slot represents one concurrent verification context.\n");
	printf("Pointer size: %zu bytes\n", sizeof(void *));
	printf("ML_DSA_FULL_MATRIX_BUFFER_SIGN = %d\n", !!ML_DSA_FULL_MATRIX_BUFFER_SIGN);
	printf("ML_DSA_FULL_MATRIX_BUFFER = %d\n", !!ML_DSA_FULL_MATRIX_BUFFER);

	count_memory(44, ML_DSA_44_K, ML_DSA_44_L, ML_DSA_44_SIZE_PK, ML_DSA_44_SIZE_SK, ML_DSA_44_SIZE_SIG);
	count_memory(65, ML_DSA_65_K, ML_DSA_65_L, ML_DSA_65_SIZE_PK, ML_DSA_65_SIZE_SK, ML_DSA_65_SIZE_SIG);
	count_memory(87, ML_DSA_87_K, ML_DSA_87_L, ML_DSA_87_SIZE_PK, ML_DSA_87_SIZE_SK, ML_DSA_87_SIZE_SIG);

	printf("\n======================================================================\n");
	return 0;
}
