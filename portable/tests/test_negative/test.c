// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

#include <stdio.h>
#include "ml_dsa_userspace_port.h"
#include "ml_dsa.h"

// The general const for this test
#define NUMB_LOOPS 		1000
#define TRUE_SIZE_PK    ML_DSA_44_SIZE_PK
#define TRUE_SIZE_SK    ML_DSA_44_SIZE_SK
#define TRUE_SIZE_SIGN  ML_DSA_44_SIZE_SIG

u8 true_level = 44;

static const u8 msg[] = "1234567890";
static const size_t msg_len = sizeof(msg) - 1;
u8 pk[TRUE_SIZE_PK];
u8 sk[TRUE_SIZE_SK];
u8 sign[TRUE_SIZE_SIGN];

int test_create_keys(u8 i);
int test_create_keys_imp(size_t size_buffer, u8 level);
int test_get_pk(size_t size_buffer, struct ml_dsa_keys *ctx, u8 true_level);
int test_get_sk(size_t size_buffer, struct ml_dsa_keys *ctx, u8 true_level);
int test_alloc_pool_ver(u8 level, size_t number_slots, size_t size_pk, struct ml_dsa_keys *keys);
int test_sign(size_t wrong_param, struct ml_dsa_keys *keys, u8 wrong_prehash_det);
int test_ver(size_t wrong_param, u8 wrong_prehash_det);

int main()
{
	// Create correct sign and keys
	struct ml_dsa_keys *ctx = ml_dsa_create_keys(true_level, NULL);
	if(!ctx) { printf("Err in inplementation - ml_dsa_create_keys()\n"); return -1; }
	
	int ret = ml_dsa_sign(ctx, msg, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, 0, 0, NULL);
	if(ret != 0) { ml_dsa_destroy_struct_keys(ctx); printf("Err in inplementation - ml_dsa_sign()\n"); return -1; }
	
	ret = ml_dsa_get_pk(ctx, pk, TRUE_SIZE_PK);
	if(ret != TRUE_SIZE_PK) { ml_dsa_destroy_struct_keys(ctx); printf("Err in inplementation - ml_dsa_get_pk()\n"); return -1; }
	
	ret = ml_dsa_verify(NULL, pk, TRUE_SIZE_PK, msg, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, 0);
	if(ret != 0) { ml_dsa_destroy_struct_keys(ctx); printf("Err in inplementation - ml_dsa_verify()\n"); return -1; }
	
	size_t i = 0;
	size_t wrong_param = 666;
	u8 wrong_level = 10;
	u8 wrong_prehash_det = 15;
	
	size_t create_keys_counter = 0;
	size_t create_keys_imp_counter = 0;
	size_t get_pk_counter = 0;
	size_t get_sk_counter = 0;
	size_t alloc_pool_conter = 0;
	size_t sign_conter = 0;
	size_t ver_conter = 0;
	
	// The main loop for random negative test on everyine iteration
	while(i < NUMB_LOOPS)
	{
		int ret = test_create_keys(wrong_level);
		if(ret != 0 && ret != 1) { ml_dsa_destroy_struct_keys(ctx); printf("Err in negative test - create_keys\n"); return -1; }
		if(ret == 0) { create_keys_counter++; }
		
		ret = test_create_keys_imp(wrong_param, wrong_level);
		if(ret != 0 && ret != 1) { ml_dsa_destroy_struct_keys(ctx); printf("Err in negative test - create_keys_imp\n"); return -1; }
		if(ret == 0) { create_keys_imp_counter++; }
		
		ret = test_get_pk(wrong_param, ctx, true_level);
		if(ret != 0 && ret != 1) { ml_dsa_destroy_struct_keys(ctx); printf("Err in negative test - get_pk\n"); return -1; }
		if(ret == 0) { get_pk_counter++; }
		
		ret = test_get_sk(wrong_param, ctx, true_level);
		if(ret != 0 && ret != 1) { ml_dsa_destroy_struct_keys(ctx); printf("Err in negative test - get_sk\n"); return -1; }
		if(ret == 0) { get_sk_counter++; }
		
		ret = test_alloc_pool_ver(wrong_level, wrong_param, wrong_param, ctx);
		if(ret != 0 && ret != 1) { ml_dsa_destroy_struct_keys(ctx); printf("Err in negative test - alloc_pool\n"); return -1; }
		if(ret == 0) { alloc_pool_conter++; }
		
		ret = test_sign(wrong_param, ctx, wrong_prehash_det);
		if(ret != 0 && ret != 1) { ml_dsa_destroy_struct_keys(ctx); printf("Err in negative test - sign\n"); return -1; }
		if(ret == 0) { sign_conter++; }
		
		ret = test_ver(wrong_param, wrong_prehash_det);
		if(ret != 0 && ret != 1) { ml_dsa_destroy_struct_keys(ctx); printf("Err in negative test - ver\n"); return -1; }
		if(ret == 0) { ver_conter++; }
		
		wrong_prehash_det += true_level;
		if(wrong_prehash_det < 15) { wrong_prehash_det += 15; }
		wrong_level += true_level;
		if(wrong_level < 10) { wrong_level += 10; }
		wrong_param += TRUE_SIZE_SK - TRUE_SIZE_PK;
		if(wrong_param > 10000) { wrong_param = wrong_param%666; }
		i++;
		
		if(i%50 == 0) { printf("It is ok\n"); }
	}
	
	ml_dsa_destroy_struct_keys(ctx);
	printf("All ok\n");
	return 0;
}

// Negative test for API func create keys
int test_create_keys(u8 i)
{
	if(i == 44 || i == 65 || i == 87) { return 1; }
	
	struct ml_dsa_keys *ctx = ml_dsa_create_keys(i, NULL);
	if(!ctx) { return 0; }
	else { ml_dsa_destroy_struct_keys(ctx); return -1; }
}

// Negative test for API func import keys
int test_create_keys_imp(size_t size_buffer, u8 level)
{
	if(size_buffer == TRUE_SIZE_SK && (level == true_level)) { return 1; }
	
	struct ml_dsa_keys *ctx = ml_dsa_create_keys_object_from_imported_sk(NULL, size_buffer, true_level);
	if(ctx) { ml_dsa_destroy_struct_keys(ctx); return -1; }
	
	u8 buffer[ML_DSA_87_SIZE_SK];
	
	ctx = ml_dsa_create_keys_object_from_imported_sk(buffer, size_buffer, 4);
	if(ctx) { ml_dsa_destroy_struct_keys(ctx); return -1; }
	
	ctx = ml_dsa_create_keys_object_from_imported_sk(buffer, ML_DSA_65_SIZE_SK, level);
	if(ctx) { ml_dsa_destroy_struct_keys(ctx); return -1; }
	
	ctx = ml_dsa_create_keys_object_from_imported_sk(buffer, size_buffer, level);
	if(ctx) { ml_dsa_destroy_struct_keys(ctx); return -1; }
	
	return 0;
}

// Negative test for API func get public keys
int test_get_pk(size_t size_buffer, struct ml_dsa_keys *ctx, u8 true_level)
{
	(void)true_level;
	if(size_buffer == TRUE_SIZE_PK) { return 1; }
	
	u8 buffer[TRUE_SIZE_PK];
	
	int ret = ml_dsa_get_pk(NULL, buffer, TRUE_SIZE_PK);
	if(ret == TRUE_SIZE_PK) { return -1; }
	
	ret = ml_dsa_get_pk(ctx, NULL, TRUE_SIZE_PK);
	if(ret == TRUE_SIZE_PK) { return -1; }
	
	ret = ml_dsa_get_pk(ctx, buffer, size_buffer);
	if(ret == TRUE_SIZE_PK) { return -1; }
	
	return 0;
}

// Negative test for API func get private keys
int test_get_sk(size_t size_buffer, struct ml_dsa_keys *ctx, u8 true_level)
{
	(void)true_level;
	if(size_buffer == TRUE_SIZE_SK) { return 1; }
	
	u8 buffer[TRUE_SIZE_SK];
	
	int ret = ml_dsa_get_sk(NULL, buffer, TRUE_SIZE_SK);
	if(ret == TRUE_SIZE_SK) { return -1; }
	
	ret = ml_dsa_get_sk(ctx, NULL, TRUE_SIZE_SK);
	if(ret == TRUE_SIZE_SK) { return -1; }
	
	ret = ml_dsa_get_sk(ctx, buffer, size_buffer);
	if(ret == TRUE_SIZE_SK) { return -1; }
	
	return 0;
}
	
// Negative test for API func create pool for verifies
int test_alloc_pool_ver(u8 level, size_t number_slots, size_t size_pk, struct ml_dsa_keys *keys)
{
	(void)keys;
	size_t slots = number_slots;
	if(level == 44 || level == 65 || level == 87) { return 1; }
	if(size_pk == TRUE_SIZE_PK) { return 1; }
	if(number_slots <= MAX_NUMBER_SLOTS) { slots += MAX_NUMBER_SLOTS + 1; }
	
	u8 buffer[TRUE_SIZE_PK];
	
	struct ml_dsa_verify_ctx *ctx;
	ctx = ml_dsa_alloc_verify_pool(true_level, 100, buffer, size_pk);
	if(ctx) { return -1; }
	
	ctx = ml_dsa_alloc_verify_pool(level, 100, NULL, 0);
	if(ctx) { return -1; }
	
	ctx = ml_dsa_alloc_verify_pool(65, slots, NULL, 0);
	if(ctx) { return -1; }
	
	return 0;
}

// Negative test for API func signature
int test_sign(size_t wrong_param, struct ml_dsa_keys *keys, u8 wrong_prehash_det)
{
	if(wrong_param == TRUE_SIZE_SIGN || wrong_param <= ML_DSA_SIZE_MAX_CONTEXT || wrong_prehash_det < 15) { return 1; }
	
	u8 sign[ML_DSA_44_SIZE_SIG];
		
	int ret = ml_dsa_sign(NULL, msg, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, 0, 0, NULL);
	if(!ret) { return -1; }
	
	ret = ml_dsa_sign(keys, NULL, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, 0, 0, NULL);
	if(!ret) { return -1; }
	
	ret = ml_dsa_sign(keys, msg, msg_len, NULL, wrong_param, sign, TRUE_SIZE_SIGN, 0, 0, NULL);
	if(!ret) { return -1; }
	
	ret = ml_dsa_sign(keys, msg, msg_len, NULL, 0, NULL, TRUE_SIZE_SIGN, 0, 0, NULL);
	if(!ret) { return -1; }
	
	ret = ml_dsa_sign(keys, msg, msg_len, NULL, 0, sign, (wrong_param%1000), 0, 0, NULL);
	if(!ret) { return -1; }
	
	ret = ml_dsa_sign(keys, msg, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, wrong_prehash_det, 0, NULL);
	if(!ret) { return -1; }
	
	ret = ml_dsa_sign(keys, msg, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, 0, wrong_prehash_det, NULL);
	if(!ret) { return -1; }
	
	return 0;
}

// Negative test for API func veryfication
int test_ver(size_t wrong_param, u8 wrong_prehash_det)
{
	if(wrong_param == TRUE_SIZE_PK || wrong_param == TRUE_SIZE_SIGN || wrong_param <= ML_DSA_SIZE_MAX_CONTEXT || wrong_prehash_det < 15) { return 1; }
		
	int ret = ml_dsa_verify(NULL, NULL, TRUE_SIZE_PK, msg, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, 0);
	if(!ret) { return -1; }
	
	ret = ml_dsa_verify(NULL, pk, wrong_param, msg, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, 0);
	if(!ret) { return -1; }
	
	ret = ml_dsa_verify(NULL, pk, TRUE_SIZE_PK, NULL, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, 0);
	if(!ret) { return -1; }
	
	ret = ml_dsa_verify(NULL, pk, TRUE_SIZE_PK, msg, msg_len, NULL, 100, sign, TRUE_SIZE_SIGN, 0);
	if(!ret) { return -1; }
	
	ret = ml_dsa_verify(NULL, pk, TRUE_SIZE_PK, msg, msg_len, NULL, 0, NULL, TRUE_SIZE_SIGN, 0);
	if(!ret) { return -1; }
	
	ret = ml_dsa_verify(NULL, pk, TRUE_SIZE_PK, msg, msg_len, NULL, 0, sign, wrong_param, 0);
	if(!ret) { return -1; }
	
	ret = ml_dsa_verify(NULL, pk, TRUE_SIZE_PK, msg, msg_len, NULL, 0, sign, TRUE_SIZE_SIGN, wrong_prehash_det);
	if(!ret) { return -1; }
	
	return 0;
}














