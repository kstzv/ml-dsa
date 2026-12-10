// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

#include <stdio.h>
#include <sys/random.h>
#include "ml_dsa_userspace_port.h"
#include "ml_dsa.h"

// The general const for this test
#define NUMBER_ITER 100000
#define CHAR_SIZE   200
#define CONTEXT_SIZE 0

// Massives for main parameters
u8 sk_44[ML_DSA_44_SIZE_SK];
u8 sk_65[ML_DSA_65_SIZE_SK];
u8 sk_87[ML_DSA_87_SIZE_SK];

u8 pk_44[ML_DSA_44_SIZE_PK];
u8 pk_65[ML_DSA_65_SIZE_PK];
u8 pk_87[ML_DSA_87_SIZE_PK];

u8 sig_44[ML_DSA_44_SIZE_SIG];
u8 sig_65[ML_DSA_65_SIZE_SIG];
u8 sig_87[ML_DSA_87_SIZE_SIG];

u8 msg[CHAR_SIZE];
u8 *context = NULL;

u8 prehash = 0;
u8 deterministic = 0;

int main()
{
	int ret = 0;
	
	// Creare pools for everyone levels
	struct ml_dsa_verify_ctx *pool_44 = ml_dsa_alloc_verify_pool(44, 1, NULL, 0);
	struct ml_dsa_verify_ctx *pool_65 = ml_dsa_alloc_verify_pool(65, 1, NULL, 0);
	struct ml_dsa_verify_ctx *pool_87 = ml_dsa_alloc_verify_pool(87, 1, NULL, 0);
	if(!pool_44 || !pool_65 || !pool_87) { printf("Err in pool allocation\n"); ret = -1; goto ex; }
	
	// One full using API create functions
	for(size_t i = 0; i < NUMBER_ITER; i++)
	{
		// Create keys
		struct ml_dsa_keys *ctx_44 = ml_dsa_create_keys(44, NULL);
		if(!ctx_44) { printf("Err in ml_dsa_create_keys()\n"); ret = -1; break; }
		struct ml_dsa_keys *ctx_65 = ml_dsa_create_keys(65, NULL);
		if(!ctx_65) { printf("Err in ml_dsa_create_keys()\n"); ret = -1; goto clean_1; }
		struct ml_dsa_keys *ctx_87 = ml_dsa_create_keys(87, NULL);
		if(!ctx_87) { printf("Err in ml_dsa_create_keys()\n"); ret = -1; goto clean_2; }
		
		// Get private key
		ret = ml_dsa_get_sk(ctx_44, sk_44, ML_DSA_44_SIZE_SK);
		if(ret != ML_DSA_44_SIZE_SK) { printf("Err in ml_dsa_get_sk()\n"); ret = -1; goto clean_3; }
		ret = ml_dsa_get_sk(ctx_65, sk_65, ML_DSA_65_SIZE_SK);
		if(ret != ML_DSA_65_SIZE_SK) { printf("Err in ml_dsa_get_sk()\n"); ret = -1; goto clean_3; }
		ret = ml_dsa_get_sk(ctx_87, sk_87, ML_DSA_87_SIZE_SK);
		if(ret != ML_DSA_87_SIZE_SK) { printf("Err in ml_dsa_get_sk()\n"); ret = -1; goto clean_3; }
			
		// Impotr private keys to working context
		struct ml_dsa_keys *ctx_44_imp = ml_dsa_create_keys_object_from_imported_sk(sk_44, ML_DSA_44_SIZE_SK, 44);
		if(!ctx_44_imp) { printf("Err in ml_dsa_create_keys_object_from_imported_sk()\n"); ret = -1; goto clean_3; }
		struct ml_dsa_keys *ctx_65_imp = ml_dsa_create_keys_object_from_imported_sk(sk_65, ML_DSA_65_SIZE_SK, 65);
		if(!ctx_65_imp) { printf("Err in ml_dsa_create_keys_object_from_imported_sk()\n"); ret = -1; goto clean_4; }
		struct ml_dsa_keys *ctx_87_imp = ml_dsa_create_keys_object_from_imported_sk(sk_87, ML_DSA_87_SIZE_SK, 87);
		if(!ctx_87_imp) { printf("Err in ml_dsa_create_keys_object_from_imported_sk()\n"); ret = -1; goto clean_5; }
		
		// Get public key
		ret = ml_dsa_get_pk(ctx_44_imp, pk_44, ML_DSA_44_SIZE_PK);
		if(ret != ML_DSA_44_SIZE_PK) { printf("Err in ml_dsa_get_pk()\n"); ret = -1; goto clean_6; }
		ret = ml_dsa_get_pk(ctx_65_imp, pk_65, ML_DSA_65_SIZE_PK);
		if(ret != ML_DSA_65_SIZE_PK) { printf("Err in ml_dsa_get_pk()\n"); ret = -1; goto clean_6; }
		ret = ml_dsa_get_pk(ctx_87_imp, pk_87, ML_DSA_87_SIZE_PK);
		if(ret != ML_DSA_87_SIZE_PK) { printf("Err in ml_dsa_get_pk()\n"); ret = -1; goto clean_6; }
		
		// Get random messege
		size_t off = 0;
		while (off < CHAR_SIZE) 
		{
			int n = getrandom(msg + off, CHAR_SIZE - off, 0);
			if (n < 0) 
			{ 
				if (errno == EINTR) { continue; }
				ret = -1;
				goto clean_6;
			}
			off += (size_t)n;
		}
		
		// To sign
		ret = ml_dsa_sign(ctx_44_imp, msg, CHAR_SIZE, context, CONTEXT_SIZE, sig_44, ML_DSA_44_SIZE_SIG, prehash, deterministic, NULL);
		if(ret != 0) { printf("Err in ml_dsa_sign()\n"); goto clean_6; }
		ret = ml_dsa_sign(ctx_65_imp, msg, CHAR_SIZE, context, CONTEXT_SIZE, sig_65, ML_DSA_65_SIZE_SIG, prehash, deterministic, NULL);
		if(ret != 0) { printf("Err in ml_dsa_sign()\n"); goto clean_6; }
		ret = ml_dsa_sign(ctx_87_imp, msg, CHAR_SIZE, context, CONTEXT_SIZE, sig_87, ML_DSA_87_SIZE_SIG, prehash, deterministic, NULL);
		if(ret != 0) { printf("Err in ml_dsa_sign()\n"); goto clean_6; }
		
		// To verify
		ret = ml_dsa_verify(pool_44, pk_44, ML_DSA_44_SIZE_PK, msg, CHAR_SIZE, context, CONTEXT_SIZE, sig_44, ML_DSA_44_SIZE_SIG, prehash);
		if(ret != 0) { printf("Err in ml_dsa_verify()\n"); goto clean_6; }
		ret = ml_dsa_verify(pool_65, pk_65, ML_DSA_65_SIZE_PK, msg, CHAR_SIZE, context, CONTEXT_SIZE, sig_65, ML_DSA_65_SIZE_SIG, prehash);
		if(ret != 0) { printf("Err in ml_dsa_verify()\n"); goto clean_6; }
		ret = ml_dsa_verify(pool_87, pk_87, ML_DSA_87_SIZE_PK, msg, CHAR_SIZE, context, CONTEXT_SIZE, sig_87, ML_DSA_87_SIZE_SIG, prehash);
		if(ret != 0) { printf("Err in ml_dsa_verify()\n"); goto clean_6; }
		
		ret = 0;
		
		if(!(i%1000)) { printf("Pass..... %zu\n", i); }
		
		clean_6:
			ml_dsa_destroy_struct_keys(ctx_87_imp);
		clean_5:
			ml_dsa_destroy_struct_keys(ctx_65_imp);
		clean_4:
			ml_dsa_destroy_struct_keys(ctx_44_imp);
		clean_3:
			ml_dsa_destroy_struct_keys(ctx_87);
		clean_2:
			ml_dsa_destroy_struct_keys(ctx_65);
		clean_1:
			ml_dsa_destroy_struct_keys(ctx_44);
			if(ret != 0) { break; }
	}
	
	ex:
		destructor_verify_pool(pool_44);
		destructor_verify_pool(pool_65);
		destructor_verify_pool(pool_87);
	
	if(ret == 0) { printf("\nOK\n"); }
	else { printf("\nSHIT\n"); }
	
	return ret; 
}
		
		
		
		
		
















			
