// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

#include <stdio.h>
#include "ml_dsa_userspace_port.h"
#include "ml_dsa.h"
#include <jansson.h>
#include <limits.h>
#include <string.h>

#define MSG_MAX_SIZE 8192

u8 public_key[ML_DSA_87_SIZE_PK];
u8 mess[MSG_MAX_SIZE];
u8 context_m[ML_DSA_SIZE_MAX_CONTEXT];
u8 get_signature[ML_DSA_87_SIZE_SIG];

static int hexval(int c);
int read_hex_byte(const char *in, u8 *out, size_t size_out_mass);

int main()
{
	json_error_t error;

    json_t *prompt = json_load_file("prompt.json", 0, &error);
    if (!prompt) { return -1; }

    json_t *expected = json_load_file("expectedResults.json", 0, &error);
    if (!expected) { json_decref(prompt); return -1; }
    
    // Group arrays of both files
    json_t *groups = json_object_get(prompt, "testGroups");
    json_t *expected_groups = json_object_get(expected, "testGroups");
    
    size_t group_count = json_array_size(groups);
    
    for (size_t i = 0; i < group_count; i++) 
    {
		// Current group in each file
        json_t *group = json_array_get(groups, i);
        json_t *expected_group = json_array_get(expected_groups, i);
        
        // Fields of the current group
        json_int_t tgId = json_integer_value(json_object_get(group, "tgId"));
        
        const char *parameterSet = json_string_value(json_object_get(group, "parameterSet"));
        const char *signatureInterface = json_string_value(json_object_get(group, "signatureInterface"));
        
        if(strstr(signatureInterface, "internal")) { continue; }
        
        u8 level;
        size_t len_mes, len_context, len_sig, len_pk;
        if(strstr(parameterSet, "ML-DSA-44")) { level = 44; len_sig = ML_DSA_44_SIZE_SIG; len_pk = ML_DSA_44_SIZE_PK; }
        else if(strstr(parameterSet, "ML-DSA-65")) { level = 65; len_sig = ML_DSA_65_SIZE_SIG; len_pk = ML_DSA_65_SIZE_PK; }
        else if(strstr(parameterSet, "ML-DSA-87")) { level = 87; len_sig = ML_DSA_87_SIZE_SIG; len_pk = ML_DSA_87_SIZE_PK; }
        else { json_decref(prompt); json_decref(expected); return -1; }
        len_mes = 0;
        len_context = 0;
        
        // Test arrays of the current group
        json_t *tests = json_object_get(group, "tests");
        json_t *expected_tests = json_object_get(expected_group, "tests");
        
        size_t test_count = json_array_size(tests);
        
        for (size_t j = 0; j < test_count; j++) 
        {
			// Current test in both files
            json_t *test = json_array_get(tests, j);
            json_t *expected_test = json_array_get(expected_tests, j);
            
            // ІD test
            json_int_t tcId = json_integer_value(json_object_get(test, "tcId"));
            
            const char *pk = json_string_value(json_object_get(test, "pk"));
            const char *message = json_string_value(json_object_get(test, "message"));
            const char *context = json_string_value(json_object_get(test, "context"));
            const char *hashAlg = json_string_value(json_object_get(test, "hashAlg"));
            const char *signature = json_string_value(json_object_get(test, "signature"));
            
            u8 prehash;
			if(hashAlg && strcmp(hashAlg, "SHAKE-128") == 0) { prehash = 1; }
			else if(hashAlg && strcmp(hashAlg, "SHAKE-256") == 0) { prehash = 2; }
			else if(hashAlg && strcmp(hashAlg, "SHA3-224") == 0) { prehash = 3; }
			else if(hashAlg && strcmp(hashAlg, "SHA3-256") == 0) { prehash = 4; }
			else if(hashAlg && strcmp(hashAlg, "SHA3-384") == 0) { prehash = 5; }
			else if(hashAlg && strcmp(hashAlg, "SHA3-512") == 0) { prehash = 6; }
			else if(hashAlg && strcmp(hashAlg, "SHA2-224") == 0) { prehash = 7; }
			else if(hashAlg && strcmp(hashAlg, "SHA2-256") == 0) { prehash = 8; }
			else if(hashAlg && strcmp(hashAlg, "SHA2-384") == 0) { prehash = 9; }
			else if(hashAlg && strcmp(hashAlg, "SHA2-512") == 0) { prehash = 10; }
			else if(hashAlg && strcmp(hashAlg, "SHA2-512/224") == 0) { prehash = 11; }
			else if(hashAlg && strcmp(hashAlg, "SHA2-512/256") == 0) { prehash = 12; }
			else { prehash = 0; }
            
            int ret;
            
            ret = read_hex_byte(pk, public_key, len_pk);
			if(ret != (int)len_pk) { printf("Err in read_hex_byte()"); json_decref(prompt); json_decref(expected); return -1; }
			
			ret = read_hex_byte(message, mess, MSG_MAX_SIZE);
			if(ret < 0) { printf("Err in read_hex_byte()"); json_decref(prompt); json_decref(expected); return -1; }
			else { len_mes = (size_t)ret; }
			
			ret = read_hex_byte(context, context_m, ML_DSA_SIZE_MAX_CONTEXT);
			if(ret < 0) { printf("Err in read_hex_byte()"); json_decref(prompt); json_decref(expected); return -1; }
			else { len_context = (size_t)ret; }
			
			ret = read_hex_byte(signature, get_signature, len_sig);
			if(ret != (int)len_sig) { printf("Err in read_hex_byte()"); json_decref(prompt); json_decref(expected); return -1; }
			
			ret = ml_dsa_verify(NULL, public_key, len_pk, mess, len_mes, context_m, len_context, get_signature, len_sig, prehash);
			if(ret == -ML_DSA_ENOMEM) { printf("Mem err in ml_dsa_verify(), code %i\n", ret); json_decref(prompt); json_decref(expected); return -1; }
			
			bool ver_res = json_is_true(json_object_get(expected_test, "testPassed"));
			
			// Compare generated public key with NIST reference. Full byte-wise comparison ensures deterministic correctness.
			if(ret != 0 && !ver_res) { printf("\nDone.... In %zu vector in %zu block, in ML-DSA-%u level sequrity is identical with vector NIST....", j, i, level); }
			else if(ret == 0 && ver_res) { printf("\nDone.... In %zu vector in %zu block, in ML-DSA-%u level sequrity is identical with vector NIST....", j, i, level); }
			else { printf("\nWrong! In %zu vector in %zu block, in ML-DSA-%u level sequrity!", i, j, level); }
			
			// All data of the current vector are available here
            printf("tgId = %lld, tcId = %lld\n", (long long)tgId, (long long)tcId);
		}
	}
	
	json_decref(prompt);
    json_decref(expected);
    
    return 0;
}	


// Convert single HEX character to numeric value. 
// Returns:  0..15 on success or -1 on invalid input
static int hexval(int c)
{
	if(c >= '0' && c <= '9') { return c - '0'; }
	else if(c >= 'a' && c <= 'f') { return c - 'a' + 10; }
	else if(c >= 'A' && c <= 'F') { return c - 'A' + 10; }
	else { return -1; }
}

// Parse HEX string from JSON line into byte array.
// Expected format: "key": "A1B2C3..."
// Behavior: 1. Skips until third quote (start of HEX data)
// 2. Converts each pair of HEX chars into one byte
// 3. Performs validation on input format
// Returns: number of bytes written or -1 on error	
int read_hex_byte(const char *in, u8 *out, size_t size_out_mass)
{
    if (!in || !out) { return -1; }

    size_t len = strlen(in);

    if (len % 2 != 0) { return -1; }
    if (len / 2 > size_out_mass) { return -1; }
    if (len / 2 > INT_MAX) { return -1; }

    size_t out_counter = 0;

    while (out_counter < len / 2)
    {
        int high = hexval((unsigned char)in[out_counter * 2]);
        int low  = hexval((unsigned char)in[out_counter * 2 + 1]);

        if (high < 0 || low < 0) { return -1; }

        out[out_counter] = (u8)((high << 4) | low);

        out_counter++;
    }

    return (int)out_counter;
}

