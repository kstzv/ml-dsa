// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <stdlib.h>
#include "ml_dsa.h"

#define BENCH_ITERATIONS 10000
#define BENCH_MSG_SIZE   32

// 0 = hedged/randomized signing; 1 = deterministic signing
#define BENCH_DETERMINISTIC 0

// Function for fixed time
static u64 now_ns()
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (u64)ts.tv_sec * UINT64_C(1000000000) + (u64)ts.tv_nsec;
}

static int benchmark_level(u8 level, size_t pk_size, size_t sig_size)
{
    static u8 msg[BENCH_MSG_SIZE] = { 0x42 };
    static u8 pk[ML_DSA_87_SIZE_PK];
    static u8 sig[ML_DSA_87_SIZE_SIG];

    u64 keygen_ns = 0, sign_ns = 0, get_pk_ns = 0;
    u64 verify_ns = 0, destroy_ns = 0;

	// The main loop
    for (size_t i = 0; i < BENCH_ITERATIONS; ++i) 
    {
        u64 start, end;
        int ret;
        const char *failed;
		
		// Create keys
        start = now_ns();
        struct ml_dsa_keys *keys = ml_dsa_create_keys(level, NULL);
        end = now_ns();
        keygen_ns += end - start;
        if(!keys) { fprintf(stderr, "ML-DSA-%u, iteration %zu: keygen failed\n", (unsigned)level, i + 1); return -1; }

		// Sign process
        start = now_ns();
        ret = ml_dsa_sign(keys, msg, sizeof(msg), NULL, 0, sig, sig_size, 0, BENCH_DETERMINISTIC, NULL);
        end = now_ns();
        sign_ns += end - start;
        if(ret != 0) { failed = "sign"; goto error; }
		
		// Get public key
        start = now_ns();
        ret = ml_dsa_get_pk(keys, pk, pk_size);
        end = now_ns();
        get_pk_ns += end - start;
        if(ret != (int)pk_size) { failed = "get_pk"; goto error; }
		
		// Verifycation
        start = now_ns();
        ret = ml_dsa_verify(NULL, pk, pk_size, msg, sizeof(msg), NULL, 0, sig, sig_size, 0);
        end = now_ns();
        verify_ns += end - start;
        if(ret != 0) { failed = "verify"; goto error; }

		// Ruin curr context keys
        start = now_ns();
        ml_dsa_destroy_struct_keys(keys);
        end = now_ns();
        destroy_ns += end - start;
        continue;

    error:
        fprintf(stderr, "ML-DSA-%u, iteration %zu: %s failed (%d)\n", (unsigned)level, i + 1, failed, ret);
        ml_dsa_destroy_struct_keys(keys);
        return -1;
    }

    const double scale = 1000.0 * BENCH_ITERATIONS; // ns -> mean us
    const u64 total_ns = keygen_ns + sign_ns + get_pk_ns + verify_ns + destroy_ns;

    printf("ML-DSA-%u (%zu successful iterations)\n", (unsigned)level, (size_t)BENCH_ITERATIONS);
    printf("  KeyGen:       %10.3f us\n", keygen_ns / scale);
    printf("  Sign:         %10.3f us\n", sign_ns / scale);
    printf("  Get PK:       %10.3f us\n", get_pk_ns / scale);
    printf("  Verify:       %10.3f us\n", verify_ns / scale);
    printf("  Destroy:      %10.3f us\n", destroy_ns / scale);
    printf("  Total (sum):  %10.3f us (%0.3f ms)\n\n", total_ns / scale, total_ns / (scale * 1000.0));
    return 0;
}

int main()
{
    printf("ML-DSA speed benchmark\n");
    printf("Iterations per level: %zu\n", (size_t)BENCH_ITERATIONS);
    printf("Message: %zu bytes; pure ML-DSA; empty context\n", (size_t)BENCH_MSG_SIZE);
    printf("Signing: %s; system entropy; verification without pool\n", BENCH_DETERMINISTIC ? "deterministic" : "hedged");
    printf("ML_DSA_FULL_MATRIX_BUFFER_SIGN: %d\n\n", ML_DSA_FULL_MATRIX_BUFFER_SIGN);

    if (benchmark_level(44, ML_DSA_44_SIZE_PK, ML_DSA_44_SIZE_SIG) != 0 ||
			benchmark_level(65, ML_DSA_65_SIZE_PK, ML_DSA_65_SIZE_SIG) != 0 ||
				benchmark_level(87, ML_DSA_87_SIZE_PK, ML_DSA_87_SIZE_SIG) != 0) { return -1; }

    return 0;
}
