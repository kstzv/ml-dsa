// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#define DUDECT_IMPLEMENTATION
#include "dudect.h"

#include "ml_dsa_core_header.h"

#define NUMBER_MEASUREMENTS 50000
#define MAX_BATCHES 200

#define TEST_L ML_DSA_44_L
#define NUMBER_COEFS (TEST_L * ML_DSA_N)
#define PACKED_POLY_BYTES 96
#define PACKED_SIZE (TEST_L * PACKED_POLY_BYTES)

// Deterministic RNG
static u64 rng_class_state = 0x29AULL;
static u64 rng_data_state = 0xFEDCBA9876543210ULL;

static u64 rng_next(u64 *state)
{
    u64 x = *state;

    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;

    return *state = x;
}

// Memory for packed coefficients
static u8 buffer[PACKED_SIZE];

// Prevent optimization
static volatile size_t dudect_sink;

// Prepare test data
void prepare_inputs(dudect_config_t *c, u8 *input_data, u8 *classes)
{
    for(size_t i = 0; i < c->number_measurements; i++)
    {
        s32 *input = (s32 *)(input_data + i * c->chunk_size);

        classes[i] = (u8)(rng_next(&rng_class_state) & 1U);

        for(size_t j = 0; j < NUMBER_COEFS; j++)
        {
            s32 value = (s32)(rng_next(&rng_data_state) % 5U) - 2;

            if(classes[i] == 0) { value = 0; }

            input[j] = value;
        }
    }
}

// Function under test
u8 do_one_computation(u8 *data)
{
    dudect_sink = pack_s1_and_s2_44_87((const s32 *)data, buffer, TEST_L);
    return buffer[0];
}

// Run test
int main()
{
    dudect_ctx_t ctx;
    dudect_config_t config;
    dudect_state_t state;

    config.chunk_size = NUMBER_COEFS * sizeof(s32);
    config.number_measurements = NUMBER_MEASUREMENTS;

    if(dudect_init(&ctx, &config) != 0) { return 2; }

    // Run measurements
    for(size_t i = 0; i < MAX_BATCHES; i++)
    {
        state = dudect_main(&ctx);

        if(state == DUDECT_LEAKAGE_FOUND)
        {
            dudect_free(&ctx);
            return 1;
        }
    }

    dudect_free(&ctx);

    printf("No leakage evidence within the measurement limit.\n");

    return 0;
}


