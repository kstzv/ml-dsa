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

#define TEST_GAMMA1 ML_DSA_65_87_GAMMA1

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

// Polynomial buffer
static s32 poly[ML_DSA_N];

// Prevent optimization
static volatile s32 dudect_sink;

// Prepare test data
void prepare_inputs(dudect_config_t *c, u8 *input_data, u8 *classes)
{
    for(size_t i = 0; i < c->number_measurements; i++)
    {
        u8 *input = input_data + i * c->chunk_size;

        classes[i] = (u8)(rng_next(&rng_class_state) & 1U);

        for(size_t j = 0; j < ML_DSA_N; j++)
        {
            u32 value = (u32)rng_next(&rng_data_state);

            value &= (2U * TEST_GAMMA1 - 1U);

            s32 coef = (s32)TEST_GAMMA1 - (s32)value;

            if(classes[i] == 0) { coef = 0; }

            poly[j] = coef;
        }

        memcpy(input, poly, sizeof(poly));
    }
}

// Function under test
u8 do_one_computation(u8 *data)
{
    memcpy(poly, data, sizeof(poly));

    ml_dsa_ntt(poly);

    dudect_sink = poly[0];

    return (u8)dudect_sink;
}

// Run test
int main()
{
    // Initialize dudect
    dudect_ctx_t ctx;
    dudect_config_t config;
    dudect_state_t state;

    config.chunk_size = sizeof(poly);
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

