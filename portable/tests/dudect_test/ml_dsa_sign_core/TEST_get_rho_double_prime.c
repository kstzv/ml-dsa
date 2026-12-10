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

// Memory for ML-DSA structures
static struct ml_dsa_keys keys;
static struct ml_dsa_workspace workspace;
static struct shake_ctx shake;

static u8 scratch_buffer[ML_DSA_SIZE_SCRATCH_BUFFER];
static u64 shake_state[25];

// static volatile u8 dudect_sink;

// Prepare test data
void prepare_inputs(dudect_config_t *c, u8 *input_data, u8 *classes)
{
    for(size_t i = 0; i < c->number_measurements; i++)
    {
        u8 *input = input_data + i * c->chunk_size;

        classes[i] = (u8)(rng_next(&rng_class_state) & 1U);

        for(size_t j = 0; j < c->chunk_size; j++)
        {
            u8 value = (u8)rng_next(&rng_data_state);

            if(classes[i] == 0) { value = 0; }

            input[j] = value;
        }
    }
}

// Function under test
u8 do_one_computation(u8 *data)
{
    memcpy(keys.K, data, ML_DSA_32_BYTES);

    get_rho_double_prime(&keys, 1, NULL);
    
    return workspace.rho_double_prime[0];

    // dudect_sink = workspace.rho_double_prime[0];

   //  return dudect_sink;
}

// Run test
int main()
{
    // Initialize ML-DSA structures
    keys.workspace = &workspace;

    workspace.scratch_buffer = scratch_buffer;
    workspace.shake = &shake;

    if(shake_ctx_get_mem(&shake, shake_state, 25) != 0) { return 2; }
    shake_ctx_zero(&shake);

    memset(workspace.mu, 0xA5, ML_DSA_64_BYTES);

    // Initialize dudect
    dudect_ctx_t ctx;
    dudect_config_t config;
    dudect_state_t state;

    config.chunk_size = ML_DSA_32_BYTES;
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
