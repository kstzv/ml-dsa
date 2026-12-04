
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#define DUDECT_IMPLEMENTATION
#include "dudect.h"

#include "ml_dsa_core_header.h"

#define NUMBER_MEASUREMENTS 50000
#define MAX_BATCHES 200

#define REDUCTIONS_PER_MEASUREMENT 64

#define MONT_BOUND ((INT64_C(1) << 31) * ML_DSA_Q)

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

// Prevent optimization
static volatile s32 dudect_sink;

// Prepare test data
void prepare_inputs(dudect_config_t *c,
                    u8 *input_data,
                    u8 *classes)
{
    for(size_t i = 0; i < c->number_measurements; i++)
    {
        u8 *input = input_data + i * c->chunk_size;

        classes[i] = (u8)(rng_next(&rng_class_state) & 1U);

        for(size_t j = 0; j < REDUCTIONS_PER_MEASUREMENT; j++)
        {
            s64 value = (s64)(
                rng_next(&rng_data_state) %
                (2ULL * (u64)MONT_BOUND - 1ULL)
            );

            value -= MONT_BOUND - 1;

            if(classes[i] == 0) { value = 0; }

            memcpy(input + j * sizeof(s64),
                   &value,
                   sizeof(s64));
        }
    }
}

// Function under test
u8 do_one_computation(u8 *data)
{
    for(size_t i = 0; i < REDUCTIONS_PER_MEASUREMENT; i++)
    {
        s64 value;

        memcpy(&value,
               data + i * sizeof(s64),
               sizeof(s64));

        dudect_sink = ml_dsa_montgomery_reduce(value);
    }

    return (u8)dudect_sink;
}

// Run test
int main(void)
{
    // Initialize dudect
    dudect_ctx_t ctx;
    dudect_config_t config;
    dudect_state_t state;

    config.chunk_size =
        REDUCTIONS_PER_MEASUREMENT * sizeof(s64);

    config.number_measurements = NUMBER_MEASUREMENTS;

    if(dudect_init(&ctx, &config) != 0)
    {
        return 2;
    }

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
