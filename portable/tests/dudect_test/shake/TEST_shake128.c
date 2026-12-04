
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#define DUDECT_IMPLEMENTATION
#include "dudect.h"

#include "ml_dsa_core_header.h"
#include "shake.h"

#define NUMBER_MEASUREMENTS 50000
#define MAX_BATCHES 200

#define INPUT_SIZE 512
#define OUTPUT_SIZE 512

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

// SHAKE128 context and buffers
static struct shake_ctx shake;
static u64 shake_state[25];

static u8 input_buffer[INPUT_SIZE];
static u8 output_buffer[OUTPUT_SIZE * 2];

// Prevent optimization
static volatile u8 dudect_sink;

// Prepare test data
void prepare_inputs(dudect_config_t *c,
                    u8 *input_data,
                    u8 *classes)
{
    for(size_t i = 0; i < c->number_measurements; i++)
    {
        u8 *input = input_data + i * c->chunk_size;

        classes[i] = (u8)(rng_next(&rng_class_state) & 1U);

        for(size_t j = 0; j < INPUT_SIZE; j++)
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
    memcpy(input_buffer, data, sizeof(input_buffer));

    // Reset context and internal state
    shake_ctx_zero(&shake);

    // Initialize SHAKE128
    shake_ctx_init(
        &shake,
        output_buffer,
        OUTPUT_SIZE,
        input_buffer,
        INPUT_SIZE
    );

    // Absorb, finalize and squeeze
    shake128(&shake);

    // Continue squeezing
    shake.out = output_buffer + OUTPUT_SIZE;
    shake.outlen = OUTPUT_SIZE;

    shake128(&shake);

    // Prevent optimization
    dudect_sink = output_buffer[0] ^
                  output_buffer[OUTPUT_SIZE] ^
                  output_buffer[2 * OUTPUT_SIZE - 1];

    return dudect_sink;
}

// Run test
int main(void)
{
    // Initialize SHAKE context memory
    if(shake_ctx_get_mem(&shake, shake_state, 25) != 0)
    {
        return 2;
    }

    // Initialize dudect
    dudect_ctx_t ctx;
    dudect_config_t config;
    dudect_state_t state;

    config.chunk_size = INPUT_SIZE;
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
            shake_ctx_zero(&shake);
            return 1;
        }
    }

    dudect_free(&ctx);
    shake_ctx_zero(&shake);

    printf("No leakage evidence within the measurement limit.\n");

    return 0;
}

