
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#define DUDECT_IMPLEMENTATION
#include "dudect.h"

#include "ml_dsa_core_header.h"

#define NUMBER_MEASUREMENTS 50000
#define MAX_BATCHES 200

#define TEST_K ML_DSA_44_K
#define TEST_L ML_DSA_44_L
#define TEST_GAMMA1 ML_DSA_44_GAMMA1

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

// Fixed public seed for matrix A
static u8 rho[ML_DSA_32_BYTES];

// Memory for ML-DSA structures
static struct shake_ctx shake;

static u8 scratch_buffer[ML_DSA_SIZE_SCRATCH_BUFFER];
static u64 shake_state[ML_DSA_SIZE_MEM_KECCAK];

// Input and output vectors
static s32 vect[TEST_L * ML_DSA_N];
static s32 result[TEST_K * ML_DSA_N];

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

        for(size_t j = 0; j < TEST_K * ML_DSA_N; j++)
        {
            s32 coef = (s32)(rng_next(&rng_data_state)
                             % (2ULL * ML_DSA_Q - 1ULL));

            coef -= ML_DSA_Q - 1;

            if(classes[i] == 0) { coef = 0; }

            result[j] = coef;
        }

        memcpy(input, result, sizeof(result));
    }
}

// Function under test
u8 do_one_computation(u8 *data)
{
    memcpy(result, data, sizeof(result));

    int ret = mult_matrix(
        rho,
        vect,
        result,
        &shake,
        scratch_buffer,
        TEST_K,
        TEST_L,
        NULL
    );

    dudect_sink = (u8)result[0];

    return dudect_sink ^ (u8)ret;
}

// Run test
int main(void)
{
    // Initialize fixed public seed
    for(size_t i = 0; i < ML_DSA_32_BYTES; i++)
    {
        rho[i] = (u8)i;
    }

    // Initialize fixed non-zero input vector
    for(size_t i = 0; i < TEST_L * ML_DSA_N; i++)
    {
        u32 value = (u32)rng_next(&rng_data_state);

        value &= (2U * TEST_GAMMA1 - 1U);

        vect[i] = (s32)TEST_GAMMA1 - (s32)value;
    }

    // Convert fixed input vector to the NTT domain
    for(size_t i = 0; i < TEST_L; i++)
    {
        ml_dsa_ntt(vect + i * ML_DSA_N);
    }

    // Initialize SHAKE
    if(shake_ctx_get_mem(&shake, shake_state,
                        ML_DSA_SIZE_MEM_KECCAK) != 0)
    {
        return 2;
    }

    shake_ctx_zero(&shake);

    // Initialize dudect
    dudect_ctx_t ctx;
    dudect_config_t config;
    dudect_state_t state;

    config.chunk_size = sizeof(result);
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
