
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#define DUDECT_IMPLEMENTATION
#include "dudect.h"

#include "ml_dsa.h"

#define NUMBER_MEASUREMENTS 50000
#define MAX_BATCHES 200

#define TEST_LEVEL 44

#if TEST_LEVEL == 44

    #define TEST_K ML_DSA_44_K
    #define TEST_L ML_DSA_44_L
    #define TEST_ETA ML_DSA_44_87_ETA
    #define TEST_SK_SIZE ML_DSA_44_SIZE_SK

#elif TEST_LEVEL == 65

    #define TEST_K ML_DSA_65_K
    #define TEST_L ML_DSA_65_L
    #define TEST_ETA ML_DSA_65_ETA
    #define TEST_SK_SIZE ML_DSA_65_SIZE_SK

#elif TEST_LEVEL == 87

    #define TEST_K ML_DSA_87_K
    #define TEST_L ML_DSA_87_L
    #define TEST_ETA ML_DSA_44_87_ETA
    #define TEST_SK_SIZE ML_DSA_87_SIZE_SK

#else
    #error "Invalid ML-DSA level"
#endif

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

// Input data for one measurement
struct test_input
{
    s32 s1[TEST_L * ML_DSA_N];
    s32 s2[TEST_K * ML_DSA_N];
    s32 t0[TEST_K * ML_DSA_N];

    u8 K[ML_DSA_32_BYTES];
};

// Memory for ML-DSA structures
static struct ml_dsa_keys keys;
static struct ml_dsa_workspace workspace;

// Contiguous workspace memory
static s32 workspace_buffer[
    (2 * TEST_K + TEST_L) * ML_DSA_N
];

// Output buffer
static u8 sk_buffer[TEST_SK_SIZE];

// Prevent optimization
static volatile int dudect_sink;

// Prepare test data
void prepare_inputs(dudect_config_t *c, u8 *input_data, u8 *classes)
{
    for(size_t i = 0; i < c->number_measurements; i++)
    {
        struct test_input *input =
            (struct test_input *)(input_data + i * c->chunk_size);

        classes[i] = (u8)(rng_next(&rng_class_state) & 1U);

        // Generate s1
        for(size_t j = 0; j < TEST_L * ML_DSA_N; j++)
        {
            s32 value = (s32)(
                rng_next(&rng_data_state) % (2 * TEST_ETA + 1)
            ) - TEST_ETA;

            if(classes[i] == 0) { value = 0; }

            input->s1[j] = value;
        }

        // Generate s2
        for(size_t j = 0; j < TEST_K * ML_DSA_N; j++)
        {
            s32 value = (s32)(
                rng_next(&rng_data_state) % (2 * TEST_ETA + 1)
            ) - TEST_ETA;

            if(classes[i] == 0) { value = 0; }

            input->s2[j] = value;
        }

        // Generate t0
        for(size_t j = 0; j < TEST_K * ML_DSA_N; j++)
        {
            s32 value = 4096 -
                (s32)(rng_next(&rng_data_state) & 0x1FFFU);

            if(classes[i] == 0) { value = 0; }

            input->t0[j] = value;
        }

        // Generate secret seed K
        for(size_t j = 0; j < ML_DSA_32_BYTES; j++)
        {
            u8 value = (u8)rng_next(&rng_data_state);

            if(classes[i] == 0) { value = 0; }

            input->K[j] = value;
        }

        // Convert s1 to NTT representation
        for(size_t j = 0; j < TEST_L; j++)
        {
            ml_dsa_ntt(input->s1 + j * ML_DSA_N);
        }

        // Convert s2 and t0 to NTT representation
        for(size_t j = 0; j < TEST_K; j++)
        {
            ml_dsa_ntt(input->s2 + j * ML_DSA_N);
            ml_dsa_ntt(input->t0 + j * ML_DSA_N);
        }
    }
}

// Function under test
u8 do_one_computation(u8 *data)
{
    struct test_input *input = (struct test_input *)data;

    keys.s1 = input->s1;
    keys.s2 = input->s2;
    keys.t0 = input->t0;

    memcpy(keys.K, input->K, ML_DSA_32_BYTES);

    dudect_sink = ml_dsa_get_sk(
        &keys, sk_buffer, TEST_SK_SIZE
    );

    return sk_buffer[2 * ML_DSA_32_BYTES + ML_DSA_64_BYTES];
}

// Run test
int main(void)
{
    // Initialize ML-DSA structures
    keys.workspace = &workspace;
    keys.k = TEST_K;
    keys.l = TEST_L;
    keys.eta = TEST_ETA;

    // Initialize contiguous workspace
    workspace.temp_vector_buffer = workspace_buffer;

    workspace.vect_w =
        workspace.temp_vector_buffer + TEST_K * ML_DSA_N;

    workspace.vect_y =
        workspace.vect_w + TEST_K * ML_DSA_N;

    // Initialize dudect
    dudect_ctx_t ctx;
    dudect_config_t config;
    dudect_state_t state;

    config.chunk_size = sizeof(struct test_input);
    config.number_measurements = NUMBER_MEASUREMENTS;

    if(dudect_init(&ctx, &config) != 0)
    {
        return 2;
    }

    printf("Testing ML-DSA-%d\n", TEST_LEVEL);

    // Run measurements
    for(size_t i = 0; i < MAX_BATCHES; i++)
    {
        state = dudect_main(&ctx);

        if(dudect_sink != TEST_SK_SIZE)
        {
            dudect_free(&ctx);

            fprintf(stderr, "Secret key export failed.\n");

            return 2;
        }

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



