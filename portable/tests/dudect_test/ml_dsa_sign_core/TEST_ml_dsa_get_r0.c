#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define DUDECT_IMPLEMENTATION
#include "dudect.h"

#include "ml_dsa_core_header.h"


// Change security level here: 44, 65, 87
#define TEST_LEVEL 87

#if TEST_LEVEL == 44

    #define TEST_K ML_DSA_44_K
    #define TEST_L ML_DSA_44_L
    #define TEST_ETA ML_DSA_44_87_ETA
    #define TEST_GAMMA ML_DSA_44_GAMMA2

#elif TEST_LEVEL == 65

    #define TEST_K ML_DSA_65_K
    #define TEST_L ML_DSA_65_L
    #define TEST_ETA ML_DSA_65_ETA
    #define TEST_GAMMA ML_DSA_65_87_GAMMA2

#elif TEST_LEVEL == 87

    #define TEST_K ML_DSA_87_K
    #define TEST_L ML_DSA_87_L
    #define TEST_ETA ML_DSA_44_87_ETA
    #define TEST_GAMMA ML_DSA_65_87_GAMMA2

#else
    #error "Invalid ML-DSA security level"
#endif


#define COEFS (TEST_K * ML_DSA_N)
#define NUMBER_MEASUREMENTS 10000
#define MAX_MEASUREMENTS 10000000ULL


struct test_input
{
    s32 s2[COEFS];
    s32 w[COEFS];
};


static struct ml_dsa_keys keys;
static struct ml_dsa_workspace workspace;

static struct test_input fixed_input;

static s32 temp_vector[COEFS];
static s32 poly_c[ML_DSA_N];


// Generate valid secret vector s2 and vector w
static void generate_input(struct test_input *input)
{
    u8 buffer[COEFS];

    const unsigned range = 2 * TEST_ETA + 1;
    const unsigned limit = 256 - (256 % range);

    randombytes(buffer, sizeof(buffer));

    for (size_t i = 0; i < COEFS; i++)
    {
        u8 val = buffer[i];

        while (val >= limit)
        {
            randombytes(&val, 1);
        }

        input->s2[i] = TEST_ETA - (s32)(val % range);
    }

    // Transform s2 into NTT representation
    for (size_t i = 0; i < TEST_K; i++)
    {
        ml_dsa_ntt(input->s2 + i * ML_DSA_N);
    }

    // Generate w in the range [0, q - 1]
    randombytes((u8 *)input->w, sizeof(input->w));

    for (size_t i = 0; i < COEFS; i++)
    {
        u32 val = (u32)input->w[i];

        val &= 0x7FFFFFU;

        while (val >= ML_DSA_Q)
        {
            randombytes((u8 *)&val, sizeof(val));
            val &= 0x7FFFFFU;
        }

        input->w[i] = (s32)val;
    }
}


// DUDECT: function under test
uint8_t do_one_computation(uint8_t *data)
{
    struct test_input *input =
        (struct test_input *)data;

    keys.s2 = input->s2;
    workspace.vect_w = input->w;

    return (uint8_t)ml_dsa_get_r0(&keys);
}


// DUDECT: fixed vs random inputs
void prepare_inputs(dudect_config_t *c,
                    uint8_t *input_data,
                    uint8_t *classes)
{
    for (size_t i = 0; i < c->number_measurements; i++)
    {
        struct test_input *input =
            (struct test_input *)
            (input_data + i * c->chunk_size);

        classes[i] = randombit();

        generate_input(input);

        const s32 mask = -(s32)(classes[i] == 0);

        for (size_t j = 0; j < COEFS; j++)
        {
            input->s2[j] ^=
                (input->s2[j] ^ fixed_input.s2[j]) & mask;
        }
    }
}


int main(void)
{
    // Initialize ML-DSA context
    keys.k = TEST_K;
    keys.l = TEST_L;
    keys.eta = TEST_ETA;
    keys.workspace = &workspace;

    workspace.poly_c = poly_c;
    workspace.temp_vector_buffer = temp_vector;

    // Generate fixed challenge polynomial c
    struct shake_ctx shake = {0};
    u64 shake_state[25] = {0};
    u8 c_seed[ML_DSA_64_BYTES] = {0};

    if (shake_ctx_get_mem(&shake, shake_state, 25) != 0)
    {
        return EXIT_FAILURE;
    }

    ml_dsa_get_poly_c(poly_c, c_seed, &shake, TEST_K);
    ml_dsa_ntt(poly_c);

    // Generate fixed input for class 0
    generate_input(&fixed_input);

    // Stress decomposition and rejection boundaries
    for (size_t i = 0; i < COEFS; i++)
    {
        fixed_input.w[i] = TEST_GAMMA;
    }

    // Initialize DUDECT
    dudect_config_t config = {
        .chunk_size = sizeof(struct test_input),
        .number_measurements = NUMBER_MEASUREMENTS
    };

    dudect_ctx_t ctx;

    if (dudect_init(&ctx, &config) != 0)
    {
        return EXIT_FAILURE;
    }

    dudect_state_t state =
        DUDECT_NO_LEAKAGE_EVIDENCE_YET;

    for (size_t i = 0;
         i < MAX_MEASUREMENTS / NUMBER_MEASUREMENTS &&
         state == DUDECT_NO_LEAKAGE_EVIDENCE_YET;
         i++)
    {
        state = dudect_main(&ctx);
    }

    dudect_free(&ctx);

    return (state == DUDECT_NO_LEAKAGE_EVIDENCE_YET)
           ? EXIT_SUCCESS : EXIT_FAILURE;
}
