// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo

#include <stdio.h>
#include "ml_dsa_userspace_port.h"
#include "ml_dsa.h"
#include <pthread.h>
#include <sched.h>


#define NUMBER_ITERATIONS 		 1000
#define NUMBER_VERIFY_ITERATIONS 100
#define NUMBER_THREADS 			 8
#define NUMBER_POOL_SLOTS 		 4
#define MAX_SLOT_RETRIES 		 1000000

// Structures for defining security levels
struct test_level {
    u8 level;
    size_t pk_len, sk_len, sig_len;
};

static const struct test_level levels[] = {
    {44, ML_DSA_44_SIZE_PK, ML_DSA_44_SIZE_SK, ML_DSA_44_SIZE_SIG},
    {65, ML_DSA_65_SIZE_PK, ML_DSA_65_SIZE_SK, ML_DSA_65_SIZE_SIG},
    {87, ML_DSA_87_SIZE_PK, ML_DSA_87_SIZE_SK, ML_DSA_87_SIZE_SIG}
};

// Structure of arguments for verification
struct verify_args {
    struct ml_dsa_verify_ctx *pool;
    const u8 *pk, *msg, *context;
    const u8 *sig[2];
    size_t pk_len, msg_len, context_len, sig_len;
    u8 prehash;
    atomic_bool *start;
};

// Struct of threads
struct thread_args {
    const struct verify_args *shared;
    size_t id;
    size_t completed;
    int ret;
};

// The operation process of a single thread
static void *verify_worker(void *arg)
{
    struct thread_args *t = arg;
    const struct verify_args *v = t->shared;

    while (!atomic_load_explicit(v->start, memory_order_acquire)) { sched_yield(); }

    for (size_t i = 0; i < NUMBER_VERIFY_ITERATIONS; ++i) 
    {
        size_t retries = 0;
        int ret;
        do {
            ret = ml_dsa_verify(v->pool, v->pk, v->pk_len, v->msg, v->msg_len, v->context, v->context_len, v->sig[(i + t->id) % 2], v->sig_len, v->prehash);
            if (ret != -ML_DSA_EAGAIN) { break; }
            
            if (++retries >= MAX_SLOT_RETRIES) 
            {
                t->ret = ret;
                return NULL;
            }
            
            sched_yield();
        } while (1);

        if (ret != 0) 
        {
            t->ret = ret;
            return NULL;
        }
        ++t->completed;
    }
    return NULL;
}

// Start NUMBER_THREADS for pool verify NUMBER_POOL_SLOTS. NUMBER_VERIFY_ITERATIONS verifications per thread
static int run_threads(struct verify_args *v)
{
    pthread_t threads[NUMBER_THREADS];
    struct thread_args args[NUMBER_THREADS];
    atomic_bool start;
    atomic_init(&start, false);
    v->start = &start;
    size_t created = 0;
    int failed = 0;

    for (; created < NUMBER_THREADS; ++created) 
    {
        args[created] = (struct thread_args){ .shared = v, .id = created };
        int ret = pthread_create(&threads[created], NULL, verify_worker, &args[created]);
        if(ret != 0) 
        {
            fprintf(stderr, "pthread_create: %d\n", ret);
            failed = 1;
            break;
        }
    }

    // Release even after a partial pthread_create failure.
    atomic_store_explicit(&start, true, memory_order_release);

    for (size_t i = 0; i < created; ++i) 
    {
        int ret = pthread_join(threads[i], NULL);
        if (ret != 0) 
        {
            fprintf(stderr, "pthread_join: %d\n", ret);
            abort(); // Cannot safely free a pool still in use.
        }
        if (args[i].ret != 0 || args[i].completed != NUMBER_VERIFY_ITERATIONS) 
        {
            fprintf(stderr, "thread %zu: verify=%d, completed=%zu\n", i, args[i].ret, args[i].completed);
            failed = 1;
        }
    }
    v->start = NULL;
    return failed;
}

// The main function containing the primary loop for repeated execution of this implementation
// The buffers have exactly the lengths passed to the public API
static int run_iteration(const struct test_level *p, size_t iteration)
{
    static const size_t msg_sizes[] = {0, 1, 135, 136, 137, 342, 343, 408, 409, 8192};
    static const size_t ctx_sizes[] = {0, 1, 32, 255};
    const size_t msg_len = msg_sizes[iteration % (sizeof msg_sizes / sizeof msg_sizes[0])];
    const size_t context_len = ctx_sizes[(iteration / 10) % (sizeof ctx_sizes / sizeof ctx_sizes[0])];
    
    // SHAKE / SHA3 only; SHA2 modules are not part of the supplied sources.
    const u8 prehash = (u8)((iteration / 40) % 7);
    const bool fixed_pk = (iteration % 2) != 0;
    const u8 deterministic = (u8)((iteration / 2) % 2);

    struct ml_dsa_keys *original = NULL;
    struct ml_dsa_keys *imported = NULL;
    struct ml_dsa_verify_ctx *pool = NULL;
    u8 *pk = NULL;
    u8 *pk_imported = NULL;
    u8 *sk = NULL;
    u8 *sig[2] = {NULL, NULL};
    u8 *msg = NULL;
    u8 *context = NULL;
    int failed = 1;
    int ret = 0;
    const char *stage = "malloc";

    pk = malloc(p->pk_len);
    pk_imported = malloc(p->pk_len);
    sk = malloc(p->sk_len);
    sig[0] = malloc(p->sig_len);
    sig[1] = malloc(p->sig_len);
    if(msg_len) { msg = malloc(msg_len); }
    if(context_len) { context = malloc(context_len); }
    if(!pk || !pk_imported || !sk || !sig[0] || !sig[1] || (msg_len && !msg) || (context_len && !context)) { goto cleanup; }

    for (size_t i = 0; i < msg_len; ++i) { msg[i] = (u8)(i + iteration); }
    for (size_t i = 0; i < context_len; ++i) { context[i] = (u8)(3 * i + iteration); }

    stage = "ml_dsa_create_keys";
    original = ml_dsa_create_keys(p->level, NULL);
    if(!original) { goto cleanup; }

    stage = "ml_dsa_get_sk";
    ret = ml_dsa_get_sk(original, sk, p->sk_len);
    if(ret != (int)p->sk_len) { goto cleanup; }

    stage = "ml_dsa_create_keys_object_from_imported_sk";
    imported = ml_dsa_create_keys_object_from_imported_sk(sk, p->sk_len, p->level);
    if(!imported) { goto cleanup; }

    stage = "ml_dsa_sign(original)";
    ret = ml_dsa_sign(original, msg, msg_len, context, context_len, sig[0], p->sig_len, prehash, deterministic, NULL);
    if(ret != 0) { goto cleanup; }

    stage = "ml_dsa_sign(imported)";
    ret = ml_dsa_sign(imported, msg, msg_len, context, context_len, sig[1], p->sig_len, prehash, deterministic, NULL);
    if(ret != 0) { goto cleanup; }

    stage = "ml_dsa_get_pk(original)";
    ret = ml_dsa_get_pk(original, pk, p->pk_len);
    if(ret != (int)p->pk_len) { goto cleanup; }

    stage = "ml_dsa_get_pk(imported)";
    ret = ml_dsa_get_pk(imported, pk_imported, p->pk_len);
    if(ret != (int)p->pk_len) { goto cleanup; }

    stage = "compare public keys";
    ret = memcmp(pk, pk_imported, p->pk_len);
    if(ret != 0) { goto cleanup; }

    // No pool: exercises temporary verification allocation and destruction.
    stage = "ml_dsa_verify(no pool)";
    for (size_t i = 0; i < 2; ++i) 
    {
        ret = ml_dsa_verify(NULL, pk, p->pk_len, msg, msg_len, context, context_len, sig[i], p->sig_len, prehash);
        if(ret != 0) { goto cleanup; }
    }

    stage = "ml_dsa_alloc_verify_pool";
    pool = ml_dsa_alloc_verify_pool(p->level, NUMBER_POOL_SLOTS, fixed_pk ? pk : NULL, fixed_pk ? p->pk_len : 0);
    if(!pool) { goto cleanup; }

    struct verify_args v = {
        .pool = pool,
        .pk = fixed_pk ? NULL : pk,
        .pk_len = fixed_pk ? 0 : p->pk_len,
        .msg = msg, .msg_len = msg_len,
        .context = context, .context_len = context_len,
        .sig = {sig[0], sig[1]}, .sig_len = p->sig_len,
        .prehash = prehash, .start = NULL
    };
    stage = "parallel ml_dsa_verify";
    ret = run_threads(&v);
    if(ret != 0) { goto cleanup; }

    failed = 0;
    
	cleanup:
		if(failed) { fprintf(stderr, "ML-DSA-%u iteration %zu: %s failed (ret=%d)\n", (unsigned)p->level, iteration + 1, stage, ret); }
		
		// No worker is alive here
		destructor_verify_pool(pool);
		ml_dsa_destroy_struct_keys(imported);
		ml_dsa_destroy_struct_keys(original);
		if(sk) { ml_dsa_memzero(sk, p->sk_len); }
		free(context);
		free(msg);
		free(sig[1]);
		free(sig[0]);
		free(sk);
		free(pk_imported);
		free(pk);
		
		return failed;
}

int main()
{
    printf("Iterations per level: %zu, threads: %zu, slots: %zu, verifies/thread: %zu\n", (size_t)NUMBER_ITERATIONS, (size_t)NUMBER_THREADS, (size_t)NUMBER_POOL_SLOTS, (size_t)NUMBER_VERIFY_ITERATIONS);
    
    for (size_t l = 0; l < sizeof levels / sizeof levels[0]; ++l) 
    {
        for (size_t i = 0; i < NUMBER_ITERATIONS; ++i) 
        {
            if(run_iteration(&levels[l], i)) { return EXIT_FAILURE; }
            if((i + 1) % 100 == 0 || i + 1 == NUMBER_ITERATIONS) 
            {
                printf("ML-DSA-%u: %zu/%zu\n", (unsigned)levels[l].level, i + 1, (size_t)NUMBER_ITERATIONS);
                fflush(stdout);
            }
        }
    }
    
    puts("Memory stress test passed.");
    return EXIT_SUCCESS;
}



