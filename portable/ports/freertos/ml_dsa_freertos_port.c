// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo
#include "ml_dsa_freertos_port.h"
#include "ml_dsa_core_header.h"

// Functions for allocations
void *ml_dsa_alloc(size_t size_alloc) { return pvPortMalloc(size_alloc); }
void ml_dsa_free(void *ptr) { vPortFree(ptr); }

// Universal entropy function is missing in FreeRTOS - it all depends on the environment 
// Therefore, this function should be passed directly in the parameters
int ml_dsa_entropy(void *buf, size_t len)
{
	(void)buf;
    (void)len;
	return -ML_DSA_SYSTEM_ENTROPY_FAILED;
}


// Secure memory wipe function.
//
// Uses a volatile pointer to prevent compiler optimizations
// that could remove the memory clearing operation.
//
// NOTE:
//   Effectiveness depends on compiler behavior.
//   For high-assurance environments, consider platform-specific primitives
//   (e.g., explicit_bzero, memset_s, or kernel equivalents).
void ml_dsa_memzero(void *ptr, size_t len)
{
	if(!ptr) { return; }
	
	volatile unsigned char *inside_ptr = (volatile unsigned char *)ptr;

	for(size_t i = 0; i < len; i++)
	{
		inside_ptr[i] = 0;
	}
}

// Functions for atomic operations 
#if defined(ML_DSA_ATOMIC_STDATOMIC) // Stdatomic implementation

// Get slot
bool ml_dsa_try_acquire_slot(ml_dsa_atomic_t *slot)
{
	int expected = 1;
	return atomic_compare_exchange_strong_explicit(slot, &expected, 0, memory_order_acquire, memory_order_relaxed);
}

// Create atomic variable
void ml_dsa_release_slot(ml_dsa_atomic_t *slot) { atomic_store_explicit(slot, 1, memory_order_release); }

// Free slot
void ml_dsa_atomic_init_slot(ml_dsa_atomic_t *slot) { atomic_init(slot, 1); }

#elif defined(ML_DSA_ATOMIC_FREERTOS) // FreeRTOS atomic.h

// Get slot
bool ml_dsa_try_acquire_slot(ml_dsa_atomic_t *slot)
{
	return Atomic_CompareAndSwap_u32((u32 volatile *)slot, 0, 1) == ATOMIC_COMPARE_AND_SWAP_SUCCESS;
}

// Create atomic variable
void ml_dsa_release_slot(ml_dsa_atomic_t *slot) { (void)Atomic_CompareAndSwap_u32((u32 volatile *)slot, 1, 0); }

// Free slot
void ml_dsa_atomic_init_slot(ml_dsa_atomic_t *slot) { *slot = 1; }

#else

#error "Atomic operations are not defined on this platform."

#endif // Atomic operations



// Error handling
struct ml_dsa_keys *err_ml_dsa_create_keys(const int err)
{
	(void)err;
	return NULL;
}

int err_ml_dsa_sign(const int err) { return err; }

int err_ml_dsa_verify(const int err) { return err; }

struct ml_dsa_verify_ctx *err_ml_dsa_alloc_verify_pool(const int err)
{
	(void)err;
	return NULL;
}

int err_ml_dsa_get_pk(const int err) { return err; }

int err_ml_dsa_get_sk(const int err) { return err; }

struct ml_dsa_keys *err_ml_dsa_create_keys_object_from_imported_sk(const int err)
{
	(void)err;
	return NULL;
}
