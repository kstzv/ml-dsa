// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo
#include "ml_dsa_linux_kernel_port.h"
#include "ml_dsa_core_header.h"

// Functions for allocations
void *ml_dsa_alloc(size_t size_alloc) { return kvzalloc(size_alloc, GFP_KERNEL); }
void ml_dsa_free(void *ptr) { kvfree(ptr); }

// Local function entropy ML-DSA (Using in Linux kernel)
int ml_dsa_entropy(void *buf, size_t len)
{
	get_random_bytes((u8 *)buf, len);
	return 0;
}

// Secure memory wipe function.
// Using kernel functions
void ml_dsa_memzero(void *ptr, size_t len) { memzero_explicit(ptr, len); }

// For atomic operations, 1 - slot is free, 0 - slot is busy
bool ml_dsa_try_acquire_slot(ml_dsa_atomic_t *slot) { return atomic_cmpxchg(slot, 1, 0) == 1; }

void ml_dsa_release_slot(ml_dsa_atomic_t *slot) { atomic_set_release(slot, 1); }

void ml_dsa_atomic_init_slot(ml_dsa_atomic_t *slot) { atomic_set_release(slot, 1); }


// Error handling
struct ml_dsa_keys *err_ml_dsa_create_keys(const int err)
{
	if(err == -ML_DSA_EINVAL) { return ERR_PTR(-EINVAL); }
	else if( err == -ML_DSA_ENOMEM) { return ERR_PTR(-ENOMEM); }
	else if( err == -ML_DSA_SYSTEM_ENTROPY_FAILED) { return ERR_PTR(-EIO); }
	else if( err == -ML_DSA_CALLBACK_ENTROPY_FAILED) { return ERR_PTR(-EIO); }
	else { return ERR_PTR(-EFAULT); }
}

int err_ml_dsa_sign(const int err) { return err; }

int err_ml_dsa_verify(const int err) 
{ 
	if(err == -ML_DSA_EBADSIG) { return -EKEYREJECTED; }
	else { return err; }
}

struct ml_dsa_verify_ctx *err_ml_dsa_alloc_verify_pool(const int err)
{
	if(err == -ML_DSA_EINVAL) { return ERR_PTR(-EINVAL); }
	else if( err == -ML_DSA_ENOMEM) { return ERR_PTR(-ENOMEM); }
	else if( err == -ML_DSA_SYSTEM_ENTROPY_FAILED) { return ERR_PTR(-EIO); }
	else if( err == -ML_DSA_CALLBACK_ENTROPY_FAILED) { return ERR_PTR(-EIO); }
	else if( err == -ML_DSA_EAGAIN) { return ERR_PTR(-EAGAIN); }
	else { return ERR_PTR(-EFAULT); }
}

int err_ml_dsa_get_pk(const int err) { return err; }

int err_ml_dsa_get_sk(const int err) { return err; }

struct ml_dsa_keys *err_ml_dsa_create_keys_object_from_imported_sk(const int err)
{
	if(err == -ML_DSA_EINVAL) { return ERR_PTR(-EINVAL); }
	else if( err == -ML_DSA_ENOMEM) { return ERR_PTR(-ENOMEM); }
	else { return ERR_PTR(-EFAULT); }
}
