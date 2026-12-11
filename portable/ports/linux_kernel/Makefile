# SPDX-License-Identifier: GPL-2.0 OR MIT

ccflags-y += -DLINUX_KERNEL

obj-$(CONFIG_ML_DSA_KSTZV) += pqc_ml_dsa_kstzv.o

pqc_ml_dsa_kstzv-y := \
        ml_dsa.o \
        keccak_1600.o \
        ml_dsa_create_keys.o \
        ml_dsa_get_verify_mem.o \
        ml_dsa_matrix.o \
        ml_dsa_sign_core.o \
        ml_dsa_sign_verify_common.o \
        ml_dsa_verify_core.o \
        shake.o \
        ml_dsa_linux_kernel_port.o
