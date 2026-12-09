CC = gcc
CFLAGS = -O3 -std=c11 -DUSERSPACE -Wall -Wextra -pthread -fstack-usage

USERSPACE = ../../ports/userspace
SRC = ../../src
PQCLEAN = ../pqclean/PQClean/crypto_sign
COMMON = ../pqclean/PQClean/common

USERSPACE_SRCS = \
	$(USERSPACE)/ml_dsa_userspace_port.c \
	$(SRC)/keccak_1600.c \
	$(SRC)/ml_dsa.c \
	$(SRC)/ml_dsa_create_keys.c \
	$(SRC)/ml_dsa_get_verify_mem.c \
	$(SRC)/ml_dsa_matrix.c \
	$(SRC)/ml_dsa_sign_core.c \
	$(SRC)/ml_dsa_sign_verify_common.c \
	$(SRC)/ml_dsa_verify_core.c \
	$(SRC)/shake.c

COMMON_SRCS = \
	$(COMMON)/fips202.c \
	$(COMMON)/randombytes.c

PQCLEAN44 = \
	$(PQCLEAN)/ml-dsa-44/clean/ntt.c \
	$(PQCLEAN)/ml-dsa-44/clean/packing.c \
	$(PQCLEAN)/ml-dsa-44/clean/poly.c \
	$(PQCLEAN)/ml-dsa-44/clean/polyvec.c \
	$(PQCLEAN)/ml-dsa-44/clean/reduce.c \
	$(PQCLEAN)/ml-dsa-44/clean/rounding.c \
	$(PQCLEAN)/ml-dsa-44/clean/sign.c \
	$(PQCLEAN)/ml-dsa-44/clean/symmetric-shake.c

PQCLEAN65 = \
	$(PQCLEAN)/ml-dsa-65/clean/ntt.c \
	$(PQCLEAN)/ml-dsa-65/clean/packing.c \
	$(PQCLEAN)/ml-dsa-65/clean/poly.c \
	$(PQCLEAN)/ml-dsa-65/clean/polyvec.c \
	$(PQCLEAN)/ml-dsa-65/clean/reduce.c \
	$(PQCLEAN)/ml-dsa-65/clean/rounding.c \
	$(PQCLEAN)/ml-dsa-65/clean/sign.c \
	$(PQCLEAN)/ml-dsa-65/clean/symmetric-shake.c

PQCLEAN87 = \
	$(PQCLEAN)/ml-dsa-87/clean/ntt.c \
	$(PQCLEAN)/ml-dsa-87/clean/packing.c \
	$(PQCLEAN)/ml-dsa-87/clean/poly.c \
	$(PQCLEAN)/ml-dsa-87/clean/polyvec.c \
	$(PQCLEAN)/ml-dsa-87/clean/reduce.c \
	$(PQCLEAN)/ml-dsa-87/clean/rounding.c \
	$(PQCLEAN)/ml-dsa-87/clean/sign.c \
	$(PQCLEAN)/ml-dsa-87/clean/symmetric-shake.c

.NOTPARALLEL:

userspace:
	rm -f *.o *.su
	$(CC) $(CFLAGS) -I$(USERSPACE) -I$(SRC) -c $(USERSPACE_SRCS)
	echo
	echo "===== KSTZV ML-DSA ====="
	cat *.su | sort -k2 -n | tail -30

pq44:
	rm -f *.o *.su
	$(CC) $(CFLAGS) -I$(PQCLEAN)/ml-dsa-44/clean -I$(COMMON) -c $(PQCLEAN44) $(COMMON_SRCS)
	echo
	echo "===== PQClean ML-DSA-44 ====="
	cat *.su | sort -k2 -n | tail -30

pq65:
	rm -f *.o *.su
	$(CC) $(CFLAGS) -I$(PQCLEAN)/ml-dsa-65/clean -I$(COMMON) -c $(PQCLEAN65) $(COMMON_SRCS)
	echo
	echo "===== PQClean ML-DSA-65 ====="
	cat *.su | sort -k2 -n | tail -30

pq87:
	rm -f *.o *.su
	$(CC) $(CFLAGS) -I$(PQCLEAN)/ml-dsa-87/clean -I$(COMMON) -c $(PQCLEAN87) $(COMMON_SRCS)
	echo
	echo "===== PQClean ML-DSA-87 ====="
	cat *.su | sort -k2 -n | tail -30

clean:
	rm -f *.o *.su

.PHONY: userspace pq44 pq65 pq87 clean
