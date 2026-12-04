CC ?= gcc

CFLAGS = -O3 -std=c11 -Wall -Wextra \
         -I../../src \
         -DML_DSA_DUDECT_TEST \
         -DUSERSPACE \
         -I../../../../src \
         -I../../../../ports/userspace \
         -DML_DSA_FULL_MATRIX_BUFFER=0 \
         -DML_DSA_SIMD=1
			
LDFLAGS = -lm

SRC = \
	../../../../ports/userspace/ml_dsa_userspace_port.c \
    ../../../../src/keccak_1600.c \
    ../../../../src/ml_dsa.c \
    ../../../../src/ml_dsa_create_keys.c \
    ../../../../src/ml_dsa_get_verify_mem.c \
    ../../../../src/ml_dsa_matrix.c \
    ../../../../src/ml_dsa_sign_core.c \
    ../../../../src/ml_dsa_sign_verify_common.c \
    ../../../../src/ml_dsa_verify_core.c \
    ../../../../src/shake.c

TESTS = $(wildcard TEST_*.c)
TARGETS = $(TESTS:.c=)

all: $(TARGETS)

%: %.c $(SRC)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) -o $@

clean:
	rm -f $(TARGETS)

.PHONY: all clean
