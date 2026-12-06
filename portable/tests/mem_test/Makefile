CC ?= gcc

# Common compilation flags
CFLAGS = -std=c11 -Wall -Wextra -Wpedantic -O3 -g3 -fno-omit-frame-pointer -pthread

# ML-DSA configuration
CPPFLAGS = -I. -DUSERSPACE -DML_DSA_SIMD=1 \
			-I../../src \
			-I../../ports/userspace \
           -DML_DSA_FULL_MATRIX_BUFFER=0 \
           -DML_DSA_FULL_MATRIX_BUFFER_SIGN=0

# ML-DSA source files
SRC = \
	../../ports/userspace/ml_dsa_userspace_port.c \
    ../../src/keccak_1600.c \
    ../../src/ml_dsa.c \
    ../../src/ml_dsa_create_keys.c \
    ../../src/ml_dsa_get_verify_mem.c \
    ../../src/ml_dsa_matrix.c \
    ../../src/ml_dsa_sign_core.c \
    ../../src/ml_dsa_sign_verify_common.c \
    ../../src/ml_dsa_verify_core.c \
    ../../src/shake.c

# Test source files
TEST = test.c

# Sanitizer flags
ASAN_FLAGS  = -fsanitize=address
UBSAN_FLAGS = -fsanitize=undefined -fno-sanitize-recover=all
TSAN_FLAGS  = -fsanitize=thread
MSAN_FLAGS  = -fsanitize=memory -fsanitize-memory-track-origins=2 -fPIE -pie
LSAN_FLAGS  = -fsanitize=leak

.PHONY: all asan ubsan tsan msan lsan clean

all: asan ubsan tsan msan lsan

asan:
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ASAN_FLAGS) $(SRC) $(TEST) -o asan

ubsan:
	$(CC) $(CPPFLAGS) $(CFLAGS) $(UBSAN_FLAGS) $(SRC) $(TEST) -o ubsan

tsan:
	$(CC) $(CPPFLAGS) $(CFLAGS) $(TSAN_FLAGS) $(SRC) $(TEST) -o tsan

msan:
	$(CC) $(CPPFLAGS) $(CFLAGS) $(MSAN_FLAGS) $(SRC) $(TEST) -o msan

lsan:
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LSAN_FLAGS) $(SRC) $(TEST) -o lsan

clean:
	rm -f asan ubsan tsan msan lsan
