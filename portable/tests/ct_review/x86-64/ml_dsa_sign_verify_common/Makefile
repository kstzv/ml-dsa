OBJDUMP ?= objdump
NM ?= nm

CFLAGS = -O3 -Wall -Wextra -std=c11 -m64 \
         -DUSERSPACE \
         -I. \
         -I../../../../src \
         -I../../../../ports/userspace \
         -DML_DSA_FULL_MATRIX_BUFFER=0 \
         -DML_DSA_SIMD=1

SRC = ../../../../src/ml_dsa_sign_verify_common.c

FUNCTION = ml_dsa_get_w1

.PHONY: all gcc clang clean

all: gcc clang

gcc clang:
	mkdir -p asm/$@
	$@ $(CFLAGS) -c $(SRC) -o asm/$@/ml_dsa_sign_verify_common.o

	$(NM) --defined-only asm/$@/ml_dsa_sign_verify_common.o > asm/$@/symbols.txt

	$(OBJDUMP) -dr -Mintel \
		--disassemble=$(FUNCTION) \
		asm/$@/ml_dsa_sign_verify_common.o \
		> asm/$@/$(FUNCTION).asm

	$@ --version > asm/$@/compiler_version.txt

clean:
	rm -rf asm
