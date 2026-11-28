OBJDUMP ?= objdump
NM ?= nm

CFLAGS = -O3 -Wall -Wextra -std=c11 -m64 \
         -DUSERSPACE \
         -I. \
         -I../../../../src \
         -I../../../../ports/userspace \
         -DML_DSA_FULL_MATRIX_BUFFER=0 \
         -DML_DSA_SIMD=1

SRC = ../../../../src/shake.c

FUNCTIONS = \
    shake256 \
    shake_absorb \
    shake_finalize \
    shake_squeeze

.PHONY: all gcc clang clean

all: gcc clang

gcc clang:
	mkdir -p asm/$@
	$@ $(CFLAGS) -c $(SRC) -o asm/$@/shake.o

	$(NM) --defined-only asm/$@/shake.o > asm/$@/symbols.txt

	@set -e; for func in $(FUNCTIONS); do \
		$(OBJDUMP) -dr -Mintel \
		--disassemble=$$func \
		asm/$@/shake.o \
		> asm/$@/$$func.asm; \
	done

	$@ --version > asm/$@/compiler_version.txt

clean:
	rm -rf asm
