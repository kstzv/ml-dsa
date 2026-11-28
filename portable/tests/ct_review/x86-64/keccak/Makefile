OBJDUMP ?= objdump
NM ?= nm

CFLAGS = -O3 -Wall -Wextra -std=c11 -m64 \
         -DUSERSPACE \
         -I. \
         -I../../../../src \
         -I../../../../ports/userspace \
         -DML_DSA_FULL_MATRIX_BUFFER=0 \
         -DML_DSA_SIMD=1

SRC = ../../../../src/keccak_1600.c

FUNCTIONS = \
    keccak_f1600

HELPERS = \
    keccak_theta \
    keccak_rho \
    keccak_pi \
    keccak_chi \
    keccak_iota \
    rotl64

.PHONY: all gcc clang clean

all: gcc clang

gcc clang:
	mkdir -p asm/$@
	$@ $(CFLAGS) -c $(SRC) -o asm/$@/keccak_1600.o

	$(NM) --defined-only asm/$@/keccak_1600.o > asm/$@/symbols.txt

	@set -e; for func in $(FUNCTIONS); do \
		$(OBJDUMP) -dr -Mintel \
		--disassemble=$$func \
		asm/$@/keccak_1600.o \
		> asm/$@/$$func.asm; \
	done

	@set -e; for func in $(HELPERS); do \
		if grep -Eq "[[:space:]]$$func$$" asm/$@/symbols.txt; then \
			$(OBJDUMP) -dr -Mintel \
			--disassemble=$$func \
			asm/$@/keccak_1600.o \
			> asm/$@/$$func.asm; \
		else \
			rm -f asm/$@/$$func.asm; \
		fi; \
	done

	$@ --version > asm/$@/compiler_version.txt

clean:
	rm -rf asm
