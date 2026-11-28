OBJDUMP ?= objdump
NM ?= nm

CFLAGS = -O3 -Wall -Wextra -std=c11 -m64 \
         -DUSERSPACE \
         -I. \
         -I../../../src \
         -I../../../../ports/userspace \
         -DML_DSA_FULL_MATRIX_BUFFER=0 \
         -DML_DSA_SIMD=1

SRC = ../../../../src/ml_dsa_sign_core.c

FUNCTIONS = \
    get_rho_double_prime \
    ml_dsa_expand_mask \
    ml_dsa_get_z \
    ml_dsa_get_r0

HELPERS = \
    pack_z_44 \
    pack_z_65_87 \
    ml_dsa_intt

.PHONY: all gcc clang clean

all: gcc clang

gcc clang:
	mkdir -p asm/$@
	$@ $(CFLAGS) -c $(SRC) -o asm/$@/ml_dsa_sign_core.o

	$(NM) --defined-only asm/$@/ml_dsa_sign_core.o > asm/$@/symbols.txt

	@set -e; for func in $(FUNCTIONS); do \
		$(OBJDUMP) -dr -Mintel \
		--disassemble=$$func \
		asm/$@/ml_dsa_sign_core.o \
		> asm/$@/$$func.asm; \
	done

	@set -e; for func in $(HELPERS); do \
		if grep -Eq "[[:space:]]$$func$$" asm/$@/symbols.txt; then \
			$(OBJDUMP) -dr -Mintel \
			--disassemble=$$func \
			asm/$@/ml_dsa_sign_core.o \
			> asm/$@/$$func.asm; \
		else \
			rm -f asm/$@/$$func.asm; \
		fi; \
	done

	$@ --version > asm/$@/compiler_version.txt

clean:
	rm -rf asm

