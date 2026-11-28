OBJDUMP ?= objdump
NM ?= nm

CFLAGS = -O3 -Wall -Wextra -std=c11 -m64 \
         -DUSERSPACE \
         -I. \
         -I../../../../src \
         -I../../../../ports/userspace \
         -DML_DSA_FULL_MATRIX_BUFFER=0 \
         -DML_DSA_SIMD=1

SRC = ../../../../src/ml_dsa.c

FUNCTIONS = \
    ml_dsa_get_sk \
    ml_dsa_create_keys_object_from_imported_sk

HELPERS = \
    get_ctx_keys_from_sk \
    get_ctx_keys_from_seed \
    unpack_s1_and_s2_44_87 \
    unpack_s1_and_s2_65 \
    pack_s1_and_s2_44_87 \
    pack_s1_and_s2_65 \
    pack_t0 \
    unpack_t0 \
    ml_dsa_ntt \
    ml_dsa_intt

.PHONY: all gcc clang clean

all: gcc clang

gcc clang:
	mkdir -p asm/$@
	$@ $(CFLAGS) -c $(SRC) -o asm/$@/ml_dsa.o

	$(NM) --defined-only asm/$@/ml_dsa.o > asm/$@/symbols.txt

	@set -e; for func in $(FUNCTIONS); do \
		$(OBJDUMP) -dr -Mintel \
		--disassemble=$$func \
		asm/$@/ml_dsa.o \
		> asm/$@/$$func.asm; \
	done

	@set -e; for func in $(HELPERS); do \
		if grep -Eq "[[:space:]]$$func$$" asm/$@/symbols.txt; then \
			$(OBJDUMP) -dr -Mintel \
			--disassemble=$$func \
			asm/$@/ml_dsa.o \
			> asm/$@/$$func.asm; \
		else \
			rm -f asm/$@/$$func.asm; \
		fi; \
	done

	$@ --version > asm/$@/compiler_version.txt

clean:
	rm -rf asm
