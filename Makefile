CC      ?= gcc
CLANG   ?= clang
CLANG14 ?= clang-14
NVCC    ?= nvcc
LEAN ?= $(shell command -v lean 2>/dev/null || echo $(HOME)/.elan/bin/lean)
NODE    ?= node
GLEAN   ?= $(shell command -v glean 2>/dev/null || echo $(HOME)/colony-workflows/glean/.build/toolchain/bin/glean)
PREFIX  ?= $(HOME)/.local
GPU_LOCK ?= /dev/shm/colony_rtx3070_gpu.lock

LAW_INCS := build/pseal_sip_imp9.inc build/pseal_ecc_heal.inc

CFLAGS_COMMON := -std=c11 -ffp-contract=off -Wall -Wextra -Werror -Iinclude -Ibuild
CFLAGS_O3     := $(CFLAGS_COMMON) -O3
CFLAGS_O0     := $(CFLAGS_COMMON) -O0
CFLAGS_ASAN   := $(CFLAGS_COMMON) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

WASM_FLAGS := --target=wasm32 -Oz -msimd128 -mbulk-memory -fno-builtin -nostdlib \
              -ffp-contract=off -Wall -Wextra -Werror -Iinclude -Ibuild \
              -Wl,--no-entry -Wl,--export-dynamic -Wl,--gc-sections -Wl,--strip-all

NVCC_FLAGS := -ccbin $(CLANG14) -O3 --fmad=false -Iinclude -Ibuild \
              -Xptxas=-v,--warn-on-local-memory-usage,--warn-on-spills

.PHONY: all law cpu wasm cuda lean glean-true test adversarial bench verify install clean help

all: cpu wasm

law: $(LAW_INCS)

build/%.inc: law/%.lean
	mkdir -p build receipts
	$(GLEAN) --law-cuda --opt --cuda-occ --seal-out receipts/seal_$*.json law/$*.lean > $@

cpu: bin/pseal bin/pseal_o0 bin/pseal_clang bin/pseal_asan bin/test_pseal_adversarial bin/test_pseal_adversarial_asan

bin:
	mkdir -p bin

bin/pseal: src/pseal_core.c include/pseal_abi.h $(LAW_INCS) | bin
	$(CC) $(CFLAGS_O3) -DPSEAL_NATIVE_MAIN src/pseal_core.c -o $@

bin/pseal_o0: src/pseal_core.c include/pseal_abi.h $(LAW_INCS) | bin
	$(CC) $(CFLAGS_O0) -DPSEAL_NATIVE_MAIN src/pseal_core.c -o $@

bin/pseal_clang: src/pseal_core.c include/pseal_abi.h $(LAW_INCS) | bin
	$(CLANG) $(CFLAGS_O3) -DPSEAL_NATIVE_MAIN src/pseal_core.c -o $@

bin/pseal_asan: src/pseal_core.c include/pseal_abi.h $(LAW_INCS) | bin
	$(CC) $(CFLAGS_ASAN) -DPSEAL_NATIVE_MAIN src/pseal_core.c -o $@

bin/test_pseal_adversarial: tests/test_pseal_adversarial.c src/pseal_core.c include/pseal_abi.h $(LAW_INCS) | bin
	$(CC) $(CFLAGS_O3) tests/test_pseal_adversarial.c src/pseal_core.c -o $@

bin/test_pseal_adversarial_asan: tests/test_pseal_adversarial.c src/pseal_core.c include/pseal_abi.h $(LAW_INCS) | bin
	$(CC) $(CFLAGS_ASAN) tests/test_pseal_adversarial.c src/pseal_core.c -o $@

wasm/pseal.wasm: src/pseal_core.c include/pseal_abi.h $(LAW_INCS)
	mkdir -p wasm
	$(CLANG) $(WASM_FLAGS) src/pseal_core.c -o $@

wasm: wasm/pseal.wasm
	$(NODE) bin/pseal.mjs verify
	$(NODE) bin/pseal.mjs heal-test

cuda: bin/pseal_gpu_sm86 bin/pseal_gpu_sm75.cubin

bin/pseal_gpu_sm86: cuda/pseal_gpu_sm86.cu include/pseal_abi.h $(LAW_INCS) | bin
	$(NVCC) -arch=sm_86 $(NVCC_FLAGS) cuda/pseal_gpu_sm86.cu -o $@

bin/pseal_gpu_sm75.cubin: cuda/pseal_gpu_sm86.cu include/pseal_abi.h $(LAW_INCS) | bin
	$(NVCC) -arch=sm_75 -cubin $(NVCC_FLAGS) cuda/pseal_gpu_sm86.cu -o $@

lean:
	$(LEAN) -DwarningAsError=true lean/PsealProofs.lean

glean-true: $(LAW_INCS) | bin
	$(CC) $(CFLAGS_O3) -DGLEAN_TRUE -DPSEAL_NATIVE_MAIN src/pseal_core.c -o bin/pseal_glean_true
	$(CC) $(CFLAGS_O3) -DGLEAN_TRUE tests/test_pseal_adversarial.c src/pseal_core.c -o bin/test_pseal_glean_true
	@OUT1=$$(./bin/pseal_glean_true verify 2>&1); echo "$$OUT1"; echo "$$OUT1" | grep -q "and 0 of them were wrong"
	@OUT2=$$(./bin/test_pseal_glean_true 2>&1); echo "$$OUT2"; echo "$$OUT2" | grep -q "and 0 of them were wrong"
	@rm -f bin/pseal_glean_true bin/test_pseal_glean_true

test: all glean-true
	./bin/pseal_o0 verify
	./bin/pseal verify
	./bin/pseal_clang verify
	LD_PRELOAD= ./bin/pseal_asan verify
	./bin/pseal heal-test
	./bin/pseal rewind
	$(NODE) bin/pseal.mjs verify

adversarial: bin/test_pseal_adversarial bin/test_pseal_adversarial_asan
	./bin/test_pseal_adversarial
	LD_PRELOAD= ./bin/test_pseal_adversarial_asan

bench: bin/pseal bin/pseal_gpu_sm86 wasm/pseal.wasm
	./bin/pseal bench
	$(NODE) bin/pseal.mjs bench-fast
	@if [ -e "$(GPU_LOCK)" ]; then flock "$(GPU_LOCK)" ./bin/pseal_gpu_sm86; else ./bin/pseal_gpu_sm86; fi

verify: all adversarial cuda lean
	python3 -B -O verification/verify_pseal.py

install: bin/pseal
	./install.sh "$(PREFIX)"

clean:
	rm -rf bin/pseal bin/pseal_o0 bin/pseal_clang bin/pseal_asan \
	       bin/test_pseal_adversarial bin/test_pseal_adversarial_asan \
	       bin/pseal_gpu_sm86 bin/pseal_gpu_sm75.cubin \
	       $(LAW_INCS)

help:
	@echo "pseal targets: all cpu wasm cuda lean test adversarial bench verify install clean"
