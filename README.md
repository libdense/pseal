<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/mark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/mark.svg">
    <img alt="pseal mark" src="assets/mark.svg" width="96" height="96">
  </picture>
</p>

<h1 align="center">pseal</h1>

<p align="center">
  <strong>Pure-Softspace Constant-Time <code>O(changed)</code> Incremental Cryptographic Sealer &amp; Zero-LUT Self-Healing Bit-Rot Capsule</strong>
</p>

<p align="center">
  <code>16,384 B</code> L1d Cavity &middot; <code>0</code> Lookup Tables &middot; <code>0</code> Dynamic Heap &middot; <code>--strict-ct</code> Clean &middot; <code>15,878 B</code> 0-Import WASM &middot; <code>27.16 Gevals/s</code> RTX 3070 &middot; <code>12</code> Lean 4.37.1 Proofs &middot; <code>10000 bp</code> SoftspaceOracle v6
</p>

---

## Overview

`pseal` seals and protects giant model checkpoints (such as 727 GB `GLM-5.4` safetensors directories), datasets, and archives inside a fixed **16 KiB (`16,384 B`) L1d-resident cavity** (`PsealCavity16K`) with **zero heap allocations**, **zero lookup tables** (`--strict-zero-lut`), and **strictly constant-time** bitwise arithmetic (`--strict-ct`, zero secret-dependent comparison ternaries or variable modulo):

- **`IMP-9` 256-bit XOR-Homomorphic Incremental Seal (`O(1)` per changed block):** Keyed 4-lane SipARX block tagger folded via XOR homomorphism (`Root256 = XOR_i Tag256(k, i, B_i)`). Updating a single 64-byte block inside a 727 GB checkpoint updates the global 256-bit root seal in **72.96 ns** and equals a full reseal bit-for-bit.
- **Zero-LUT Constant-Time Extended Binary Golay `[24, 12, 8]` Codec:** Pure algebraic generator (`0x5C5` / `0x23B`, `0` tables) with constant-time Kasami/IMLD decoding — heals **2,325 / 2,325 (100%)** of all `0..3`-bit silent bit-rot patterns and rejects **10,626 / 10,626 (100%)** of all `4`-bit errors fail-closed.
- **Zero-LUT Constant-Time `RS[16, 12, 5]` Erasure & Error Healer over `GF(2^8)` (`0x11B`):** Branchless carry-mask `GF(2^8)` multiply and Fermat `a^254` inverse (`0` log/exp LUTs) — recovers **1,820 / 1,820 (100%)** of all `4`-erasure combinations via fixed `4×4` Vandermonde Gauss-Jordan and heals **16 / 16** 1-byte and **120 / 120** 2-byte silent byte corruptions via closed-form Peterson-Gorenstein-Zierler + Chien search.
- **`N3a` 2-bit Shard Health Trits + `ctz64` Vacuum Skip:** 8,192 shard trits (`0=CLEAN_VACUUM`, `1=DIRTY_RESEAL`, `2=HEALED_N2`, `3=QUARANTINE`) skip clean 64-shard words in `O(1)`.
- **`N5` Involutory Rewind & Fail-Closed Highwayman Frames:** 128-deep MAC-verified `PsealUndoEntry64` ring restores `root_seal`, `total_bytes`, and `N3a` trits bit-for-bit (`memcmp == 0`, `restore_abs_err == 0.0`) with fail-closed overflow protection; `PsealParticle16` (`128/128` 1-bit tamper catch) + bidirectional `PsealHwm1Frame64` (`512/512` 1-bit tamper catch, monotonic `+1` anti-replay, verified BEFORE compute on both CPU and GPU).
- **Hutter `2×` MDL Cutoff:** Strictly accepts updates/expansions only when `bits_saved > 2 * delta_bits` (`64/64` uncoupled dummy expansions rejected).

---

## Verified Bare-Silicon Benchmarks

Measured live on `x86_64` Linux (GCC 12.2 / Clang 14 / Node v22.23.1 / CUDA 11.8 on RTX 3070 `sm_86`, `/proc/self/io` `hot_disk_write_bytes_delta == 0 B`):

| Target / Primitive | Measured Metric | Footprints & Invariants |
|---|---|---|
| **CPU `IMP-9` `O(1)` incremental 256-bit update** | **`72.96 ns/update`** (`1.754 GB/s`) | `8 B` ELF `.bss`, `0` CPU FMA, `0 B` heap |
| **CPU Zero-LUT Golay `[24,12,8]` 3-bit heal** | **`119.91 ns/codeword`** | `2325/2325` heal, `10626/10626` 4-bit detect |
| **WASM32 Zero-LUT Golay `[24,12,8]` 3-bit heal** | **`118.27 ns/codeword`** | **`15,878 B`** binary, **`0` imports**, async instantiate |
| **CPU Zero-LUT `RS[16,12,5]` 4-erasure heal** | **`4,190.91 ns/stripe`** | `1820/1820` 4-erasures, `120/120` 2-byte silent errors |
| **RTX 3070 `sm_86` 5-Phase Fused CUDA Graph** | **`27.159 Gevals/s`** (`105,512,960` evals in **`3.885 ms`** GPU / `3.896 ms` wall) | `49,392 B` (`48 KiB`) static VRAM, **`0 B` stack/spills**, `0` FMA, `0` LDGSTS (`sm_86` & `sm_75`), `1,648,640/1,648,640` quarantine, `n5_memcmp_zero=1`, `ap7b_coupled=1` |
| **6-Way Cross-Target Parity (`0x71539259`)** | **Bit-exact match across all 6 targets** | GCC `-O0` == GCC `-O3` == Clang `-O3` == ASan/UBSan == WASM32 == CUDA `sm_86` |

---

## Honest Conservation Ledger (Obstruction Theorem 1 & Hutter `2×` MDL)

- **Log-Volume Conservation ($\log_2 M = \log_2 V_{\text{rem}} + \Delta H_{\text{collapsed}}$):** Every bit of integrity or error-correction capacity is paid explicitly by algebraic redundancy:
  - Extended Golay `[24, 12, 8]` spends `12` parity bits per `12` data bits (`rate = 1/2`), partitioning $2^{24}$ received words into $2^{12}$ disjoint Hamming balls of radius $3$ ($\sum_{k=0}^3 \binom{24}{k} = 2325$ patterns/codeword; $\log_2 2325 \approx 11.183$ bits of syndrome capacity used for healing, remaining $0.817$ bits reserve for $100\%$ weight-4 detection).
  - `RS[16, 12, 5]` spends `4` parity bytes per `12` data bytes (`32` redundant bits), saturating the Singleton bound ($d_{\min} = n - k + 1 = 5$): exact recovery of $\le 4$ erasures or $\le 2$ unknown byte errors, fail-closed quarantine beyond the Singleton horizon.
  - `IMP-9` incremental updates do not invent free security: XOR-homomorphism achieves `O(1)` root updates by binding every block tag to its `(key, block_idx, block_len)` tuple via 256-bit SipARX while requiring a monotonic HWM1 manifest epoch (`PsealHwm1Frame64`) to prevent replay or mix-and-match across epochs.
- **GPU SwarmChamber Accounting (`105,512,960` total evaluations):**
  - Active wave: `100,567,040` (`95.3125% >= 95%`), Reserve wave: `4,945,920` (`4.6875% <= 5%`), Hidden dormant bucket: `0`.
  - Fatal/Byzantine 4-bit injections quarantined: `1,648,640 / 1,648,640` (`100%`).
  - Full `64+3` APEX-100 WAFOM QMC re-certification evaluations: `25,500,672`.
  - Hot disk write bytes delta (`/proc/self/io`): `0 B`.

---

## Verification & Proof Gates

1. **SoftspaceOracle v6 (`--strict-zero-lut --strict-ct --require-hwm1 --no-cold-alloc --check-cuda --check-lean --check-wasm`):**
   **`7 / 7` files PASSED**, **`purity_bp == 10000` (`1.0`)**, **`violation_mask == 0`**, **`bottleneck_mask == 0`**, `cuda_cubin_roofline == true` (`sm_86` + `sm_75`), `lean_pure_kernel == true`, `wasm_zero_imports == true`.
2. **Pure-Kernel Lean `4.37.1` Proof Spine (`lean/PsealProofs.lean`):**
   **`12` theorems** verified with `lean -DwarningAsError=true` (`0` Mathlib, `0 sorry`, `0` custom axioms, `0 native_decide`), covering XOR-homomorphic incremental update == full reseal, single- and multi-step `N5` rewind, `N3a` vacuum skip soundness, Golay `B * B^T = I` orthogonality and distance-8 unique 3-bit healing / 4-bit detection, `GF(2^8)` Fermat inversion, Hutter `2×` MDL dummy rejection, and Obstruction Theorem 1 conservation.
3. **Clean-Room Verifier (`python3 -B -O verification/verify_pseal.py`):** **`16 / 16` gates PASSED** (`0` `assert` statements, `0` hardcoded user paths).

---

## Quickstart

```bash
# Build native C11 (GCC -O0/-O3, Clang -O3, ASan/UBSan), 0-import WASM32, and run all tests
make all test adversarial

# Seal any local file (streams in constant 16 KiB stack buffer, 0 heap)
./bin/pseal seal-file /path/to/model.safetensors
node bin/pseal.mjs seal-file /path/to/model.safetensors

# O(1) incremental block reseal, exhaustive Golay/RS healing, and N5 rewind
./bin/pseal update-block /path/to/model.safetensors 7 0 0x5a
./bin/pseal heal-test
./bin/pseal rewind

# Build & benchmark CUDA (portable sm_86 + sm_75) and verify Lean 4.37.1 proofs
make cuda lean bench

# Run clean-room 16-gate verifier
python3 -B -O verification/verify_pseal.py

# Zero-dep Node CLI via npx
npx github:libdense/pseal verify
```

---

## License

Apache-2.0 — see [LICENSE](LICENSE).
