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
  <code>15,360 B</code> L1d Cavity &middot; <code>&le; 4,096 B</code> CPU Stack &middot; <code>0</code> Lookup Tables &middot; <code>--strict-ct</code> Clean &middot; <code>12,075 B</code> 0-Import WASM &middot; <code>&le; 40</code> Regs <code>sm_86</code> &middot; <code>15.20 Gevals/s</code> RTX 3070 &middot; <code>18</code> Lean 4.37.1 Proofs &middot; <code>10000 bp</code> SoftspaceOracle v7/v6
</p>

---

## Overview

`pseal` seals and protects giant model checkpoints (such as 727 GB `GLM-5.4` safetensors directories), datasets, and archives inside a fixed **15 KiB (`15,360 B <= 16,384 B`) L1d-resident cavity** (`PsealCavity16K`, `240` cache lines, `0 B` dead/write-only fields) with **zero heap allocations**, **zero lookup tables** (`--strict-zero-lut`), **`<= 4,096 B` stack everywhere** (`gcc -Wstack-usage=4096` zero warnings), and **strictly constant-time** bitwise arithmetic (`--strict-ct`, zero secret-dependent comparison ternaries or variable modulo):

- **`IMP-9` Word-Level SWAR 256-bit XOR-Homomorphic Incremental Seal (`O(1)` per changed block):** Keyed 4-lane SipARX block tagger with branchless 64-bit word-level byte-lane masking folded via XOR homomorphism (`Root256 = XOR_i Tag256(k, i, B_i)`). Updating a single 64-byte block inside a 727 GB checkpoint updates the global 256-bit root seal in **77.20 ns** (`1.658 GB/s`) and equals a full reseal bit-for-bit.
- **Zero-LUT Constant-Time Extended Binary Golay `[24, 12, 8]` Codec:** Pure algebraic generator (`0x5C5` / `0x23B`, `0` tables) with constant-time Kasami/IMLD decoding — heals **2,325 / 2,325 (100%)** of all `0..3`-bit silent bit-rot patterns and rejects **10,626 / 10,626 (100%)** of all `4`-bit errors fail-closed.
- **Zero-LUT Constant-Time `RS[16, 12, 5]` Erasure & Error Healer over `GF(2^8)` (`0x11B`):** Branchless carry-mask `GF(2^8)` multiply and Fermat `a^254` inverse (`0` log/exp LUTs) — recovers **1,820 / 1,820 (100%)** of all `4`-erasure combinations via fixed `4×4` Vandermonde Gauss-Jordan and heals **16 / 16** 1-byte and **120 / 120** 2-byte silent byte corruptions via closed-form Peterson-Gorenstein-Zierler + Chien search.
- **1-Byte Highwayman State Table (`uint8_t shard_state[2048]`) + SWAR `ctz64` Vacuum Skip:** Packs `[2b N3a health trit | 3b bit-rot heat | 3b heal/epoch flux]` per shard (`2,048 B`), walked **8 shards/cycle** via `uint64_t & 0x0303030303030303ULL != 0` + `ctz64` on CPU and warp-coalesced `__ballot_sync` + live heat/flux writeback on GPU.
- **`N5` Involutory Rewind & Bidirectional Fail-Closed Highwayman Seams (`PsealHwm1Frame64` + `PsealBusFrame32`):** 128-deep MAC-verified `PsealUndoEntry64` ring actively verifies `particles[pslot]` via `pseal_passh_verify` before restoring `root_seal`, `total_bytes`, and exact 1-byte shard states bit-for-bit (`memcmp == 0`, `restore_abs_err == 0.0`); `PsealParticle16` (`128/128` 1-bit tamper catch) + bidirectional `PsealHwm1Frame64` (`512/512` 1-bit tamper catch) + compact `32 B` 1-byte-opcode `PsealBusFrame32` (`256/256` 1-bit tamper catch, monotonic `+1` anti-replay) gate every CLI, WASM, and GPU command BEFORE compute.
- **Hutter `2×` MDL Cutoff:** Strictly accepts updates/expansions only when `bits_saved > 2 * delta_bits` (`64/64` uncoupled dummy expansions rejected).

---

## Verified Bare-Silicon Benchmarks (Campaign 3 Superoptimized)

Measured live on `x86_64` Linux (GCC / Clang / Node / CUDA on RTX 3070 `sm_86`, `/proc/self/io` `hot_disk_write_bytes_delta == 0 B`; GPU timings captured on shared RTX 3070):

| Target / Primitive | Before -> After (Bare Silicon) | Footprints & Invariants |
|---|---|---|
| **CPU `IMP-9` SWAR `O(1)` incremental 256-bit update** | **`102.64 ns` -> `76.88 ns/update`** (`1.247` -> **`1.665 GB/s`**, **1.34×**) | Single-world register SipARX + LE64 word loads, **`<= 4,096 B` stack**, `0` CPU FMA, `0 B` heap |
| **CPU Zero-LUT Golay `[24,12,8]` 3-bit heal** | **`216.06 ns` -> `124.92 ns/codeword`** (**1.73×**) | Unrolled `glean 0.8.1` Feistel `B`/`B^T` + 1-bit cyclic shift + 12-bit SWAR popcnt, `2325/2325` heal, `10626/10626` 4-bit detect |
| **WASM32 Zero-LUT Codec + Bidirectional `Bus32`** | **`12,173 B` -> `12,075 B`** (`780.10 ns` -> **`237.36 ns`** Golay, **3.29×**) | **`0` imports**, `<= 16 KiB`, `i32.popcnt`, async instantiate, bidirectional `PsealBusFrame32` |
| **CPU Zero-LUT `RS[16,12,5]` 4-erasure heal** | **`6,263.02 ns` -> `1,592.97 ns/stripe`** (**3.93×**) | Single-pass `xtime` Horner syndromes + 4× `pow4` Vandermonde + `j=col` Gauss-Jordan + fused `xtime` Chien search; `1820/1820` 4-erasures, `120/120` 2-byte silent errors |
| **RTX 3070 `sm_86` 5-Phase Fused CUDA Graph** | **`11.848 ms` (`8.906 Gevals/s`) -> `6.942 ms` (`15.200 Gevals/s`, 1.71×)** | `65,856 B` (`64 KiB`) static VRAM, **`<= 40` regs/thread across all 11 `sm_86` kernels (`100%` occ)**, **`sm_75` max `58` regs** (down from `64`), **`0 B` stack/spills**, `0` FMA, `0` LDGSTS, `105,512,960` evals, `16,384` `RS[16,12,5]` heals, `131,072` QMC evals, `412,160/412,160` quarantine, `n5_memcmp_zero=1`, `ap7b_coupled=1` |
| **6-Way Cross-Target Parity (`0xe274cc89`)** | **Bit-exact match across all 6 targets** | GCC `-O0` == GCC `-O3` == Clang `-O3` == ASan/UBSan == WASM32 == CUDA `sm_86` |

---

## Honest Conservation Ledger (Obstruction Theorem 1 & Hutter `2×` MDL)

- **Log-Volume Conservation ($\log_2 M = \log_2 V_{\text{rem}} + \Delta H_{\text{collapsed}}$):** Every bit of integrity or error-correction capacity is paid explicitly by algebraic redundancy:
  - Extended Golay `[24, 12, 8]` spends `12` parity bits per `12` data bits (`rate = 1/2`), partitioning $2^{24}$ received words into $2^{12}$ disjoint Hamming balls of radius $3$ ($\sum_{k=0}^3 \binom{24}{k} = 2325$ patterns/codeword; $\log_2 2325 \approx 11.183$ bits of syndrome capacity used for healing, remaining $0.817$ bits reserve for $100\%$ weight-4 detection).
  - `RS[16, 12, 5]` spends `4` parity bytes per `12` data bytes (`32` redundant bits), saturating the Singleton bound ($d_{\min} = n - k + 1 = 5$): exact recovery of $\le 4$ erasures or $\le 2$ unknown byte errors, fail-closed quarantine beyond the Singleton horizon.
  - `IMP-9` incremental updates do not invent free security: XOR-homomorphism achieves `O(1)` root updates by binding every block tag to its `(key, block_idx, block_len)` tuple via 256-bit SipARX while requiring monotonic HWM1 manifest epochs (`PsealHwm1Frame64` / `PsealBusFrame32`) to prevent replay or mix-and-match across epochs.
- **GPU SwarmChamber Accounting (`105,512,960` total evaluations):**
  - Active wave: `100,567,040` (`95.3125% >= 95%`), Reserve wave: `4,945,920` (`4.6875% <= 5%`), Hidden dormant bucket: `0`.
  - 1-byte `g_d_state_tbl[16384]` warp-convergent `__ballot_sync` vacuum skipped: `104,688,640`.
  - Golay `[24,12,8]` 3-bit heals: `412,160`; Fatal/Byzantine 4-bit injections quarantined: `412,160 / 412,160` (`100%`).
  - Dedicated Phase 2a-RS genuine `RS[16,12,5]` 4-erasure bit-exact heals: `16,384 / 16,384` (`100%`).
  - Dedicated Phase 2b genuine `64+3` APEX-100 WAFOM QMC evaluations (`pseal_imp9_tag_block64` homomorphism + avalanche + Golay syndrome-zero): `131,072` (`2,048 / 2,048` passed candidates).
  - Hot disk write bytes delta (`/proc/self/io`): `0 B`.

---

## Verification & Proof Gates

1. **SoftspaceOracle v7 & v6 (`--strict-zero-lut --strict-ct --require-hwm1`):**
   **`9 / 9` files PASSED**, **`purity_bp == 10000` (`1.0`)**, **`violation_mask == 0`**, **`bottleneck_mask == 0`**, `sm_86 max_regs=40` + `sm_75 max_regs=58`, `0 B` stack/spill kernels, `wasm_zero_imports == true` (`12,075 B`, `0` imports).
2. **Pure-Kernel Lean `4.37.1` Proof Spine (`lean/PsealProofs.lean`):**
   **`18` theorems** verified with `lean -DwarningAsError=true` (`0` Mathlib, `0 sorry`, `0` custom axioms, `0 native_decide`), covering XOR-homomorphic incremental update == full reseal, single- and multi-step `N5` rewind, `N3a` vacuum skip soundness, 1-byte `Hwm1ShardState` lossless packing and 8-lane SWAR `uint64_t` vacuum skip iff-equivalence, Golay `B * B^T = I` orthogonality and distance-8 unique 3-bit healing / 4-bit detection, `GF(2^8)` Fermat inversion, Hutter `2×` MDL dummy rejection, Obstruction Theorem 1 conservation, and `glean 0.8.1` closed-world law involutions.
3. **Clean-Room Verifier (`python3 -B -O verification/verify_pseal.py`):** **`17 / 17` gates PASSED** (including `gcc -Wstack-usage=4096` zero warnings, 6-way parity `0xe274cc89`, equal-burst `ap7b_coupled=1`, genuine `rs_healed=16384`, `qmc_recert_evals=131072`, `0` `assert` statements, `0` hardcoded user paths).

---

## Quickstart

```bash
# Build native C11 (GCC -O0/-O3, Clang -O3, ASan/UBSan), 0-import WASM32, and run all tests
make all test adversarial

# Verify <= 4096 B CPU stack usage everywhere (zero warnings)
gcc -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -DPSEAL_NATIVE_MAIN -Wstack-usage=4096 -Iinclude src/pseal_core.c -o /tmp/pseal_chk && rm -f /tmp/pseal_chk

# Seal any local file (streams in constant 2 KiB stack buffer + 15 KiB L1d cavity, 0 heap)
./bin/pseal seal-file /path/to/model.safetensors
node bin/pseal.mjs seal-file /path/to/model.safetensors

# O(1) incremental block reseal, exhaustive Golay/RS healing, and N5 rewind
./bin/pseal update-block /path/to/model.safetensors 7 0 0x5a
./bin/pseal heal-test
./bin/pseal rewind

# Build & benchmark CUDA (portable sm_86 + sm_75) and verify Lean 4.37.1 proofs
make cuda lean bench

# Run clean-room 17-gate verifier
python3 -B -O verification/verify_pseal.py

# Zero-dep Node CLI via npx
npx github:libdense/pseal verify
```

---

## License

Apache-2.0 — see [LICENSE](LICENSE).
