import glean.speak
open glean

/-!
  pseal / law/pseal_ecc_heal.lean
  Closed-world 100% branchless constant-time zero-LUT error-correction & healing laws:
    - Extended Binary Golay [24,12,8] Feistel parity B (0x5C5) & transpose B^T (0x23B)
    - Golay [24,12,8] reversible error-correction heal application
    - Reed-Solomon RS[16,12,5] over GF(2^8) mod 0x11B bijective systematic LFSR parity step

  ZERO secret-dependent branches (--strict-ct), ZERO hot LUTs, ZERO hand-written inverses:
    - `pseal_golay_feistel_b_back`  = exact Golay parity un-encode / syndrome inverse!
    - `pseal_golay_feistel_bt_back` = exact Golay transpose syndrome inverse!
    - `pseal_golay_apply_heal_back` = exact Golay heal undo / error re-injection!
    - `pseal_rs16_lfsr_step_back`   = exact RS[16,12,5] reverse LFSR step!
-/

world pseal_ecc_heal closed where
  registers
    g_hi[z < 1]  : u32       -- 12-bit Golay high (data / s2) half
    g_lo[z < 1]  : u32       -- 12-bit Golay low (parity / syndrome s) half
    rs_r0[z < 1] : u32       -- RS[16,12,5] LFSR parity byte 0
    rs_r1[z < 1] : u32       -- RS[16,12,5] LFSR parity byte 1
    rs_r2[z < 1] : u32       -- RS[16,12,5] LFSR parity byte 2
    rs_r3[z < 1] : u32       -- RS[16,12,5] LFSR parity byte 3
    rs_fb[k]     : u32 lent  -- lent feedback wire for bijective GF(2^8) LFSR step
  fns
    pg_u32(x) = x & 4294967295
    pg_bit_m(v, i) = pg_u32(subl(0, shrl(v, i) & 1))
    pg_bit8(v, i) = subl(0, shrl(v, i) & 1) & 255
    pg_gf_mul_g3(a) = (8 & pg_bit8(a, 0)) ^ (16 & pg_bit8(a, 1)) ^ (32 & pg_bit8(a, 2)) ^ (64 & pg_bit8(a, 3)) ^ (128 & pg_bit8(a, 4)) ^ (27 & pg_bit8(a, 5)) ^ (54 & pg_bit8(a, 6)) ^ (108 & pg_bit8(a, 7))
    pg_gf_mul_g2(a) = (36 & pg_bit8(a, 0)) ^ (72 & pg_bit8(a, 1)) ^ (144 & pg_bit8(a, 2)) ^ (59 & pg_bit8(a, 3)) ^ (118 & pg_bit8(a, 4)) ^ (236 & pg_bit8(a, 5)) ^ (195 & pg_bit8(a, 6)) ^ (157 & pg_bit8(a, 7))
    pg_gf_mul_g1(a) = (120 & pg_bit8(a, 0)) ^ (240 & pg_bit8(a, 1)) ^ (251 & pg_bit8(a, 2)) ^ (237 & pg_bit8(a, 3)) ^ (193 & pg_bit8(a, 4)) ^ (153 & pg_bit8(a, 5)) ^ (41 & pg_bit8(a, 6)) ^ (82 & pg_bit8(a, 7))
    pg_gf_mul_g0(a) = (85 & pg_bit8(a, 0)) ^ (170 & pg_bit8(a, 1)) ^ (79 & pg_bit8(a, 2)) ^ (158 & pg_bit8(a, 3)) ^ (39 & pg_bit8(a, 4)) ^ (78 & pg_bit8(a, 5)) ^ (156 & pg_bit8(a, 6)) ^ (35 & pg_bit8(a, 7))
    pg_gf_mul_g0inv(a) = pg_gf_mul_g2(a)

/-- Constant-time zero-LUT Golay [24,12,8] Feistel parity map: g_lo ^= B * g_hi (unrolled). -/
law pseal_golay_feistel_b() of pseal_ecc_heal {
  g_lo[0] ^= 3525 & pg_bit_m(g_hi[0], 0)
  g_lo[0] ^= 2955 & pg_bit_m(g_hi[0], 1)
  g_lo[0] ^= 3862 & pg_bit_m(g_hi[0], 2)
  g_lo[0] ^= 3629 & pg_bit_m(g_hi[0], 3)
  g_lo[0] ^= 3163 & pg_bit_m(g_hi[0], 4)
  g_lo[0] ^= 2231 & pg_bit_m(g_hi[0], 5)
  g_lo[0] ^= 2414 & pg_bit_m(g_hi[0], 6)
  g_lo[0] ^= 2780 & pg_bit_m(g_hi[0], 7)
  g_lo[0] ^= 3512 & pg_bit_m(g_hi[0], 8)
  g_lo[0] ^= 2929 & pg_bit_m(g_hi[0], 9)
  g_lo[0] ^= 3810 & pg_bit_m(g_hi[0], 10)
  g_lo[0] ^= 2047 & pg_bit_m(g_hi[0], 11)
}

/-- Constant-time zero-LUT Golay [24,12,8] Feistel transpose map: g_hi ^= B^T * g_lo (unrolled). -/
law pseal_golay_feistel_bt() of pseal_ecc_heal {
  g_hi[0] ^= 2619 & pg_bit_m(g_lo[0], 0)
  g_hi[0] ^= 3190 & pg_bit_m(g_lo[0], 1)
  g_hi[0] ^= 2285 & pg_bit_m(g_lo[0], 2)
  g_hi[0] ^= 2522 & pg_bit_m(g_lo[0], 3)
  g_hi[0] ^= 2996 & pg_bit_m(g_lo[0], 4)
  g_hi[0] ^= 3944 & pg_bit_m(g_lo[0], 5)
  g_hi[0] ^= 3793 & pg_bit_m(g_lo[0], 6)
  g_hi[0] ^= 3491 & pg_bit_m(g_lo[0], 7)
  g_hi[0] ^= 2887 & pg_bit_m(g_lo[0], 8)
  g_hi[0] ^= 3726 & pg_bit_m(g_lo[0], 9)
  g_hi[0] ^= 3357 & pg_bit_m(g_lo[0], 10)
  g_hi[0] ^= 2047 & pg_bit_m(g_lo[0], 11)
}

/-- Constant-time Golay [24,12,8] reversible error-correction heal step. -/
law pseal_golay_apply_heal(err_hi, err_lo) of pseal_ecc_heal {
  g_hi[0] ^= err_hi & 4095
  g_lo[0] ^= err_lo & 4095
}

/-- Constant-time zero-LUT bijective RS[16,12,5] LFSR parity step (`_back` = exact inverse LFSR). -/
law pseal_rs16_lfsr_step(b) of pseal_ecc_heal {
  borrow rs_fb[1] {
    rs_fb[0] ^= (b ^ rs_r3[0]) & 255
    rs_r3[0] ^= (b ^ rs_fb[0]) & 255
    rs_r3[0] ^= pg_gf_mul_g0(rs_fb[0])
    rs_r2[0] ^= pg_gf_mul_g3(rs_fb[0])
    rs_r1[0] ^= pg_gf_mul_g2(rs_fb[0])
    rs_r0[0] ^= pg_gf_mul_g1(rs_fb[0])
    rs_fb[0] ^= pg_gf_mul_g0inv(rs_r3[0])
  }
  rs_r3[0] <-> rs_r2[0]
  rs_r2[0] <-> rs_r1[0]
  rs_r1[0] <-> rs_r0[0]
}

def main : IO Unit := speak "" pseal_ecc_heal [
  pseal_golay_feistel_b.c,
  pseal_golay_feistel_bt.c,
  pseal_golay_apply_heal.c,
  pseal_rs16_lfsr_step.c
]
