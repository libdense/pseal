import glean.speak
open glean

/-!
  pseal / law/pseal_sip_imp9.lean
  Closed-world 100% branchless constant-time SipARX-256 / IMP-9 incremental seal,
  N5 involutory XOR slab step, and Pass-H {1,1,1,1} 16 B carrier involution.

  ZERO secret-dependent branches (--strict-ct), ZERO hot LUTs, ZERO hand-written inverses:
    - `pseal_sipround_law_back`     = mechanically synthesized exact inverse SipRound!
    - `pseal_sip_absorb_word_back`  = mechanically synthesized exact word un-absorb!
    - `pseal_imp9_apply_delta_back` = mechanically synthesized exact N5 incremental rewind!
    - `pseal_n5_xor_step_back`      = mechanically synthesized exact N5 XOR slab rewind!
    - `pseal_passh_carrier_inv_back`= mechanically synthesized exact Pass-H {1,1,1,1} involution!
-/

world pseal_sip_imp9 closed where
  registers
    v0[z < 1]      : u64       -- SipARX state lane 0
    v1[z < 1]      : u64       -- SipARX state lane 1
    v2[z < 1]      : u64       -- SipARX state lane 2
    v3[z < 1]      : u64       -- SipARX state lane 3
    r0[z < 1]      : u64       -- IMP-9 root seal lane 0
    r1[z < 1]      : u64       -- IMP-9 root seal lane 1
    r2[z < 1]      : u64       -- IMP-9 root seal lane 2
    r3[z < 1]      : u64       -- IMP-9 root seal lane 3
    tbytes[z < 1]  : u64       -- total_bytes length accumulator
    lane[i < 4]    : u32       -- 16 B Pass-H {1,1,1,1} particle carrier
    n5_cell[z < 1] : u64       -- 1-byte N5 involutory XOR slab cell (8-byte aligned)
    rot[k]         : u64 lent  -- lent scratch wire for bijective 64-bit rotations
  fns
    ps_rotl64(x, r) = shll(x, r) | shrl(x, 64 - r)
    ps_rotr64(x, r) = shrl(x, r) | shll(x, 64 - r)

/-- 100% branchless constant-time SipARX round (exact match with `pseal_sipround`). -/
law pseal_sipround_law() of pseal_sip_imp9 {
  v0[0] += v1[0]
  borrow rot[1] {
    rot[0] ^= ps_rotl64(v1[0], 13)
    v1[0] <-> rot[0]
    rot[0] ^= ps_rotr64(v1[0], 13)
  }
  v1[0] ^= v0[0]
  borrow rot[1] {
    rot[0] ^= ps_rotl64(v0[0], 32)
    v0[0] <-> rot[0]
    rot[0] ^= ps_rotr64(v0[0], 32)
  }
  v2[0] += v3[0]
  borrow rot[1] {
    rot[0] ^= ps_rotl64(v3[0], 16)
    v3[0] <-> rot[0]
    rot[0] ^= ps_rotr64(v3[0], 16)
  }
  v3[0] ^= v2[0]
  v0[0] += v3[0]
  borrow rot[1] {
    rot[0] ^= ps_rotl64(v3[0], 21)
    v3[0] <-> rot[0]
    rot[0] ^= ps_rotr64(v3[0], 21)
  }
  v3[0] ^= v0[0]
  v2[0] += v1[0]
  borrow rot[1] {
    rot[0] ^= ps_rotl64(v1[0], 17)
    v1[0] <-> rot[0]
    rot[0] ^= ps_rotr64(v1[0], 17)
  }
  v1[0] ^= v2[0]
  borrow rot[1] {
    rot[0] ^= ps_rotl64(v2[0], 32)
    v2[0] <-> rot[0]
    rot[0] ^= ps_rotr64(v2[0], 32)
  }
}

/-- Reversible 64-bit message word absorption (v3 ^= m; 2x SipRound; v0 ^= m). -/
law pseal_sip_absorb_word(m) of pseal_sip_imp9 {
  v3[0] ^= m
  do pseal_sipround_law
  do pseal_sipround_law
  v0[0] ^= m
}

/-- O(1) IMP-9 XOR-homomorphic root delta + length update (`_back` = exact N5 rewind!). -/
law pseal_imp9_apply_delta(d0, d1, d2, d3, old_len, new_len) of pseal_sip_imp9 {
  r0[0] ^= d0
  r1[0] ^= d1
  r2[0] ^= d2
  r3[0] ^= d3
  tbytes[0] -= old_len
  tbytes[0] += new_len
}

/-- Involutory N5 single-cell XOR step (`_back` = exact N5 slab rewind!). -/
law pseal_n5_xor_step(delta) of pseal_sip_imp9 {
  n5_cell[0] ^= delta & 255
}

/-- Canonical Pass-H {1,1,1,1} vacuum involution on 16 B particle carrier (`0x00010001`). -/
law pseal_passh_carrier_inv() of pseal_sip_imp9 {
  each i < 4 {
    lane[i] ^= 65537
  }
}

def main : IO Unit := speak "" pseal_sip_imp9 [
  pseal_sipround_law.c,
  pseal_sip_absorb_word.c,
  pseal_imp9_apply_delta.c,
  pseal_n5_xor_step.c,
  pseal_passh_carrier_inv.c
]
