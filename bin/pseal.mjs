#!/usr/bin/env node
/*
 * bin/pseal.mjs — Zero-dependency Node ESM CLI backed by 0-import wasm/pseal.wasm
 * Uses async WebAssembly.instantiate(bytes, {}) to avoid browser/main-thread 4 KiB sync trap,
 * and gates every command through bidirectional JS <-> WASM 32 B HWM1 PsealBusFrame32 signing & verification.
 */

import { readFile, open } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WASM_PATH = resolve(__dirname, "..", "wasm", "pseal.wasm");

const HWM1_MAGIC = 0x314D5748;
const BUS_KIND_REQ = 1;
const BUS_KIND_RESP = 2;
const CMD_VERIFY = 1;
const CMD_SEAL_BLOCK = 2;
const CMD_HEAL_STRIPE = 4;

const MASK64 = 0xFFFFFFFFFFFFFFFFn;
const PSEAL_K0 = 0x505345414C5F4B30n;
const PSEAL_K1 = 0x534F465453504143n;
const BUS32_K0 = PSEAL_K0 ^ 0x4255533332n;

function rotl64(x, r) {
  const s = BigInt(r & 63);
  return s === 0n ? (x & MASK64) : (((x << s) | (x >> (64n - s))) & MASK64);
}

function sipRound(st) {
  st[0] = (st[0] + st[1]) & MASK64; st[1] = rotl64(st[1], 13) ^ st[0]; st[0] = rotl64(st[0], 32);
  st[2] = (st[2] + st[3]) & MASK64; st[3] = rotl64(st[3], 16) ^ st[2];
  st[0] = (st[0] + st[3]) & MASK64; st[3] = rotl64(st[3], 21) ^ st[0];
  st[2] = (st[2] + st[1]) & MASK64; st[1] = rotl64(st[1], 17) ^ st[2]; st[2] = rotl64(st[2], 32);
}

function siparxHwm1Mac64_24B(w0, w1, w2, k0, k1) {
  const st = [
    (0x736F6D6570736575n ^ k0) & MASK64,
    (0x646F72616E646F6Dn ^ k1) & MASK64,
    (0x6C7967656E657261n ^ k0) & MASK64,
    (0x7465646279746573n ^ k1) & MASK64,
  ];
  for (const m of [w0, w1, w2]) {
    st[3] ^= m;
    sipRound(st);
    sipRound(st);
    st[0] ^= m;
  }
  st[2] ^= 0xFFn ^ 24n;
  for (let r = 0; r < 4; r++) sipRound(st);
  return ((st[0] ^ st[1]) ^ (st[2] ^ st[3])) & MASK64;
}

function signHwm1Bus32(mem, ptr, opcode, epoch, arg0, digest64 = 0n) {
  const dv = new DataView(mem.buffer, ptr, 32);
  dv.setUint32(0, HWM1_MAGIC, true);
  dv.setUint8(4, opcode & 0xFF);
  dv.setUint8(5, BUS_KIND_REQ);
  dv.setUint8(6, 0);
  dv.setUint8(7, 0);
  dv.setUint32(8, epoch >>> 0, true);
  dv.setUint32(12, arg0 >>> 0, true);
  dv.setBigUint64(16, digest64 & MASK64, true);
  const w0 = dv.getBigUint64(0, true);
  const w1 = dv.getBigUint64(8, true);
  const w2 = dv.getBigUint64(16, true);
  const mac64 = siparxHwm1Mac64_24B(w0, w1, w2, BUS32_K0, PSEAL_K1);
  dv.setBigUint64(24, mac64, true);
}

function verifyHwm1Bus32(mem, ptr, expectedEpoch) {
  const dv = new DataView(mem.buffer, ptr, 32);
  const magic = dv.getUint32(0, true);
  const kind = dv.getUint8(5);
  const epoch = dv.getUint32(8, true);
  const mac64 = dv.getBigUint64(24, true);
  if (magic !== HWM1_MAGIC || kind !== BUS_KIND_RESP || epoch !== (expectedEpoch >>> 0)) {
    return false;
  }
  const w0 = dv.getBigUint64(0, true);
  const w1 = dv.getBigUint64(8, true);
  const w2 = dv.getBigUint64(16, true);
  const expectMac = siparxHwm1Mac64_24B(w0, w1, w2, BUS32_K0, PSEAL_K1);
  return expectMac === mac64;
}

function dispatchHwm1Bus32(wasm, opcode, epoch, arg0) {
  const reqPtr = wasm.pseal_wasm_req32_ptr() >>> 0;
  const respPtr = wasm.pseal_wasm_resp32_ptr() >>> 0;
  signHwm1Bus32(wasm.memory, reqPtr, opcode, epoch, arg0, 0n);
  if ((wasm.pseal_wasm_dispatch_bus32() >>> 0) !== 1) return false;
  return verifyHwm1Bus32(wasm.memory, respPtr, epoch);
}

async function loadWasm() {
  const bytes = await readFile(WASM_PATH);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  return instance.exports;
}

function formatRoot(wasm) {
  let hex = "";
  for (let lane = 0; lane < 4; lane++) {
    const hi = (wasm.pseal_wasm_root_lane_hi(lane) >>> 0).toString(16).padStart(8, "0");
    const lo = (wasm.pseal_wasm_root_lane_lo(lane) >>> 0).toString(16).padStart(8, "0");
    hex += hi + lo;
  }
  return hex;
}

async function cmdVerify(wasm) {
  const dig = (wasm.pseal_wasm_verify_self() >>> 0);
  const busOk = dispatchHwm1Bus32(wasm, CMD_VERIFY, 3, 12);
  const ok = dig !== 0 && busOk;
  console.log(`wasm_parity_digest=0x${dig.toString(16).padStart(8, "0")} bus32_verified=${busOk ? 1 : 0} status=${ok ? "PASS" : "FAIL"}`);
  process.exitCode = ok ? 0 : 1;
}

async function cmdSealFile(wasm, filePath) {
  wasm.pseal_wasm_init(0);
  if (!dispatchHwm1Bus32(wasm, CMD_SEAL_BLOCK, 1, 0)) {
    console.error("error: inbound HWM1 Bus32 verification failed");
    process.exitCode = 3;
    return;
  }
  const ioPtr = wasm.pseal_wasm_io_ptr() >>> 0;
  const mem = new Uint8Array(wasm.memory.buffer);
  const fh = await open(filePath, "r");
  const buf = Buffer.alloc(2048);
  let bidx = 0n;
  let totalBytes = 0n;
  const t0 = performance.now();
  try {
    while (true) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, null);
      if (bytesRead <= 0) break;
      totalBytes += BigInt(bytesRead);
      let off = 0;
      while (off < bytesRead) {
        const chunk = Math.min(64, bytesRead - off);
        if (chunk < 64) mem.fill(0, ioPtr, ioPtr + 64);
        mem.set(buf.subarray(off, off + chunk), ioPtr);
        const lo = Number(bidx & 0xFFFFFFFFn);
        const hi = Number((bidx >> 32n) & 0xFFFFFFFFn);
        wasm.pseal_wasm_seal_block64(0, chunk, lo, hi);
        bidx += 1n;
        off += chunk;
      }
    }
  } finally {
    await fh.close();
  }
  const busOut = dispatchHwm1Bus32(wasm, CMD_SEAL_BLOCK, 2, Number(bidx & 0xFFFFFFFFn));
  const dtMs = performance.now() - t0;
  console.log(`file=${filePath} bytes=${totalBytes} blocks=${bidx} root=${formatRoot(wasm)} bus32_verified=${busOut ? 1 : 0} wall_ms=${dtMs.toFixed(3)}`);
  if (!busOut) process.exitCode = 3;
}

async function cmdHealTest(wasm) {
  wasm.pseal_wasm_init(0);
  const busIn = dispatchHwm1Bus32(wasm, CMD_HEAL_STRIPE, 1, 0);
  const cw0 = wasm.pseal_wasm_golay_encode(0xA5C) >>> 0;
  const err3 = cw0 ^ ((1 << 0) | (1 << 11) | (1 << 23));
  const res3 = wasm.pseal_wasm_golay_decode(err3) >>> 0;
  const ok3 = ((res3 >>> 28) & 1) === 1 && (res3 & 0xFFFFFF) === cw0;
  const err4 = cw0 ^ ((1 << 0) | (1 << 5) | (1 << 11) | (1 << 23));
  const res4 = wasm.pseal_wasm_golay_decode(err4) >>> 0;
  const ok4 = ((res4 >>> 28) & 1) === 0;

  const ioPtr = wasm.pseal_wasm_io_ptr() >>> 0;
  const mem = new Uint8Array(wasm.memory.buffer);
  for (let i = 0; i < 12; i++) mem[ioPtr + i] = (0x21 + i * 11) & 0xFF;
  wasm.pseal_wasm_rs_encode(0, 64);
  const orig = mem.slice(ioPtr + 64, ioPtr + 80);
  mem[ioPtr + 64 + 1] ^= 0xFF;
  mem[ioPtr + 64 + 4] ^= 0xAA;
  mem[ioPtr + 64 + 9] ^= 0x55;
  mem[ioPtr + 64 + 15] ^= 0x77;
  const emask = (1 << 1) | (1 << 4) | (1 << 9) | (1 << 15);
  const rsOk = wasm.pseal_wasm_rs_heal_erasures(64, emask) === 1;
  let rsEq = true;
  for (let i = 0; i < 16; i++) {
    if (mem[ioPtr + 64 + i] !== orig[i]) rsEq = false;
  }
  const busOut = dispatchHwm1Bus32(wasm, CMD_HEAL_STRIPE, 2, 0);

  const ok = busIn && busOut && ok3 && ok4 && rsOk && rsEq;
  console.log(`wasm_golay3=${ok3 ? 1 : 0} wasm_golay4_reject=${ok4 ? 1 : 0} wasm_rs4_erasure=${rsOk && rsEq ? 1 : 0} bus32_verified=${busIn && busOut ? 1 : 0} status=${ok ? "PASS" : "FAIL"}`);
  process.exitCode = ok ? 0 : 1;
}

async function cmdBench(wasm, fast) {
  wasm.pseal_wasm_init(0);
  if (!dispatchHwm1Bus32(wasm, CMD_HEAL_STRIPE, 1, 0)) {
    console.error("error: inbound HWM1 Bus32 verification failed");
    process.exitCode = 3;
    return;
  }
  const iters = fast ? 50000 : 200000;
  const cw0 = wasm.pseal_wasm_golay_encode(0xB6D) >>> 0;
  const t0 = performance.now();
  let acc = 0;
  for (let i = 0; i < iters; i++) {
    const e = (1 << (i & 7)) | (1 << (8 + ((i >> 3) & 7))) | (1 << (16 + ((i >> 6) & 7)));
    acc ^= wasm.pseal_wasm_golay_decode(cw0 ^ e);
  }
  const dtMs = Math.max(0.001, performance.now() - t0);
  const ns = (dtMs * 1e6) / iters;
  console.log(`wasm_bench=${fast ? "fast" : "full"} iters=${iters} golay_heal_ns=${ns.toFixed(2)} anti_dce=0x${(acc >>> 0).toString(16)} status=PASS`);
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || "verify";
  if (cmd === "--help" || cmd === "-h") {
    console.log("pseal (WASM32 zero-import CLI)\nUsage: pseal [verify | seal-file <path> | heal-test | bench | bench-fast]");
    return;
  }
  const wasm = await loadWasm();
  if (cmd === "verify") return cmdVerify(wasm);
  if (cmd === "seal-file") {
    if (!args[1]) {
      console.error("usage: pseal seal-file <path>");
      process.exitCode = 2;
      return;
    }
    return cmdSealFile(wasm, args[1]);
  }
  if (cmd === "heal-test") return cmdHealTest(wasm);
  if (cmd === "bench") return cmdBench(wasm, false);
  if (cmd === "bench-fast") return cmdBench(wasm, true);
  console.error(`unknown command: ${cmd}`);
  process.exitCode = 2;
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
