#!/usr/bin/env node
/*
 * bin/pseal.mjs — Zero-dependency Node ESM CLI backed by 0-import wasm/pseal.wasm
 * Uses async WebAssembly.instantiate(bytes, {}) to avoid browser/main-thread 4 KiB sync trap.
 */

import { readFile, open } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WASM_PATH = resolve(__dirname, "..", "wasm", "pseal.wasm");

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
  const ok = dig !== 0;
  console.log(`wasm_parity_digest=0x${dig.toString(16).padStart(8, "0")} status=${ok ? "PASS" : "FAIL"}`);
  process.exitCode = ok ? 0 : 1;
}

async function cmdSealFile(wasm, filePath) {
  wasm.pseal_wasm_init(0);
  const ioPtr = wasm.pseal_wasm_io_ptr() >>> 0;
  const mem = new Uint8Array(wasm.memory.buffer);
  const fh = await open(filePath, "r");
  const buf = Buffer.alloc(16384);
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
        mem.fill(0, ioPtr, ioPtr + 64);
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
  const dtMs = performance.now() - t0;
  console.log(`file=${filePath} bytes=${totalBytes} blocks=${bidx} root=${formatRoot(wasm)} wall_ms=${dtMs.toFixed(3)}`);
}

async function cmdHealTest(wasm) {
  wasm.pseal_wasm_init(0);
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

  const ok = ok3 && ok4 && rsOk && rsEq;
  console.log(`wasm_golay3=${ok3 ? 1 : 0} wasm_golay4_reject=${ok4 ? 1 : 0} wasm_rs4_erasure=${rsOk && rsEq ? 1 : 0} status=${ok ? "PASS" : "FAIL"}`);
  process.exitCode = ok ? 0 : 1;
}

async function cmdBench(wasm, fast) {
  wasm.pseal_wasm_init(0);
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
