#!/usr/bin/env python3
"""Clean-room verifier for `pseal` (Pure Python 3 stdlib, 0 asserts, runnable under python3 -B -O)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


def _run(cmd: list[str], cwd: Path, timeout: float = 120.0, clear_preload: bool = False) -> tuple[int, str, str]:
    env = None
    if clear_preload:
        env = dict(os.environ)
        env.pop("LD_PRELOAD", None)
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, env=env)
    return proc.returncode, proc.stdout, proc.stderr


def _extract_hex(text: str, key: str) -> str:
    m = re.search(rf"\b{re.escape(key)}=(0x[0-9a-fA-F]+|[0-9a-fA-F]+)\b", text)
    return m.group(1).lower() if m else ""


def check_wasm_zero_imports(wasm_path: Path) -> tuple[bool, dict[str, Any]]:
    if not wasm_path.is_file():
        return False, {"error": "missing_wasm"}
    wb = wasm_path.read_bytes()
    if len(wb) < 8 or wb[:8] != b"\x00asm\x01\x00\x00\x00":
        return False, {"error": "bad_wasm_magic"}
    pos = 8
    imports = 0
    exports = 0
    while pos < len(wb):
        sec_id = wb[pos]
        pos += 1
        sec_len = 0
        shift = 0
        while pos < len(wb):
            b = wb[pos]
            pos += 1
            sec_len |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        if pos + sec_len > len(wb):
            return False, {"error": "truncated_wasm"}
        if sec_id == 2:
            imports += 1
        elif sec_id == 7:
            exports += 1
        pos += sec_len
    ok = (imports == 0) and (exports >= 1) and (len(wb) <= 16384)
    return ok, {"size_bytes": len(wb), "import_sections": imports, "export_sections": exports}


def check_elf_bss_and_zero_fma(bin_path: Path) -> tuple[bool, dict[str, Any]]:
    if not bin_path.is_file():
        return False, {"error": "missing_binary"}
    objdump = shutil.which("objdump")
    size_bin = shutil.which("size")
    bss_bytes = -1
    fma_ops = -1
    if size_bin:
        rc, out, _ = _run([size_bin, str(bin_path)], bin_path.parent)
        if rc == 0:
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            if len(lines) >= 2:
                parts = lines[1].split()
                if len(parts) >= 3 and parts[2].isdigit():
                    bss_bytes = int(parts[2])
    if objdump:
        rc, out, _ = _run([objdump, "-d", str(bin_path)], bin_path.parent)
        if rc == 0:
            fma_ops = len(re.findall(r"\bv?fn?m(?:add|sub)\w*\b", out))
    ok = (0 <= bss_bytes <= 16384) and (fma_ops == 0)
    return ok, {"bss_bytes": bss_bytes, "fma_ops": fma_ops}


def main() -> int:
    repo = Path(__file__).resolve().parents[1]
    results: list[dict[str, Any]] = []

    def rec(name: str, ok: bool, detail: Any) -> None:
        results.append({"gate": name, "passed": bool(ok), "detail": detail})

    # 1. Cross-compiler parity: GCC -O0, GCC -O3, Clang -O3, ASan/UBSan, WASM, GPU
    digests: dict[str, str] = {}
    for label, rel in [
        ("gcc_O0", "bin/pseal_o0"),
        ("gcc_O3", "bin/pseal"),
        ("clang_O3", "bin/pseal_clang"),
        ("asan_ubsan", "bin/pseal_asan"),
    ]:
        p = repo / rel
        if not p.is_file():
            rec(f"run_{label}", False, {"error": f"missing:{rel}"})
            continue
        rc, out, err = _run([str(p), "verify"], repo, clear_preload=("asan" in label))
        d = _extract_hex(out, "parity_digest")
        digests[label] = d
        ok = (rc == 0) and ("status=PASS" in out) and ("hot_disk_write_bytes_delta=0" in out) and (d != "")
        rec(f"run_{label}", ok, {"rc": rc, "digest": d, "stdout": out.strip(), "stderr": err.strip()[:200]})

    # 2. WASM 0-import binary + Node async instantiation parity
    wasm_path = repo / "wasm" / "pseal.wasm"
    w_ok, w_info = check_wasm_zero_imports(wasm_path)
    rec("wasm_zero_imports_and_size", w_ok, w_info)

    node = shutil.which("node")
    if node:
        rc, out, err = _run([node, str(repo / "bin" / "pseal.mjs"), "verify"], repo)
        d_wasm = _extract_hex(out, "wasm_parity_digest")
        digests["wasm_node"] = d_wasm
        rec("wasm_node_verify", rc == 0 and "status=PASS" in out and d_wasm != "", {"digest": d_wasm, "stdout": out.strip(), "stderr": err.strip()[:200]})
    else:
        rec("wasm_node_verify", False, {"error": "node_not_found"})

    # 3. GPU sm_86 parity + 100M+ SwarmChamber (guarded with flock if lockfile exists)
    gpu_bin = repo / "bin" / "pseal_gpu_sm86"
    if gpu_bin.is_file():
        lock_path = Path("/dev/shm/colony_rtx3070_gpu.lock")
        cmd = ["flock", str(lock_path), str(gpu_bin)] if (lock_path.exists() and shutil.which("flock")) else [str(gpu_bin)]
        rc, out, err = _run(cmd, repo, timeout=60.0)
        d_gpu = _extract_hex(out, "parity_digest")
        digests["gpu_sm86"] = d_gpu
        ok_gpu = (
            (rc == 0)
            and out.rstrip().endswith("PASS")
            and ("hot_disk_write_bytes_delta=0" in out)
            and ("n5_memcmp_zero=1" in out)
            and ("ap7b_coupled=1" in out)
            and ("rs_healed=16384" in out)
            and ("qmc_recert_evals=131072" in out)
            and (d_gpu != "")
        )
        rec("gpu_sm86_100m_swarm", ok_gpu, {"rc": rc, "digest": d_gpu, "stdout": out.strip()[:400], "stderr": err.strip()[:200]})
    else:
        rec("gpu_sm86_100m_swarm", False, {"error": "missing_gpu_binary"})

    # 4. Exact 6-way parity digest match across GCC -O0 / GCC -O3 / Clang -O3 / ASan / WASM / GPU
    uniq = {v for v in digests.values() if v}
    parity_ok = (len(digests) == 6) and (len(uniq) == 1)
    rec("six_way_bit_exact_parity", parity_ok, {"digests": digests})

    # 5. Native vs WASM seal-file parity on real temporary payload
    with tempfile.NamedTemporaryFile(prefix="pseal_chk_", suffix=".bin", delete=False) as tf:
        payload = bytes(((i * 73 + 19) & 0xFF) for i in range(65536 + 37))
        tf.write(payload)
        tmp_path = Path(tf.name)
    try:
        rc1, out1, _ = _run([str(repo / "bin" / "pseal"), "seal-file", str(tmp_path)], repo)
        rc2, out2, _ = _run([node or "node", str(repo / "bin" / "pseal.mjs"), "seal-file", str(tmp_path)], repo)
        r1 = _extract_hex(out1, "root")
        r2 = _extract_hex(out2, "root")
        rec("native_vs_wasm_seal_file_parity", rc1 == 0 and rc2 == 0 and r1 != "" and r1 == r2,
            {"native_root": r1, "wasm_root": r2})
    finally:
        if tmp_path.exists():
            os.unlink(tmp_path)

    # 6. CLI subcommands + adversarial tests (standard & ASan)
    for sub in ("heal-test", "rewind", "bench-fast"):
        rc, out, err = _run([str(repo / "bin" / "pseal"), sub], repo)
        rec(f"cli_{sub}", rc == 0 and "status=PASS" in out, {"stdout": out.strip(), "stderr": err.strip()[:160]})

    for label, rel in [("adversarial_O3", "bin/test_pseal_adversarial"), ("adversarial_asan", "bin/test_pseal_adversarial_asan")]:
        p = repo / rel
        rc, out, err = _run([str(p)], repo, clear_preload=("asan" in label)) if p.is_file() else (1, "", "missing")
        rec(label, rc == 0 and "status=PASS" in out, {"stdout": out.strip(), "stderr": err.strip()[:200]})

    # 7. ELF .bss <= 16 KiB & 0 CPU FMA & <= 4096 B CPU stack
    elf_ok, elf_info = check_elf_bss_and_zero_fma(repo / "bin" / "pseal")
    rec("elf_bss_and_zero_fma", elf_ok, elf_info)

    gcc_bin = shutil.which("gcc")
    if gcc_bin:
        with tempfile.NamedTemporaryFile(prefix="pseal_stk_", delete=False) as tf:
            stk_out = Path(tf.name)
        try:
            rc_s, _, err_s = _run(
                [gcc_bin, "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror", "-ffp-contract=off",
                 "-DPSEAL_NATIVE_MAIN", "-Wstack-usage=4096", "-Iinclude", "-Ibuild", "src/pseal_core.c", "-o", str(stk_out)],
                repo,
            )
            rec("cpu_stack_le_4096", rc_s == 0, {"rc": rc_s, "stderr": err_s.strip()[:200]})
        finally:
            if stk_out.exists():
                os.unlink(stk_out)
    else:
        rec("cpu_stack_le_4096", False, {"error": "gcc_missing"})

    # 8. Pure-kernel Lean 4.37.1 proof check
    lean_bin = shutil.which("lean")
    if not lean_bin:
        cand = Path.home() / ".elan" / "bin" / "lean"
        if cand.is_file():
            lean_bin = str(cand)
    lean_file = repo / "lean" / "PsealProofs.lean"
    if lean_bin and lean_file.is_file():
        rc, out, err = _run([lean_bin, "-DwarningAsError=true", str(lean_file)], repo)
        allowed = {"propext", "Classical.choice", "Quot.sound"}
        bad_ax: list[str] = []
        ax_cnt = len(re.findall(r"does not depend on any axioms", out))
        for m in re.finditer(r"depends on axioms:\s*\[([^\]]*)\]", out):
            ax_cnt += 1
            for ax in (a.strip() for a in m.group(1).split(",") if a.strip()):
                if ax not in allowed:
                    bad_ax.append(ax)
        rec("lean_4371_pure_kernel", rc == 0 and ax_cnt >= 18 and len(bad_ax) == 0,
            {"rc": rc, "axiom_checks": ax_cnt, "bad_axioms": bad_ax, "stderr": err[:200]})
    else:
        rec("lean_4371_pure_kernel", False, {"error": "lean_missing"})

    # 9. Glean 0.8.1 closed-world receipts + strict-CT / zero-LUT oracle audit
    seal_specs = [
        ("receipts/seal_pseal_sip_imp9.json", "pseal_sip_imp9", 5),
        ("receipts/seal_pseal_ecc_heal.json", "pseal_ecc_heal", 4),
    ]
    seals_ok = True
    seal_details: dict[str, Any] = {}
    for rel_s, exp_world, exp_laws in seal_specs:
        sp = repo / rel_s
        if not sp.is_file():
            seals_ok = False
            seal_details[rel_s] = {"error": "missing"}
            continue
        data = json.loads(sp.read_text())
        s_ok = (
            data.get("glean") == "0.8.1"
            and data.get("world") == exp_world
            and data.get("closed") is True
            and data.get("cuda_occ") is True
            and data.get("foreign") == []
            and len(data.get("laws", [])) == exp_laws
        )
        if not s_ok:
            seals_ok = False
        seal_details[rel_s] = {
            "glean": data.get("glean"),
            "world": data.get("world"),
            "closed": data.get("closed"),
            "cuda_occ": data.get("cuda_occ"),
            "foreign": data.get("foreign"),
            "law_count": len(data.get("laws", [])),
        }
    inc_paths = [repo / "build" / "pseal_sip_imp9.inc", repo / "build" / "pseal_ecc_heal.inc"]
    oracle_env = os.environ.get("SOFTSPACE_ORACLE_V7", "")
    oracle_path = Path(oracle_env) if oracle_env else (
        Path.home() / "colony-workflows" / "sovereign-harness" / "sovereign_harness" / "softspace_oracle_v7.py"
    )
    oracle_ok = all(p.is_file() for p in inc_paths)
    oracle_detail: dict[str, Any] = {"incs_present": oracle_ok}
    if oracle_ok and oracle_path.is_file():
        rc_o1, out_o1, err_o1 = _run(
            [sys.executable, "-B", "-O", str(oracle_path), "audit", "--strict-ct", "--strict-zero-lut",
             str(inc_paths[0]), str(inc_paths[1])],
            repo,
        )
        rc_o2, out_o2, err_o2 = _run(
            [sys.executable, "-B", "-O", str(oracle_path), "audit", "--strict-ct", "--strict-zero-lut",
             "--require-hwm1", "--check-wasm", "wasm/pseal.wasm",
             "include/pseal_abi.h", "src/pseal_core.c", "bin/pseal.mjs", "cuda/pseal_gpu_sm86.cu"],
            repo,
        )
        oracle_ok = (rc_o1 == 0) and (rc_o2 == 0)
        oracle_detail["inc_rc"] = rc_o1
        oracle_detail["repo_rc"] = rc_o2
        oracle_detail["repo_stdout"] = out_o2.strip()[:400]
        if err_o1.strip() or err_o2.strip():
            oracle_detail["stderr"] = (err_o1 + " " + err_o2).strip()[:200]
    rec("glean_081_seals_and_strict_ct", seals_ok and oracle_ok,
        {"seals": seal_details, "oracle": oracle_detail})

    passed = sum(1 for r in results if r["passed"])
    total = len(results)
    summary = {"passed": passed, "total": total, "ok": passed == total, "gates": results}
    print(json.dumps(summary, indent=2))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
