#!/usr/bin/env python3
"""
You Secure Pulse: Benchmark Dedicado de Saturacao de Disco / WAL fsync()
Compara latencia de commit de banco de dados (4 KB write + os.fsync) em 3 modos:
  1. io_baseline: vitima sozinha
  2. io_noisy_unprotected: vitima + vizinho fazendo escrita pesada fsync() sem io.max
  3. io_noisy_pulse: controlador You Secure Pulse aplicando io.max reativo via PSI io.pressure
"""

import json
import math
import os
import signal
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

CGROUP_ROOT = Path("/sys/fs/cgroup")
VICTIM_CG = CGROUP_ROOT / "ys_victim.slice"
NOISY_CG = CGROUP_ROOT / "ys_noisy.slice"


def root_dev_maj_min(target_path: str = "/") -> str:
    """Resolve o dispositivo de bloco pai (whole disk, ex. 252:0) exigido pelo cgroups v2 io.max."""
    st = os.stat(target_path)
    maj, minor = os.major(st.st_dev), os.minor(st.st_dev)
    sys_part = Path(f"/sys/dev/block/{maj}:{minor}")
    parent_dev = sys_part.resolve().parent / "dev"
    if parent_dev.exists():
        return parent_dev.read_text().strip()
    return f"{maj}:0"


def detect_storage_profile(target_path: str = "/") -> dict:
    """
    Identifica automaticamente o dispositivo de bloco pai e classifica o perfil
    de armazenamento (NVMe, SSD Enterprise/SATA, VirtIO ou HDD) via /sys/block,
    selecionando um piso seguro de io.max que protege vizinhos sem causar timeout
    em aplicacoes web/banco dentro da VM freada.
    """
    maj_min = root_dev_maj_min(target_path)
    sys_blk = Path(f"/sys/dev/block/{maj_min}").resolve()
    dev_name = sys_blk.name

    rot_path = sys_blk / "queue" / "rotational"
    rotational = int(rot_path.read_text().strip()) if rot_path.exists() else 0

    model_path = sys_blk / "device" / "model"
    model = model_path.read_text().strip() if model_path.exists() else "unknown"

    if dev_name.startswith("nvme"):
        profile, safe_mb_s, safe_iops = "NVMe_PCIe", 80, 1500
    elif dev_name.startswith("vd"):
        profile, safe_mb_s, safe_iops = "VirtIO_Cloud", 40, 800
    elif rotational == 0:
        profile, safe_mb_s, safe_iops = "Enterprise_or_SATA_SSD", 50, 1000
    else:
        profile, safe_mb_s, safe_iops = "HDD_Mechanical", 10, 80

    return {
        "target_path": target_path,
        "parent_maj_min": maj_min,
        "device_name": dev_name,
        "rotational": rotational,
        "model": model,
        "profile": profile,
        "safe_floor_mb_s": safe_mb_s,
        "safe_floor_iops": safe_iops,
    }


def ensure_cgroups():
    controllers = (CGROUP_ROOT / "cgroup.controllers").read_text().strip().split()
    enable = [c for c in ("cpu", "io", "memory") if c in controllers]
    if enable:
        try:
            (CGROUP_ROOT / "cgroup.subtree_control").write_text(
                " ".join(f"+{c}" for c in enable)
            )
        except OSError:
            pass
    for cg in (VICTIM_CG, NOISY_CG):
        cg.mkdir(exist_ok=True)
        clear_io_cap(cg)


def set_io_cap(cg: Path, mb_s: int, iops: int | None = None):
    if not (cg / "io.max").exists():
        return
    bps = mb_s * 1024 * 1024
    rule = f"{root_dev_maj_min()} rbps={bps} wbps={bps}"
    if iops is not None:
        rule += f" riops={iops} wiops={iops}"
    try:
        (cg / "io.max").write_text(rule)
    except OSError:
        pass


def clear_io_cap(cg: Path):
    if (cg / "io.max").exists():
        try:
            (cg / "io.max").write_text(f"{root_dev_maj_min()} rbps=max wbps=max riops=max wiops=max")
        except OSError:
            pass
    if (cg / "cpu.max").exists():
        try:
            (cg / "cpu.max").write_text("max 100000")
        except OSError:
            pass


def read_io_psi_total_us(cg: Path) -> int:
    p = cg / "io.pressure"
    if not p.exists():
        return 0
    for line in p.read_text().splitlines():
        if line.startswith("some "):
            for tok in line.split():
                if tok.startswith("total="):
                    return int(tok.split("=", 1)[1])
    return 0


def percentile(vals: list[float], p: float) -> float:
    s = sorted(vals)
    if not s:
        return 0.0
    k = (len(s) - 1) * (p / 100.0)
    f, c = math.floor(k), math.ceil(k)
    return s[int(k)] if f == c else s[f] * (c - k) + s[c] * (k - f)


def run_mode(mode: str, commits: int = 200) -> dict:
    ensure_cgroups()
    noisy_procs = []
    stop_evt = threading.Event()
    ctrl_state = {"transitions": 0, "engaged": False}
    ctrl_thread = None

    # Move processo atual (vitima WAL) para ys_victim.slice
    (VICTIM_CG / "cgroup.procs").write_text(str(os.getpid()))

    try:
        if mode in ("io_noisy_unprotected", "io_noisy_pulse"):
            # 2 escritores concorrentes de blocos de 2 MB com fsync (saturacao de fila de bloco)
            io_code = (
                "import os\n"
                "buf = os.urandom(2 * 1024 * 1024)\n"
                "pid = os.getpid()\n"
                "p = f'/tmp/ys_io_noisy_{pid}.bin'\n"
                "while True:\n"
                "    with open(p, 'wb') as f:\n"
                "        f.write(buf)\n"
                "        f.flush()\n"
                "        os.fsync(f.fileno())\n"
            )
            for _ in range(2):
                p = subprocess.Popen([sys.executable, "-c", io_code])
                noisy_procs.append(p)
                (NOISY_CG / "cgroup.procs").write_text(str(p.pid))
            time.sleep(0.25)

        if mode == "io_noisy_pulse":
            def io_ctrl():
                throttled = False
                clean = 0
                prev_us = read_io_psi_total_us(VICTIM_CG)
                prev_t = time.perf_counter()
                while not stop_evt.is_set():
                    time.sleep(0.05)
                    now = time.perf_counter()
                    dt_us = max(1.0, (now - prev_t) * 1_000_000.0)
                    cur_us = read_io_psi_total_us(VICTIM_CG)
                    stall_pct = ((cur_us - prev_us) / dt_us) * 100.0
                    if not throttled and stall_pct > 5.0:
                        set_io_cap(NOISY_CG, mb_s=4, iops=40)
                        throttled = True
                        clean = 0
                        ctrl_state["transitions"] += 1
                        ctrl_state["engaged"] = True
                    elif throttled:
                        if stall_pct <= 1.0:
                            clean += 1
                            if clean >= 6:
                                clear_io_cap(NOISY_CG)
                                throttled = False
                                clean = 0
                                ctrl_state["transitions"] += 1
                        else:
                            clean = 0
                    prev_us, prev_t = cur_us, now

            ctrl_thread = threading.Thread(target=io_ctrl, daemon=True)
            ctrl_thread.start()

        # Mede 200 transacoes WAL (4 KB + fsync)
        wal_path = "/tmp/ys_victim_wal_io.bin"
        payload = b"W" * 4096
        psi_start = read_io_psi_total_us(VICTIM_CG)
        lats_ms = []
        with open(wal_path, "wb") as wf:
            # Warmup
            for _ in range(10):
                wf.write(payload)
                wf.flush()
                os.fsync(wf.fileno())
            for _ in range(commits):
                t0 = time.perf_counter()
                wf.write(payload)
                wf.flush()
                os.fsync(wf.fileno())
                lats_ms.append((time.perf_counter() - t0) * 1000.0)

        io_stall_ms = round((read_io_psi_total_us(VICTIM_CG) - psi_start) / 1000.0, 2)
        stop_evt.set()
        if ctrl_thread:
            ctrl_thread.join(timeout=1.0)

        return {
            "mode": mode,
            "commits": commits,
            "mean_ms": round(statistics.mean(lats_ms), 3),
            "p50_ms": round(percentile(lats_ms, 50), 3),
            "p95_ms": round(percentile(lats_ms, 95), 3),
            "p99_ms": round(percentile(lats_ms, 99), 3),
            "max_ms": round(max(lats_ms), 3),
            "victim_io_stall_ms": io_stall_ms,
            "controller_transitions": ctrl_state["transitions"],
        }
    finally:
        stop_evt.set()
        if ctrl_thread and ctrl_thread.is_alive():
            ctrl_thread.join(timeout=1.0)
        for p in noisy_procs:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
        clear_io_cap(NOISY_CG)
        # Devolve processo principal ao cgroup raiz antes de encerrar
        try:
            (CGROUP_ROOT / "cgroup.procs").write_text(str(os.getpid()))
        except OSError:
            pass
        for f in Path("/tmp").glob("ys_io_noisy_*.bin"):
            try:
                f.unlink()
            except OSError:
                pass
        if os.path.exists("/tmp/ys_victim_wal_io.bin"):
            try:
                os.remove("/tmp/ys_victim_wal_io.bin")
            except OSError:
                pass


def main():
    out = {}
    for m in ("io_baseline", "io_noisy_unprotected", "io_noisy_pulse"):
        out[m] = run_mode(m, commits=200)
        time.sleep(0.4)
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
