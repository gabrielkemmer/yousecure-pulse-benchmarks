#!/usr/bin/env python3
"""
Benchmark de Isolamento Deterministico de Latencia de Cauda (p99)
sob Contencao de Noisy Neighbor em Linux 6.8 (cgroups v2 + PSI total delta).

Modos disponiveis:
  - baseline: vitima rodando sozinha (referencia ideal)
  - noisy_unprotected: vitima + vizinho barulhento (CPU + I/O suave) sem isolamento
  - noisy_single_threshold: controlador sem histerese (>5% freia, <=5% solta -> chattering)
  - noisy_closed_loop: controlador com banda de histerese de duplo limiar (>5% freia, <1% solta)

Seguro para hosts compartilhados: I/O limitado a blocos de 2 MB com teto suave.
"""

import argparse
import json
import math
import os
import signal
import statistics
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

CGROUP_ROOT = Path("/sys/fs/cgroup")
VICTIM_CG = CGROUP_ROOT / "ys_victim.slice"
NOISY_CG = CGROUP_ROOT / "ys_noisy.slice"


def ensure_cgroups_v2():
    if not (CGROUP_ROOT / "cgroup.controllers").exists():
        raise RuntimeError("cgroups v2 nao encontrado em /sys/fs/cgroup")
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


def attach_pid_to_cgroup(cg: Path, pid: int):
    (cg / "cgroup.procs").write_text(str(pid))


def read_psi_total_us(resource: str, cg: Path) -> int:
    """Le o contador cumulativo total= (em microssegundos) da linha 'some' do PSI."""
    path = cg / f"{resource}.pressure"
    if not path.exists():
        return 0
    for line in path.read_text().splitlines():
        if line.startswith("some "):
            for token in line.split():
                if token.startswith("total="):
                    return int(token.split("=", 1)[1])
    return 0


def root_dev_maj_min() -> str:
    st = os.stat("/")
    return f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"


def set_noisy_throttle(
    cpu_quota_pct: int,
    io_mb_s: int | None = None,
    period_us: int = 100000,
    noisy_weight: int | None = None,
):
    quota = max(1000, int(period_us * (cpu_quota_pct / 100.0)))
    cpu_max = NOISY_CG / "cpu.max"
    if cpu_max.exists():
        try:
            cpu_max.write_text(f"{quota} {period_us}")
        except OSError:
            pass
    if noisy_weight is not None and (NOISY_CG / "cpu.weight").exists():
        try:
            (NOISY_CG / "cpu.weight").write_text(str(noisy_weight))
        except OSError:
            pass
    if io_mb_s is not None and (NOISY_CG / "io.max").exists():
        bps = io_mb_s * 1024 * 1024
        try:
            (NOISY_CG / "io.max").write_text(
                f"{root_dev_maj_min()} rbps={bps} wbps={bps}"
            )
        except OSError:
            pass


def clear_noisy_throttle(safe_io_cap_mb_s: int = 30):
    cpu_max = NOISY_CG / "cpu.max"
    if cpu_max.exists():
        try:
            cpu_max.write_text("max 100000")
        except OSError:
            pass
    if (NOISY_CG / "cpu.weight").exists():
        try:
            (NOISY_CG / "cpu.weight").write_text("100")
        except OSError:
            pass
    io_max = NOISY_CG / "io.max"
    if io_max.exists():
        bps = safe_io_cap_mb_s * 1024 * 1024
        try:
            io_max.write_text(f"{root_dev_maj_min()} rbps={bps} wbps={bps}")
        except OSError:
            pass


def start_noisy_neighbor() -> list[subprocess.Popen]:
    """Inicia processos independentes (sem GIL) saturando CPU + I/O suave dentro do cgroup noisy."""
    procs = []
    n_cpu = max(2, (os.cpu_count() or 2) * 2)
    cpu_code = (
        "x = 1\n"
        "while True:\n"
        "    x = (x * 1664525 + 1013904223) & 0xFFFFFFFF\n"
    )
    for _ in range(n_cpu):
        procs.append(
            subprocess.Popen(
                [sys.executable, "-c", cpu_code],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
    io_code = (
        "import os, time\n"
        "buf = os.urandom(1024 * 1024)\n"
        "p = '/tmp/ys_noisy_blob.bin'\n"
        "while True:\n"
        "    with open(p, 'wb') as f:\n"
        "        f.write(buf)\n"
        "        f.flush()\n"
        "        os.fsync(f.fileno())\n"
        "    time.sleep(0.015)\n"
    )
    procs.append(
        subprocess.Popen(
            [sys.executable, "-c", io_code],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    )
    return procs


def psi_controller(
    stop_evt: threading.Event,
    state: dict,
    upper_pct: float,
    lower_pct: float,
    interval_s: float = 0.05,
    min_clean_windows: int = 1,
    period_us: int = 100000,
    noisy_weight: int | None = None,
):
    """
    Controlador em malha fechada usando delta de PSI total em microssegundos a cada 50 ms.
    - Single-threshold: upper_pct == lower_pct, min_clean_windows == 1 (chattering)
    - Dual-threshold + temporal dwell hysteresis: upper_pct > lower_pct e exige
      min_clean_windows janelas consecutivas abaixo de lower_pct antes de soltar o freio.
    """
    throttled = False
    clean_streak = 0
    transitions = 0
    trace = []

    prev_cpu = read_psi_total_us("cpu", VICTIM_CG)
    prev_io = read_psi_total_us("io", VICTIM_CG)
    prev_t = time.perf_counter()
    t0_all = prev_t

    while not stop_evt.is_set():
        time.sleep(interval_s)
        now = time.perf_counter()
        dt_us = max(1.0, (now - prev_t) * 1_000_000.0)
        cur_cpu = read_psi_total_us("cpu", VICTIM_CG)
        cur_io = read_psi_total_us("io", VICTIM_CG)

        cpu_pct = ((cur_cpu - prev_cpu) / dt_us) * 100.0
        io_pct = ((cur_io - prev_io) / dt_us) * 100.0
        stall_pct = max(cpu_pct, io_pct)

        if not throttled and stall_pct > upper_pct:
            set_noisy_throttle(
                cpu_quota_pct=15,
                io_mb_s=8,
                period_us=period_us,
                noisy_weight=noisy_weight,
            )
            throttled = True
            clean_streak = 0
            transitions += 1
        elif throttled:
            if stall_pct <= lower_pct:
                clean_streak += 1
                if clean_streak >= min_clean_windows:
                    clear_noisy_throttle(safe_io_cap_mb_s=30)
                    throttled = False
                    clean_streak = 0
                    transitions += 1
            else:
                clean_streak = 0

        if len(trace) < 120:
            trace.append(
                {
                    "t_ms": round((now - t0_all) * 1000.0, 1),
                    "stall_pct": round(stall_pct, 2),
                    "throttled": 1 if throttled else 0,
                }
            )

        prev_cpu, prev_io, prev_t = cur_cpu, cur_io, now

    state["controller_transitions"] = transitions
    state["trace"] = trace


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def run_benchmark(mode: str, requests_count: int, port: int):
    use_cgroups = os.geteuid() == 0 and (CGROUP_ROOT / "cgroup.controllers").exists()
    if use_cgroups:
        ensure_cgroups_v2()
        clear_noisy_throttle(safe_io_cap_mb_s=30)

    server_code = (
        f"import http.server, json, socketserver, time\n"
        f"class H(http.server.BaseHTTPRequestHandler):\n"
        f"    def log_message(self, *a): return\n"
        f"    def do_GET(self):\n"
        f"        acc = sum((i*i)%97 for i in range(2500))\n"
        f"        with open('/tmp/ys_victim_wal.log', 'ab') as fh:\n"
        f"            fh.write((str(time.time_ns()) + ':' + str(acc) + '\\n').encode())\n"
        f"            fh.flush()\n"
        f"        b = (json.dumps({{'ok': True, 'acc': acc}}) + '\\n').encode()\n"
        f"        self.send_response(200)\n"
        f"        self.send_header('Content-Length', str(len(b)))\n"
        f"        self.end_headers()\n"
        f"        self.wfile.write(b)\n"
        f"socketserver.TCPServer.allow_reuse_address = True\n"
        f"with socketserver.TCPServer(('127.0.0.1', {port}), H) as httpd:\n"
        f"    httpd.serve_forever()\n"
    )
    victim_proc = subprocess.Popen([sys.executable, "-c", server_code])
    noisy_procs: list[subprocess.Popen] = []
    stop_evt = threading.Event()
    ctrl_state = {"controller_transitions": 0, "trace": []}
    ctrl_thread = None

    try:
        time.sleep(0.4)
        if use_cgroups:
            attach_pid_to_cgroup(VICTIM_CG, victim_proc.pid)
            (VICTIM_CG / "cpu.weight").write_text("100")

        if mode in (
            "noisy_unprotected",
            "noisy_single_threshold",
            "noisy_closed_loop",
            "noisy_fine_period",
        ):
            noisy_procs = start_noisy_neighbor()
            if use_cgroups:
                for np in noisy_procs:
                    attach_pid_to_cgroup(NOISY_CG, np.pid)
                (NOISY_CG / "cpu.weight").write_text("100")
            time.sleep(0.3)

        if mode == "noisy_single_threshold" and use_cgroups:
            ctrl_thread = threading.Thread(
                target=psi_controller,
                args=(stop_evt, ctrl_state, 5.0, 5.0, 0.05),
                daemon=True,
            )
            ctrl_thread.start()
        elif mode == "noisy_closed_loop" and use_cgroups:
            ctrl_thread = threading.Thread(
                target=psi_controller,
                args=(stop_evt, ctrl_state, 5.0, 1.0, 0.05, 6, 100000, None),
                daemon=True,
            )
            ctrl_thread.start()
        elif mode == "noisy_fine_period" and use_cgroups:
            ctrl_thread = threading.Thread(
                target=psi_controller,
                args=(stop_evt, ctrl_state, 5.0, 1.0, 0.05, 6, 10000, 10),
                daemon=True,
            )
            ctrl_thread.start()

        url = f"http://127.0.0.1:{port}/"
        for _ in range(15):
            with urllib.request.urlopen(url, timeout=5) as r:
                r.read()

        cpu_psi_start = read_psi_total_us("cpu", VICTIM_CG) if use_cgroups else 0
        io_psi_start = read_psi_total_us("io", VICTIM_CG) if use_cgroups else 0

        latencies_ms = []
        t_start_all = time.perf_counter()
        for _ in range(requests_count):
            t0 = time.perf_counter()
            with urllib.request.urlopen(url, timeout=10) as r:
                r.read()
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        elapsed_s = time.perf_counter() - t_start_all

        cpu_psi_delta_ms = (
            round((read_psi_total_us("cpu", VICTIM_CG) - cpu_psi_start) / 1000.0, 2)
            if use_cgroups
            else 0.0
        )
        io_psi_delta_ms = (
            round((read_psi_total_us("io", VICTIM_CG) - io_psi_start) / 1000.0, 2)
            if use_cgroups
            else 0.0
        )

        stop_evt.set()
        if ctrl_thread:
            ctrl_thread.join(timeout=1.0)

        latencies_ms.sort()
        result = {
            "mode": mode,
            "requests": requests_count,
            "elapsed_s": round(elapsed_s, 3),
            "throughput_rps": round(requests_count / elapsed_s, 2),
            "mean_ms": round(statistics.mean(latencies_ms), 3),
            "p50_ms": round(percentile(latencies_ms, 50), 3),
            "p95_ms": round(percentile(latencies_ms, 95), 3),
            "p99_ms": round(percentile(latencies_ms, 99), 3),
            "p99_9_ms": round(percentile(latencies_ms, 99.9), 3),
            "max_ms": round(latencies_ms[-1], 3),
            "victim_cpu_stall_ms": cpu_psi_delta_ms,
            "victim_io_stall_ms": io_psi_delta_ms,
            "controller_transitions": ctrl_state["controller_transitions"],
            "trace_samples": len(ctrl_state["trace"]),
            "trace": ctrl_state["trace"],
        }
        print(json.dumps(result, indent=2, ensure_ascii=False))
    finally:
        stop_evt.set()
        if ctrl_thread and ctrl_thread.is_alive():
            ctrl_thread.join(timeout=1.0)
        for p in [*noisy_procs, victim_proc]:
            if p and p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
        if use_cgroups:
            clear_noisy_throttle(safe_io_cap_mb_s=30)
        for tmp in ("/tmp/ys_victim_wal.log", "/tmp/ys_noisy_blob.bin"):
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass


def main():
    parser = argparse.ArgumentParser(description="Benchmark Noisy Neighbor p99 (Paper A)")
    parser.add_argument(
        "--mode",
        choices=[
            "baseline",
            "noisy_unprotected",
            "noisy_single_threshold",
            "noisy_closed_loop",
            "noisy_fine_period",
        ],
        required=True,
    )
    parser.add_argument("--requests", type=int, default=300)
    parser.add_argument("--port", type=int, default=18089)
    args = parser.parse_args()
    run_benchmark(args.mode, args.requests, args.port)


if __name__ == "__main__":
    main()
