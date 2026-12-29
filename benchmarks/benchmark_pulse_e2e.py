#!/usr/bin/env python3
"""
You Secure Pulse: Teste End-to-End em Linux 6.8
1) Atribuicao de Culpa em Ring 0 via eBPF (pulse_radar.bpf.o) com 3 tenants:
   - ys_victim.slice (API critica)
   - ys_innocent.slice (vizinho inocente com carga leve -> 0% throttling colateral)
   - ys_noisy.slice (vizinho barulhento -> identificado como Top-1 e contido)
   Politica: Conservador Top-1 Escalonado.
2) Recuperacao Elastica Work-Conserving:
   Mede em quantos milissegundos o vizinho barulhento recupera ~100% da CPU
   assim que a vitima fica ociosa.
"""

import json
import math
import os
import shutil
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
INNOCENT_CG = CGROUP_ROOT / "ys_innocent.slice"
NOISY_CG = CGROUP_ROOT / "ys_noisy.slice"
BPF_PIN_DIR = Path("/sys/fs/bpf/ys_pulse")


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
    for cg in (VICTIM_CG, INNOCENT_CG, NOISY_CG):
        cg.mkdir(exist_ok=True)
        clear_throttle(cg)


def cg_id(cg: Path) -> int:
    return os.stat(cg).st_ino


def attach_pid(cg: Path, pid: int):
    (cg / "cgroup.procs").write_text(str(pid))


def root_dev_maj_min() -> str:
    st = os.stat("/")
    return f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"


def set_throttle(cg: Path, cpu_quota_pct: int = 15, period_us: int = 10000, weight: int = 10, io_mb_s: int = 8):
    quota = max(1000, int(period_us * (cpu_quota_pct / 100.0)))
    (cg / "cpu.max").write_text(f"{quota} {period_us}")
    (cg / "cpu.weight").write_text(str(weight))
    if (cg / "io.max").exists():
        bps = io_mb_s * 1024 * 1024
        try:
            (cg / "io.max").write_text(f"{root_dev_maj_min()} rbps={bps} wbps={bps}")
        except OSError:
            pass


def clear_throttle(cg: Path, safe_io_mb_s: int = 30):
    if (cg / "cpu.max").exists():
        (cg / "cpu.max").write_text("max 100000")
    if (cg / "cpu.weight").exists():
        (cg / "cpu.weight").write_text("100")
    if (cg / "io.max").exists():
        bps = safe_io_mb_s * 1024 * 1024
        try:
            (cg / "io.max").write_text(f"{root_dev_maj_min()} rbps={bps} wbps={bps}")
        except OSError:
            pass


def read_psi_total_us(resource: str, cg: Path) -> int:
    path = cg / f"{resource}.pressure"
    if not path.exists():
        return 0
    for line in path.read_text().splitlines():
        if line.startswith("some "):
            for tok in line.split():
                if tok.startswith("total="):
                    return int(tok.split("=", 1)[1])
    return 0


def load_ebpf_radar(obj_path: str):
    if BPF_PIN_DIR.exists():
        shutil.rmtree(BPF_PIN_DIR, ignore_errors=True)
    BPF_PIN_DIR.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["bpftool", "prog", "loadall", obj_path, str(BPF_PIN_DIR), "autoattach"],
        check=True,
    )


def unload_ebpf_radar():
    if BPF_PIN_DIR.exists():
        shutil.rmtree(BPF_PIN_DIR, ignore_errors=True)


def dump_bpf_u64_map(map_name: str) -> dict[int, int]:
    """Lê um mapa BPF u64->u64 diretamente via bpftool map dump -j."""
    out = subprocess.check_output(
        ["bpftool", "map", "dump", "name", map_name, "-j"],
        text=True,
    )
    entries = json.loads(out)
    res = {}
    for e in entries:
        if "formatted" in e and isinstance(e["formatted"], dict):
            k = int(e["formatted"]["key"])
            v = int(e["formatted"]["value"])
        else:
            k = int.from_bytes(bytes(int(x, 16) for x in e["key"]), "little")
            v = int.from_bytes(bytes(int(x, 16) for x in e["value"]), "little")
        res[k] = v
    return res


def percentile(vals: list[float], p: float) -> float:
    s = sorted(vals)
    if not s:
        return 0.0
    k = (len(s) - 1) * (p / 100.0)
    f, c = math.floor(k), math.ceil(k)
    return s[int(k)] if f == c else s[f] * (c - k) + s[c] * (k - f)


def run_e2e(obj_path: str, port: int = 18091):
    ensure_cgroups()
    load_ebpf_radar(obj_path)

    victim_id = cg_id(VICTIM_CG)
    innocent_id = cg_id(INNOCENT_CG)
    noisy_id = cg_id(NOISY_CG)
    id_to_cg = {
        innocent_id: ("ys_innocent.slice", INNOCENT_CG),
        noisy_id: ("ys_noisy.slice", NOISY_CG),
    }

    procs = []
    try:
        # 1. Victim HTTP + WAL server
        server_code = (
            f"import http.server, json, socketserver, time\n"
            f"class H(http.server.BaseHTTPRequestHandler):\n"
            f"    def log_message(self, *a): return\n"
            f"    def do_GET(self):\n"
            f"        acc = sum((i*i)%97 for i in range(2500))\n"
            f"        with open('/tmp/ys_pulse_wal.log', 'ab') as fh:\n"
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
        v_proc = subprocess.Popen([sys.executable, "-c", server_code])
        procs.append(v_proc)
        time.sleep(0.35)
        attach_pid(VICTIM_CG, v_proc.pid)

        # 2. Innocent sibling tenant (~5% light periodic work)
        innocent_code = (
            "import time\n"
            "while True:\n"
            "    s = sum(i*i for i in range(1500))\n"
            "    time.sleep(0.03)\n"
        )
        i_proc = subprocess.Popen([sys.executable, "-c", innocent_code])
        procs.append(i_proc)
        attach_pid(INNOCENT_CG, i_proc.pid)

        # 3. Noisy neighbor (4 CPU burners + 1 throughput meter + 1 gentle fsync worker)
        noisy_ops_log = Path("/tmp/ys_noisy_ops.jsonl")
        if noisy_ops_log.exists():
            noisy_ops_log.unlink()
        meter_code = (
            "import json, time\n"
            "f = open('/tmp/ys_noisy_ops.jsonl', 'w', buffering=1)\n"
            "while True:\n"
            "    t0 = time.perf_counter()\n"
            "    ops = 0\n"
            "    x = 1\n"
            "    while time.perf_counter() - t0 < 0.1:\n"
            "        for _ in range(2000):\n"
            "            x = (x * 1664525 + 1013904223) & 0xFFFFFFFF\n"
            "        ops += 2000\n"
            "    f.write(json.dumps({'t': time.perf_counter(), 'ops_per_100ms': ops}) + '\\n')\n"
        )
        m_proc = subprocess.Popen([sys.executable, "-c", meter_code])
        procs.append(m_proc)
        attach_pid(NOISY_CG, m_proc.pid)

        for _ in range(3):
            cp = subprocess.Popen(
                [sys.executable, "-c", "x=1\nwhile True:\n x=(x*1664525+1013904223)&0xFFFFFFFF\n"]
            )
            procs.append(cp)
            attach_pid(NOISY_CG, cp.pid)

        io_code = (
            "import os, time\n"
            "buf = os.urandom(1024 * 1024)\n"
            "while True:\n"
            "    with open('/tmp/ys_pulse_noisy.bin', 'wb') as f:\n"
            "        f.write(buf); f.flush(); os.fsync(f.fileno())\n"
            "    time.sleep(0.02)\n"
        )
        io_proc = subprocess.Popen([sys.executable, "-c", io_code])
        procs.append(io_proc)
        attach_pid(NOISY_CG, io_proc.pid)

        time.sleep(0.3)

        # Controlador You Secure Pulse: Top-1 Escalonado + Dual-Threshold + Dwell (K=6)
        stop_evt = threading.Event()
        throttled_cgs: list[int] = []
        attribution_events = []
        release_timestamp = {"t": None}
        clean_streak = {"k": 0}
        lookup_latencies_us = []

        def pulse_loop():
            prev_psi_cpu = read_psi_total_us("cpu", VICTIM_CG)
            prev_psi_io = read_psi_total_us("io", VICTIM_CG)
            prev_cpu_map = dump_bpf_u64_map("cg_cpu_ns")
            prev_t = time.perf_counter()

            while not stop_evt.is_set():
                time.sleep(0.05)
                now = time.perf_counter()
                dt_us = max(1.0, (now - prev_t) * 1_000_000.0)
                cur_psi_cpu = read_psi_total_us("cpu", VICTIM_CG)
                cur_psi_io = read_psi_total_us("io", VICTIM_CG)
                stall_pct = max(
                    ((cur_psi_cpu - prev_psi_cpu) / dt_us) * 100.0,
                    ((cur_psi_io - prev_psi_io) / dt_us) * 100.0,
                )

                t_map0 = time.perf_counter()
                cur_cpu_map = dump_bpf_u64_map("cg_cpu_ns")
                lookup_latencies_us.append((time.perf_counter() - t_map0) * 1_000_000.0)

                if stall_pct > 5.0:
                    clean_streak["k"] = 0
                    # Top-1 escalonado com piso minimo de culpabilidade (>= 15% da janela = 7.5 ms CPU ou >= 512 KB I/O)
                    min_culprit_ns = int(dt_us * 1000.0 * 0.15)
                    candidates = []
                    for cid in id_to_cg:
                        if cid not in throttled_cgs:
                            delta_ns = cur_cpu_map.get(cid, 0) - prev_cpu_map.get(cid, 0)
                            if delta_ns >= min_culprit_ns:
                                candidates.append((delta_ns, cid))
                    candidates.sort(reverse=True)
                    if candidates:
                        top_delta, top_cid = candidates[0]
                        name, path = id_to_cg[top_cid]
                        set_throttle(path, cpu_quota_pct=15, period_us=10000, weight=10, io_mb_s=8)
                        throttled_cgs.append(top_cid)
                        attribution_events.append(
                            {
                                "t": now,
                                "action": "throttle_top1",
                                "culprit": name,
                                "culprit_cgroup_id": top_cid,
                                "culprit_cpu_ms_window": round(top_delta / 1e6, 2),
                                "victim_stall_pct": round(stall_pct, 2),
                            }
                        )
                elif throttled_cgs and stall_pct <= 1.0:
                    clean_streak["k"] += 1
                    if clean_streak["k"] >= 6:
                        for cid in list(throttled_cgs):
                            name, path = id_to_cg[cid]
                            clear_throttle(path)
                            attribution_events.append(
                                {
                                    "t": now,
                                    "action": "release_work_conserving",
                                    "tenant": name,
                                }
                            )
                        throttled_cgs.clear()
                        clean_streak["k"] = 0
                        release_timestamp["t"] = now
                elif throttled_cgs:
                    clean_streak["k"] = 0

                prev_psi_cpu, prev_psi_io, prev_cpu_map, prev_t = (
                    cur_psi_cpu,
                    cur_psi_io,
                    cur_cpu_map,
                    now,
                )

        t_ctrl = threading.Thread(target=pulse_loop, daemon=True)
        t_ctrl.start()

        # Phase 1: Victim active (600 requests under noisy + innocent co-location)
        url = f"http://127.0.0.1:{port}/"
        for _ in range(15):
            with urllib.request.urlopen(url, timeout=5) as r:
                r.read()

        lats_ms = []
        for _ in range(600):
            t0 = time.perf_counter()
            with urllib.request.urlopen(url, timeout=10) as r:
                r.read()
            lats_ms.append((time.perf_counter() - t0) * 1000.0)

        # Phase 2: Victim goes IDLE -> measure work-conserving elastic recovery!
        t_victim_idle = time.perf_counter()
        time.sleep(1.5)

        stop_evt.set()
        t_ctrl.join(timeout=1.0)

        # Dump final Ring-0 eBPF accounting maps
        final_cpu_map = dump_bpf_u64_map("cg_cpu_ns")
        final_io_bytes = dump_bpf_u64_map("cg_io_bytes")
        final_io_lat = dump_bpf_u64_map("cg_io_lat_ns")

        # Analyze noisy neighbor throughput before vs after release
        ops_samples = [json.loads(line) for line in noisy_ops_log.read_text().splitlines() if line.strip()]
        throttled_ops = [
            s["ops_per_100ms"]
            for s in ops_samples
            if s["t"] < t_victim_idle and len(attribution_events) > 0 and s["t"] > attribution_events[0]["t"] + 0.1
        ]
        recovered_ops = [
            s["ops_per_100ms"]
            for s in ops_samples
            if release_timestamp["t"] and s["t"] > release_timestamp["t"] + 0.15
        ]
        recovery_ms = (
            round((release_timestamp["t"] - t_victim_idle) * 1000.0, 1)
            if release_timestamp["t"]
            else None
        )

        innocent_throttled = any(
            ev.get("culprit") == "ys_innocent.slice" for ev in attribution_events
        )
        noisy_throttled = any(
            ev.get("culprit") == "ys_noisy.slice" for ev in attribution_events
        )

        summary = {
            "ebpf_radar_loaded": True,
            "policy": "Top-1 Escalating (Option A)",
            "tenants": {
                "ys_victim.slice": {
                    "cgroup_id": victim_id,
                    "ebpf_cpu_ms": round(final_cpu_map.get(victim_id, 0) / 1e6, 2),
                    "ebpf_io_kb": round(final_io_bytes.get(victim_id, 0) / 1024.0, 1),
                },
                "ys_innocent.slice": {
                    "cgroup_id": innocent_id,
                    "ebpf_cpu_ms": round(final_cpu_map.get(innocent_id, 0) / 1e6, 2),
                    "ebpf_io_kb": round(final_io_bytes.get(innocent_id, 0) / 1024.0, 1),
                    "collateral_throttled": innocent_throttled,
                },
                "ys_noisy.slice": {
                    "cgroup_id": noisy_id,
                    "ebpf_cpu_ms": round(final_cpu_map.get(noisy_id, 0) / 1e6, 2),
                    "ebpf_io_kb": round(final_io_bytes.get(noisy_id, 0) / 1024.0, 1),
                    "ebpf_io_lat_ms": round(final_io_lat.get(noisy_id, 0) / 1e6, 2),
                    "correctly_identified_top1": noisy_throttled,
                },
            },
            "victim_latency_3tenant": {
                "requests": len(lats_ms),
                "p50_ms": round(percentile(lats_ms, 50), 3),
                "p95_ms": round(percentile(lats_ms, 95), 3),
                "p99_ms": round(percentile(lats_ms, 99), 3),
                "max_ms": round(max(lats_ms), 3),
            },
            "work_conserving_recovery": {
                "release_latency_after_victim_idle_ms": recovery_ms,
                "noisy_mean_ops_while_throttled": round(statistics.mean(throttled_ops), 1) if throttled_ops else None,
                "noisy_mean_ops_after_recovery": round(statistics.mean(recovered_ops), 1) if recovered_ops else None,
                "throughput_recovery_factor_x": (
                    round(statistics.mean(recovered_ops) / max(1.0, statistics.mean(throttled_ops)), 2)
                    if (throttled_ops and recovered_ops)
                    else None
                ),
            },
            "attribution_events": attribution_events,
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    finally:
        for p in procs:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
        for cg in (VICTIM_CG, INNOCENT_CG, NOISY_CG):
            clear_throttle(cg)
        unload_ebpf_radar()
        for tmp in ("/tmp/ys_pulse_wal.log", "/tmp/ys_pulse_noisy.bin", "/tmp/ys_noisy_ops.jsonl"):
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass


if __name__ == "__main__":
    run_e2e(sys.argv[1] if len(sys.argv) > 1 else "/root/pulse_radar.bpf.o")
