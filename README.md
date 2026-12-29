# You Secure Pulse: Reproducible Linux 6.8 Tail-Latency (p99) & eBPF Benchmarks

[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.25753675-blue.svg)](https://doi.org/10.5281/zenodo.25753675)
[![Linux](https://img.shields.io/badge/Linux-6.8%2B%20CO--RE%20eBPF-black.svg)](https://docs.kernel.org/accounting/psi.html)
[![ORCID](https://img.shields.io/badge/ORCID-0009--0005--1701--2985-green.svg)](https://orcid.org/0009-0005-1701-2985)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20GPL--2.0-lightgrey.svg)](LICENSE)

Official reproducible benchmark suite and Ring-0 CO-RE eBPF attribution radar accompanying the research paper:

> **You Secure Pulse: Mitigating Noisy-Neighbor Tail-Latency Amplification on Production Linux 6.8 KVM Hosts Without Static Over-Provisioning**  
> Gabriel Kemmer (Host You Secure Cloud Engineering, Sao Paulo, Brazil)  
> **DOI:** https://doi.org/10.5281/zenodo.25753675  
> **Full Paper PDF (v1.1, 8 pages):** https://yousecure.io/static/papers/YouSecure_Pulse_Deterministic_Tail_Latency_KVM_2026.pdf

---

## Overview

Multi-tenant KVM clouds face a classic trade-off: letting VMs burst freely exposes latency-critical workloads to severe `p99` tail-latency amplification (*noisy neighbors*), while static `cgroups v2` caps waste idle capacity.

**You Secure Pulse** implements a closed-loop, **work-conserving** isolation architecture on unmodified Linux 6.8 kernels (no kernel patches, no Linux 6.12+ `sched_ext` required):
1. **50 ms PSI Delta Sensor:** Samples cumulative microsecond stall counters (`total=`) in `cpu.pressure` and `io.pressure` instead of slow 10-second `avg10` averages.
2. **Ring-0 CO-RE eBPF Blame Attribution (`bpf/pulse_radar.bpf.c`):** Attaches to `tp/sched/sched_switch`, `tp/block/block_rq_issue` (with `monitored_devs` device filtering), and `tp/block/block_rq_complete` using bounded $O(1)$ BPF hash maps indexed by `cgroup_id`.
3. **Dual-Threshold + Temporal Dwell Hysteresis Controller:** Engages throttling at `> 5%` stall and releases only after `K = 6` consecutive clean 50 ms windows (`<= 1%`), eliminating single-threshold chattering.
4. **Fine-Grained Actuation (`cgroups v2`):** Uses a **10 ms CFS quota period** (`1500 10000`), dynamic `cpu.weight` demotion (`100 -> 10`), whole-disk parent `io.max` resolution (`/sys/dev/block/<maj>:<min>/../dev`), and a conservative **Top-1 escalating policy** with a **15% Minimum Contender Floor**.

---

## Summary of Empirical Results (Ubuntu 24.04, Linux 6.8)

### 1. CPU + WAL Contention (1,000 HTTP + WAL Requests, Linux 6.8.0-136-generic)

| Isolation Regime | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Victim CPU Stall (ms) | Controller Transitions |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Baseline (no neighbor) | 1.553 | 1.889 | **2.192** | 2.571 | **6.38** | 0 |
| Noisy Neighbor (unprotected) | 1.521 | 2.946 | **3.535** | 5.245 | **419.60** | 0 |
| Single-Threshold (`>5%` / `<=5%`, 100 ms) | 1.065 | 2.457 | 3.209 | 4.861 | 131.26 | **14 (chattering)** |
| Dual-Threshold + Dwell (100 ms period) | 1.246 | 2.199 | 3.035 | 4.168 | 115.85 | **1** |
| **You Secure Pulse (10 ms period + weight)** | **1.088** | **2.017** | **2.479** | **3.287** | **61.70 (-85.3%)** | **1 (-92.9%)** |

### 2. Dedicated Storage WAL `fsync()` Isolation (200 x 4 KB Commits)

| Storage Regime | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | :---: | :---: | :---: | :---: |
| Baseline (no noisy writer) | 1.733 | 2.100 | **2.384** | 3.072 |
| Noisy Neighbor (2x 2 MB `fsync()`, unprotected) | 6.312 | 15.578 | **17.117** (7.18x) | 19.256 |
| **You Secure Pulse (whole-disk `io.max` via PSI)** | **1.837** | **2.301** | **2.505 (-85.4%)** | **4.167 (-78.4%)** |

### 3. Multi-Tenant Attribution, Work-Conserving Recovery & Bare-Metal Scale
* **3-Tenant Ring-0 eBPF Attribution:** **0% collateral throttling** on innocent sibling slice (`ys_innocent.slice`), **9.78x** elastic throughput recovery within **415.3 ms** once victim goes idle.
* **Bare-Metal Hypervisor Validation (72 vCPUs, 251 GiB RAM, 22 co-located VMs, Linux 6.8.0-155-generic):** 386.1 ms median hold duration, zero cascade events, **8.7 MB RAM** and **0.25% host CPU** daemon footprint.

---

## Repository Structure

```text
yousecure-pulse-benchmarks/
├── bpf/
│   └── pulse_radar.bpf.c              # CO-RE Ring-0 eBPF attribution radar (GPL-2.0)
├── benchmarks/
│   ├── benchmark_noisy_neighbor.py    # 5-regime CPU + WAL & hysteresis benchmark
│   ├── benchmark_nvme_io.py           # Dedicated WAL fsync() whole-disk io.max test
│   └── benchmark_pulse_e2e.py         # 3-tenant Ring-0 attribution & elastic recovery
├── results/
│   ├── results_linux68.json           # Raw measured JSON traces (CPU + hysteresis)
│   ├── results_nvme_io.json           # Raw measured JSON (WAL fsync storage)
│   └── results_pulse_e2e.json         # Raw measured JSON (3-tenant eBPF + recovery)
├── CITATION.cff                       # Citation metadata (Zenodo DOI)
├── references.bib                     # BibTeX references
└── LICENSE                            # Dual MIT (scripts) / GPL-2.0 (BPF)
```

---

## Quick Start (Reproducing on Linux 6.8+)

Requires root privileges on a Linux 5.15+ / 6.8+ host or VM with `cgroups v2`, PSI, `clang`, and `bpftool`.

```bash
# 1. Generate vmlinux.h from running kernel BTF and compile CO-RE eBPF radar
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Ibpf -c bpf/pulse_radar.bpf.c -o bpf/pulse_radar.bpf.o
llvm-strip -g bpf/pulse_radar.bpf.o

# 2. Run the 5-regime hysteresis and 10 ms CFS period benchmark
sudo python3 benchmarks/benchmark_noisy_neighbor.py --mode baseline --requests 1000
sudo python3 benchmarks/benchmark_noisy_neighbor.py --mode noisy_unprotected --requests 1000
sudo python3 benchmarks/benchmark_noisy_neighbor.py --mode noisy_single_threshold --requests 1000
sudo python3 benchmarks/benchmark_noisy_neighbor.py --mode noisy_closed_loop --requests 1000
sudo python3 benchmarks/benchmark_noisy_neighbor.py --mode noisy_fine_period --requests 1000

# 3. Run the dedicated WAL fsync() whole-disk io.max benchmark
sudo python3 benchmarks/benchmark_nvme_io.py

# 4. Run the 3-tenant Ring-0 eBPF attribution and work-conserving recovery test
sudo python3 benchmarks/benchmark_pulse_e2e.py bpf/pulse_radar.bpf.o
```

---

## Citation

```bibtex
@misc{kemmer2026pulse,
  author    = {Kemmer, Gabriel},
  title     = {You Secure Pulse: Mitigating Noisy-Neighbor Tail-Latency Amplification on Production Linux 6.8 KVM Hosts Without Static Over-Provisioning},
  publisher = {Zenodo},
  year      = {2026},
  version   = {1.1.0},
  doi       = {10.5281/zenodo.25753675},
  url       = {https://doi.org/10.5281/zenodo.25753675}
}
```

## Author & Consulting
**Gabriel Kemmer** (ORCID: [0009-0005-1701-2985](https://orcid.org/0009-0005-1701-2985))  
Principal Linux Kernel, eBPF & Tail-Latency Systems Engineer | [gabrielkemmer.com/en](https://gabrielkemmer.com/en)
