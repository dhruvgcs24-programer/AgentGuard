# AgentGuard - eBPF Observability Overhead Benchmark (P1-7)

**Date:** 2026-11-29T17:59:58Z  
**Live Kernel eBPF Probing:** Yes (Real BCC hooks)  

| Workload | Baseline (ms) | eBPF Traced (ms) | Overhead (%) |
|---|---|---|---|
| **1,000 File openat / stat** | 1.78 | 2.72 | +52.8% |
| **50 Process Spawns (fork/execve)** | 61.16 | 51.87 | +-15.2% |
| **50 TCP Sockets (connect)** | 1.17 | 1.55 | +32.5% |

## Kernel Architecture Notes
- **Zero-Copy Ring Buffer**: High-throughput BPF ring buffer ensures lockless event submission from kernel to userspace.
- **In-Kernel Process Filtering**: `tracked_pids` hash map ensures non-agent system activity incurs zero serialization or perf buffer submission overhead.
