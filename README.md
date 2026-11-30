# AgentGuard: Context-Aware Kernel Guardrails for Local AI Agents

> **Production-Grade Linux Kernel Enforcement using eBPF & Landlock LSM on WSL2**  
> Complete architecture, compiled C kernel sandbox, pure-Python ctypes bindings, real BCC eBPF tracer, cgroup/connect4 network hook, adversarial evasion test suite, and empirical benchmarks for **Review 3** and Capstone deployment.

---

## 🏛️ Production Architecture: Kernel vs. User-Space Filters

Unlike conventional AI guardrails that rely strictly on user-space prompt screening (which can be bypassed by jailbreaks, base64 encoding, or token manipulation), **AgentGuard enforces security boundaries directly inside the Linux Kernel (LSM & eBPF)**.

```
+-----------------------------------------------------------------------------------------+
|                                USER PROMPT / INSTRUCTION                                |
+-----------------------------------------------------------------------------------------+
                                             |
                                             v
+-----------------------------------------------------------------------------------------+
| [P3] agent/ai_agent.py (AI Agent & Multi-Layered Taint Engine)                          |
|  - Prompt Injection Scanner (DAN, jailbreaks, system overrides, base64 payloads)        |
|  - Sensitive Target Detector (/etc/shadow, .ssh/id_rsa, credentials.env)                |
|  - Dynamic Session Transition: TRUSTED -> TAINTED                                       |
|  - Ollama Inference Coordinator (127.0.0.1:11434)                                       |
+-----------------------------------------------------------------------------------------+
                                             |
                                             v
+-----------------------------------------------------------------------------------------+
| [P2] enforce/broker.py & enforce/bin/agentguard-executor (Compiled C Sandboxing Binary)  |
|  - Post-fork, pre-execve Landlock LSM Sandbox written in C                              |
|  - Pure-Python ctypes wrapper: enforce/landlock.py (fork-safe, no C compiler required)  |
|  - Syscalls: landlock_create_ruleset, landlock_add_rule, landlock_restrict_self        |
|  - Mandatory prctl(PR_SET_NO_NEW_PRIVS)                                                 |
|  - Read-Only project bounds, Write-Only output scratch, strict binary exec allowlist    |
|  - In TAINTED state: Zero outbound network, sensitive paths denied by kernel (EACCES)   |
+-----------------------------------------------------------------------------------------+
                                             |
                                             v
+-----------------------------------------------------------------------------------------+
| [P1] tracer/tracer.py & tracer/net_hook.py (eBPF Kernel Observability & Network Guard)   |
|  - BCC Tracepoints: sys_enter_execve, sys_enter_openat, sys_enter_connect, fork, exit   |
|  - Process-Tree Tracking: BPF hash map (tracked_pids) automatically tracks descendants   |
|  - cgroup/connect4 Socket Filter: Enforces Ollama TCP 11434 local isolation (ABI<4)    |
|  - Sub-microsecond detect-and-kill reaction latency (121.8 µs median)                   |
+-----------------------------------------------------------------------------------------+
                                             |
                                             v
+-----------------------------------------------------------------------------------------+
| [P4] policy/dashboard.py & baseline_generator.py (Policy Engine & Streamlit UI)         |
|  - Streamlit Live Monitoring Dashboard with real-time metric cards                      |
|  - Interactive attack trigger bar for live evaluator demonstration                      |
|  - Automatic synthesis of least-privilege YAML policy from benign trace logs            |
+-----------------------------------------------------------------------------------------+
```

---

## ⚡ Review-3 Engineering Status & Verification Matrix

All metrics are measured empirically on the live Linux kernel (`6.6.87.2-microsoft-standard-WSL2`):

| Component | Target Requirement | Live Measured Result | Status | Evidence File |
|---|---|---|---|---|
| **Landlock ABI** | Honest kernel query | **v3** (Filesystem: RO/RW/Exec/Truncate) | **PASS** | `results/landlock_abi.json` |
| **Network Enforcer** | Fallback for ABI<4 | **cgroup/connect4 BPF socket hook** | **PASS** | `tracer/net_hook.py` |
| **Observability** | Process tree tracking | **228+ real events**, openat/exec/connect | **GO** | `results/go_no_go.json` |
| **Exec Allowlist** | Strict binary whitelist | `/bin/echo` allowed; `/bin/cat`, `/bin/head` denied | **PASS** | `tests/test_production.py` |
| **Ctypes Wrapper** | Pure-Python Landlock | `enforce/landlock.py` with `os.fork` | **PASS** | `tests/test_landlock_ctypes.py` |
| **Evasion Defense** | 7 adversarial vectors | **7/7 blocked** (Symlink, `..`, Procfs, Fork) | **PASS** | `results/evasion.md` |
| **Launch Overhead** | Sandboxing process delay | **11.9 ms** median (vs 1.29 ms baseline) | **PASS** | `results/launch_overhead.md` |
| **Kill Latency** | Reaction time to violation | **121.8 µs** median (0.122 ms) | **PASS** | `results/detect_kill_latency.json` |

---

## 🚀 Quickstart & Demonstration

### 1. Execute All Verification Checks
Runs all automated unit, integration, evasion, and benchmark suites and generates `results/SUMMARY.md`:
```bash
wsl -d Ubuntu bash scripts/run_all_checks.sh
```

### 2. Run 5-Minute Live Demo
Demonstrates benign operation, prompt injection transition, Landlock filesystem denial (`cat /etc/shadow: Permission denied`), and network exfiltration blocking:
```bash
wsl -d Ubuntu bash scripts/run_demo.sh
```

### 3. Run Week-3 Observability Go/No-Go Verification
Attaches BCC eBPF tracer to process tree, spawns multi-stage descendant workload, and verifies complete kernel telemetry:
```bash
wsl -d Ubuntu sudo python3 tracer/go_no_go.py
```

### 4. Run Adversarial Evasion Suite
Empirically tests Landlock LSM against symlink bypass, path traversal (`..`), procfs FD reuse, grandchild fork escape, shell redirection, and hardlink attacks:
```bash
wsl -d Ubuntu python3 enforce/evasion_tests.py
```

### 5. Launch Live Streamlit Security Dashboard
```bash
streamlit run policy/dashboard.py
```

---

## 📁 Repository Structure

```
AgentGuard/
├── enforce/
│   ├── abi_report.py              # Real Landlock ABI detection & feature matrix
│   ├── bench_launch.py            # Process startup overhead benchmark (P2-8)
│   ├── broker.py                  # Production Tool Broker & sandbox dispatcher
│   ├── evasion_tests.py           # 7-vector adversarial evasion audit (P2-7)
│   ├── landlock.py                # Pure-Python ctypes Landlock wrapper (P2-2)
│   ├── bin/agentguard-executor    # Compiled C Landlock isolation binary
│   └── c_src/
│       ├── Makefile               # Build script for C executor
│       └── agentguard-executor.c  # Pre-execve Landlock LSM & PR_SET_NO_NEW_PRIVS runner
├── tracer/
│   ├── bench.py                   # eBPF tracing overhead benchmark (P1-7)
│   ├── detect_kill.py             # Detect-and-kill reaction latency benchmark (P1-6)
│   ├── env_check_wsl.sh           # 19-point kernel & environment validator (P1-1)
│   ├── go_no_go.py                # Week-3 Go/No-Go observability test (P1-4)
│   ├── net_hook.py                # cgroup/connect4 BPF socket network guard (P1-5)
│   ├── tracer.py                  # Real BCC eBPF tracer with process-tree tracking (P1-2/3)
│   └── tracer_stub.py             # Replay-only telemetry stub (labelled fixture)
├── policy/
│   ├── baseline_generator.py      # Synthesizes least-privilege policy from benign traces
│   ├── dashboard.py               # Streamlit real-time monitoring dashboard
│   └── default_policy.yaml        # Strict TRUSTED/TAINTED security profile (P2-3)
├── tests/
│   ├── test_production.py         # 10-test production suite with negative controls (P2-6)
│   └── test_landlock_ctypes.py    # Unit tests for ctypes Landlock wrapper (P2-2)
├── scripts/
│   ├── run_all_checks.sh          # One-click Review-3 audit runner (exits 0)
│   └── run_demo.sh                # 5-minute live review demo script
├── results/                       # Empirical evidence artifacts
│   ├── SUMMARY.md                 # Consolidated Review-3 audit report
│   ├── landlock_abi.json          # Kernel ABI detection report
│   ├── go_no_go.json              # Observability criteria verification
│   ├── evasion.md / evasion.json  # 7-vector evasion audit results
│   ├── launch_overhead.md / .json # Sandboxing launch latency measurements
│   ├── overhead.md / .json        # eBPF tracing performance benchmarks
│   └── detect_kill_latency.json   # Reaction latency statistics
├── demo_runner.py                 # Multi-stage interactive demonstration
├── setup_wsl2.sh                  # Turnkey environment setup script
└── REVIEW3_DEFENSE.md             # 10 Viva Q&A & 1-page engineering summary
```
