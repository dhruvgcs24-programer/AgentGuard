# How to Run AgentGuard

AgentGuard is a context-aware kernel guardrail system for local AI agents.  
Because it combines a **Windows/cross-platform UI & Taint Engine** with **Linux Kernel enforcement (Landlock LSM + eBPF/BCC)**, different parts run natively on Windows or inside WSL2 (Ubuntu).

---

## 1. Prerequisites

- **Python 3.10+** (tested on Python 3.11)
- **Windows + WSL2 (Ubuntu)** — required for real Linux kernel features (Landlock LSM, C executor, BCC eBPF tracer, and cgroup network hooks)
- **Ollama** *(optional)* — running locally at `http://127.0.0.1:11434` for live LLM inference

---

## 2. Quick Start on Windows (Dashboard & Unit Tests)

### Step 1: Clone the repository
```powershell
git clone https://github.com/dhruvgcs24-programer/AgentGuard.git
cd AgentGuard
```

### Step 2: Install Python dependencies
```powershell
pip install -r requirements.txt
pip install pytest
```

### Step 3: Run the cross-platform unit tests
```powershell
pytest tests/test_taint.py tests/test_policy_p4.py
```

### Step 4: Launch the Streamlit Monitoring Dashboard
```powershell
streamlit run policy/dashboard.py
```
Open your browser and go to: **http://localhost:8501**

From the dashboard you can:
- View real-time system metrics (`TRUSTED` vs `TAINTED` agent state, allowed/blocked syscall counts)
- Inspect the live event stream (`data/events.jsonl`)
- Synthesize least-privilege YAML policies from benign trace logs

---

## 3. Running Full Kernel Enforcement & Benchmarks (WSL2 Ubuntu)

The Landlock LSM sandbox, C executor (`enforce/c_src/agentguard-executor.c`), and eBPF/BCC kernel tracer (`tracer/tracer.py`) require a Linux kernel.

### Step 1: Open WSL2 in the project directory
```powershell
wsl -d Ubuntu
cd /mnt/d/agentguard
```
*(Adjust `/mnt/d/agentguard` if you cloned the repo to a different drive/folder.)*

### Step 2: One-time WSL2 setup
Compiles the C Landlock executor (`enforce/bin/agentguard-executor`), compiles eBPF bytecode if kernel headers are present, and runs the production verification suite:
```bash
bash setup_wsl2.sh
```

### Step 3: Run the 5-minute live end-to-end demo
Demonstrates benign execution, prompt injection detection (`TRUSTED` → `TAINTED`), Landlock filesystem denial (`/etc/shadow`), and outbound network blocking:
```bash
bash scripts/run_demo.sh
```

### Step 4: Run all Review-3 verification checks & benchmarks
Runs environment checks, Landlock ABI report, Go/No-Go observability test, production tests, ctypes Landlock tests, 7-vector evasion tests, launch overhead, and detect-and-kill latency benchmarks, then outputs `results/SUMMARY.md`:
```bash
bash scripts/run_all_checks.sh
```

---

## 4. Running Individual Modules (WSL2)

| Task | Command |
|---|---|
| **Check Landlock ABI** | `python3 enforce/abi_report.py` |
| **Run Production Test Suite** | `python3 tests/test_production.py` |
| **Run ctypes Landlock Tests** | `python3 tests/test_landlock_ctypes.py` |
| **Run 7-Vector Evasion Audit** | `python3 enforce/evasion_tests.py` |
| **Run eBPF Go/No-Go Check** | `sudo python3 tracer/go_no_go.py` |
| **Run Demo Runner Directly** | `python3 demo_runner.py` |

---

## 5. Notes
- **Running on Windows without WSL2:** The Streamlit dashboard (`policy/dashboard.py`), policy generator (`policy/baseline_generator.py`), and taint/policy tests (`tests/test_taint.py`, `tests/test_policy_p4.py`) work natively on Windows. Kernel sandboxing (`enforce/broker.py`, `demo_runner.py`) delegates to WSL2 or requires native Linux.
- **Line Endings:** If editing `.sh` scripts on Windows, ensure they use `LF` line endings before running in WSL2.
