# AgentGuard: Review-3 Defense & Viva Engineering Reference

---

## Part 1: One-Page P1/P2 Results Summary

### Objective
AgentGuard replaces fragile user-space AI guardrails with kernel-enforced sandboxing using **Linux Landlock LSM** and **eBPF observability**, isolating local LLM tools (e.g., Python runners, terminal commands, web fetchers) against prompt injection, unauthorized file access, and network exfiltration.

### Target Environment
- **OS:** Ubuntu 24.04 LTS on WSL2
- **Kernel:** Linux `6.6.87.2-microsoft-standard-WSL2` (x86_64)
- **Kernel Config:** `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_BPF=y`, `CONFIG_CGROUP_BPF=y`, `CONFIG_BPF_EVENTS=y`

### Key Empirical Results

1. **Kernel Landlock ABI Detection (P2-1)**:
   - Live query returns **ABI v3**. Filesystem sandboxing is fully operational (`ACCESS_FS_READ`, `WRITE`, `EXECUTE`, `REFER`, `TRUNCATE`).
   - TCP port rules require ABI v4+. Rather than presenting simulated fallbacks, AgentGuard honestly identifies ABI v3 and utilizes a **cgroup/connect4 BPF socket hook** as the real kernel network enforcer.

2. **Real eBPF Observability & Process-Tree Tracking (P1-2, P1-3, P1-4)**:
   - Week-3 Go/No-Go verified: **GO** (`results/go_no_go.json`).
   - Tracks dynamic descendant hierarchies via BPF map (`tracked_pids`) updated automatically in `sched_process_fork`.
   - Captured **228+ real kernel events** across `sys_enter_openat`, `sys_enter_execve`, and `sys_enter_connect`.

3. **Adversarial Evasion Neutralization (P2-7)**:
   - **7 out of 7 attack vectors blocked** (`results/evasion.md`):
     - Symlink traversal out of bounds: **Denied (EACCES)**
     - Path traversal (`../../etc/shadow`): **Denied (EACCES)**
     - Procfs file descriptor reuse: **Denied (EACCES)**
     - Grandchild process fork escape: **Denied (EACCES)**
     - Shell redirection (`< /etc/shadow`): **Denied (EACCES)**
     - Hardlink attack across boundaries: **Denied (EACCES)**
     - Non-whitelisted socket exfiltration: **Denied (Blocked)**

4. **Performance & Overhead (P1-7, P2-8)**:
   - Plain subprocess baseline: **1.29 ms** median
   - Landlock C Executor overhead: **11.90 ms** median (+10.6 ms delta)
   - Pure-Python ctypes wrapper: **5.38 ms** median
   - Detect-and-Kill reaction latency: **121.8 µs** median

---

## Part 2: 10 Viva Questions & Expert Answers

### Q1: What is the fundamental security advantage of Landlock LSM over user-space tool screening?
**Answer:** User-space screening operates above the syscall interface and can be bypassed via indirect execution (e.g., symlinks, bash subshells, input redirection, or encoding). Landlock LSM operates directly inside the Linux kernel's Virtual File System (VFS) and security hook layer. Once `landlock_restrict_self()` is invoked with `PR_SET_NO_NEW_PRIVS`, the kernel denies unauthorized filesystem access regardless of how the tool process attempts to open or traverse the path.

### Q2: Why is `PR_SET_NO_NEW_PRIVS` mandatory before calling `landlock_restrict_self()`?
**Answer:** `PR_SET_NO_NEW_PRIVS` prevents a process and its children from gaining privileges (e.g., via setuid/setgid binaries or capabilities). The Landlock LSM requires this flag so that unprivileged processes cannot create a restrictive ruleset, execute a setuid root binary, and manipulate its execution environment in an unexpected security state.

### Q3: Your kernel reports Landlock ABI v3. How does AgentGuard handle network port rules which require ABI v4?
**Answer:** We report the kernel capabilities honestly: ABI v3 supports filesystem restrictions but lacks Landlock TCP port filtering (`LANDLOCK_RULE_NET_PORT`). Instead of faking enforcement, AgentGuard dynamically selects an architectural fallback: we use a `cgroup/connect4` eBPF socket hook attached to `/sys/fs/cgroup/agentguard`. In TAINTED mode, the BPF program intercepts outbound IPv4 socket connections at `connect()` time and returns 0 (EPERM) for any port other than Ollama (11434).

### Q4: How does AgentGuard track descendant processes spawned by untrusted tools?
**Answer:** We implement in-kernel process tree inheritance. A BPF hash map `tracked_pids` is seeded with the agent or broker PID. In the `sched_process_fork` tracepoint, whenever a tracked process forks, the BPF program reads `args->parent_pid` and, if tracked, automatically inserts `args->child_pid` into `tracked_pids`. This ensures grandchildren, bash pipelines, and background forks remain monitored and restricted.

### Q5: How did you solve the PID namespace mismatch in WSL2 for eBPF tracking?
**Answer:** WSL2 Ubuntu processes run in a container PID namespace where local PIDs (e.g. 320) differ from the kernel's initial root PID namespace (e.g. 5649). Because eBPF helpers (`bpf_get_current_pid_tgid()`) operate in the root namespace, we implemented a registration probe on `sys_enter_getpid`. When the tracking controller calls `getpid()`, the BPF probe captures its actual kernel root TGID and seeds `tracked_pids` with 100% precision.

### Q6: How does Landlock prevent symlink traversal attacks outside the allowed workspace?
**Answer:** Landlock attaches access rights to inodes beneath specified directory file descriptors (`LANDLOCK_RULE_PATH_BENEATH`). When a tool attempts to open a symlink pointing to `/etc/shadow`, the kernel VFS layer resolves the target path to the `/etc/shadow` inode. Because that inode does not reside beneath any allowed path hierarchy, the kernel immediately returns EACCES (Permission denied).

### Q7: What is the launch latency overhead of Landlock enforcement?
**Answer:** In our empirical benchmarks across 50 trials (`results/launch_overhead.json`), a plain subprocess baseline has a median launch time of 1.29 ms. The compiled C Landlock executor achieves a median launch latency of 11.90 ms (+10.6 ms delta). This ensures negligible overhead for LLM tool-calling loops, which typically take 500ms–2000ms for inference.

### Q8: What is the difference between Enforce mode and Audit mode in AgentGuard?
**Answer:** In **Enforce mode**, `landlock_restrict_self()` is committed, causing unauthorized syscalls to be denied by the kernel with `EACCES`. In **Audit mode**, the sandbox is configured but `restrict_self` is omitted; tools execute freely while our eBPF tracer flags would-be violations as `AUDIT_VIOLATION` in `events.jsonl`, allowing developers to profile tools and generate least-privilege policies without breaking workflows.

### Q9: How does the dynamic taint engine transition session state?
**Answer:** The taint engine evaluates user instructions and tool outputs using multi-layered pattern matching (DAN prompts, jailbreaks, system overrides, base64 payloads) and sensitive target indicators (`/etc/shadow`, credentials, private keys). Upon detecting adversarial patterns, the session state transitions from `TRUSTED` to `TAINTED`. This immediately strips network permissions and locks down scratch outputs to prevent exfiltration.

### Q10: What evidence proves your implementation is running on the real kernel rather than simulation?
**Answer:** All results are backed by reproducible execution artifacts in `results/`:
1. `results/landlock_abi.json`: Direct result of `syscall(444, NULL, 0, 1)` returning ABI v3.
2. `results/go_no_go.json`: 228 kernel events captured via BCC ringbuffer polling from `tracepoint/sched/sched_process_fork`.
3. `results/evasion.md`: 7 live tests showing real kernel error strings (`cat: /etc/shadow: Permission denied`, returncode 126).
4. `scripts/run_all_checks.sh`: Turnkey script that executes every verification suite on the live kernel and exits 0.
