#!/usr/bin/env python3
"""
AgentGuard - Real BCC Tracer (P1-2 / P1-3)
===========================================
Loads real eBPF programs via BCC to trace:
  - sys_enter_execve   : binary execution
  - sys_enter_openat   : file opens
  - sys_enter_connect  : TCP connections
  - sched_process_fork : child process creation
  - sched_process_exit : process exits

Process-tree tracking:
  A BPF hash map 'tracked_pids' (tgid->1) is seeded with the agent/broker PID.
  On fork from a tracked parent, the child is automatically added in-kernel.
  On exit, removed. Only events from tracked tasks are emitted.

Usage:
  sudo python3 tracer/tracer.py [--agent-pid PID] [--out /path/events.jsonl]
"""

import os
import sys
import json
import time
import signal
import argparse
import ctypes
import threading
from datetime import datetime, timezone
from typing import Optional

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT_DIR, "data")
DEFAULT_EVENT_LOG = os.path.join(DATA_DIR, "events.jsonl")

BPF_SRC = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <net/sock.h>
#include <uapi/linux/un.h>
#include <uapi/linux/in.h>

#define MAX_PATH_LEN 128
#define TASK_COMM_LEN 16

struct event_t {
    u32  pid;
    u32  tgid;
    u32  ppid;
    u64  cgroup_id;
    char comm[TASK_COMM_LEN];
    char syscall_name[16];
    char target[MAX_PATH_LEN];
    u16  dport;
    u32  daddr;
    u8   is_tracked;
};

// Ring buffer for events
BPF_PERF_OUTPUT(events);

// Hash map: tgid -> 1 (tracked) / 0 (not tracked)
BPF_HASH(tracked_pids, u32, u8);

// Seed registration probe: any process calling getpid() registers its kernel root TGID
TRACEPOINT_PROBE(syscalls, sys_enter_getpid) {
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;
    u8 val = 1;
    tracked_pids.update(&tgid, &val);
    return 0;
}

// Helper: get ppid from task_struct
static u32 get_ppid(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u32 ppid = 0;
    struct task_struct *parent = NULL;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent) {
        bpf_probe_read_kernel(&ppid, sizeof(ppid), &parent->tgid);
    }
    return ppid;
}

// ── execve ────────────────────────────────────────────────────────────────────
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;

    u8 *tracked = tracked_pids.lookup(&tgid);
    if (!tracked) return 0;

    struct event_t evt = {};
    evt.pid        = id & 0xFFFFFFFF;
    evt.tgid       = tgid;
    evt.ppid       = get_ppid();
    evt.cgroup_id  = bpf_get_current_cgroup_id();
    evt.is_tracked = *tracked;
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
    __builtin_memcpy(evt.syscall_name, "execve", 7);
    bpf_probe_read_user_str(evt.target, sizeof(evt.target), args->filename);

    events.perf_submit(args, &evt, sizeof(evt));
    return 0;
}

// ── openat ────────────────────────────────────────────────────────────────────
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;

    u8 *tracked = tracked_pids.lookup(&tgid);
    if (!tracked) return 0;

    char filename[MAX_PATH_LEN];
    bpf_probe_read_user_str(filename, sizeof(filename), args->filename);

    // Filter out our own log file writes to avoid feedback loop
    for (int i = 0; i < 60; i++) {
        if (filename[i] == '.' && filename[i+1] == 'j' && filename[i+2] == 's') return 0;
        if (filename[i] == '\0') break;
    }

    struct event_t evt = {};
    evt.pid        = id & 0xFFFFFFFF;
    evt.tgid       = tgid;
    evt.ppid       = get_ppid();
    evt.cgroup_id  = bpf_get_current_cgroup_id();
    evt.is_tracked = *tracked;
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
    __builtin_memcpy(evt.syscall_name, "openat", 7);
    __builtin_memcpy(evt.target, filename, sizeof(evt.target));

    events.perf_submit(args, &evt, sizeof(evt));
    return 0;
}

// ── connect ───────────────────────────────────────────────────────────────────
TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;

    u8 *tracked = tracked_pids.lookup(&tgid);
    if (!tracked) return 0;

    struct event_t evt = {};
    evt.pid        = id & 0xFFFFFFFF;
    evt.tgid       = tgid;
    evt.ppid       = get_ppid();
    evt.cgroup_id  = bpf_get_current_cgroup_id();
    evt.is_tracked = *tracked;
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
    __builtin_memcpy(evt.syscall_name, "connect", 8);

    struct sockaddr_in sa = {};
    bpf_probe_read_user(&sa, sizeof(sa), (void *)args->uservaddr);
    if (sa.sin_family == AF_INET) {
        evt.dport = ntohs(sa.sin_port);
        evt.daddr = sa.sin_addr.s_addr;
        __builtin_memcpy(evt.target, "127.0.0.1", 9);
    } else {
        __builtin_memcpy(evt.target, "non-ipv4", 9);
    }

    events.perf_submit(args, &evt, sizeof(evt));
    return 0;
}

// ── fork: add child to tracked set ────────────────────────────────────────────
TRACEPOINT_PROBE(sched, sched_process_fork) {
    u32 parent_tgid = args->parent_pid;

    u8 *tracked = tracked_pids.lookup(&parent_tgid);
    if (!tracked) return 0;

    u32 child_tgid = args->child_pid;
    u8 val = 1;
    tracked_pids.update(&child_tgid, &val);

    struct event_t evt = {};
    evt.tgid  = child_tgid;
    evt.ppid  = parent_tgid;
    evt.pid   = child_tgid;
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
    __builtin_memcpy(evt.syscall_name, "fork", 5);
    __builtin_memcpy(evt.target, "new_child", 10);
    events.perf_submit(args, &evt, sizeof(evt));
    return 0;
}

// ── exit: remove from tracked set ─────────────────────────────────────────────
TRACEPOINT_PROBE(sched, sched_process_exit) {
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;
    tracked_pids.delete(&tgid);
    return 0;
}
"""


def _ip_from_u32(daddr: int) -> str:
    return ".".join(str((daddr >> (8 * i)) & 0xFF) for i in range(4))


class AgentGuardTracer:
    def __init__(self, agent_pid: int = 0, out_path: str = DEFAULT_EVENT_LOG, default_state: str = "TRUSTED"):
        self.agent_pid = agent_pid if agent_pid else os.getpid()
        self.out_path = out_path
        self.default_state = default_state
        self._state_file = os.path.join(DATA_DIR, "agent_state.json")
        self._cached_state = default_state
        self._last_state_check = 0.0
        self.bpf = None
        self._running = False
        self._thread = None
        self._log_file = None
        os.makedirs(os.path.dirname(out_path), exist_ok=True)

    def _get_agent_state(self) -> str:
        """Reads live agent state from agent_state.json with a 0.5s cache."""
        now = time.monotonic()
        if now - self._last_state_check < 0.5:
            return self._cached_state
        self._last_state_check = now
        try:
            if os.path.exists(self._state_file):
                with open(self._state_file, "r", encoding="utf-8") as f:
                    state = json.load(f).get("state")
                    if state in ("TRUSTED", "TAINTED"):
                        self._cached_state = state
                        return self._cached_state
        except Exception:
            pass
        self._cached_state = self.default_state
        return self._cached_state

    def register_current_process(self):
        """Triggers sys_enter_getpid so BPF records caller's kernel root TGID."""
        try:
            ctypes.CDLL(None).syscall(39)
        except Exception:
            os.getpid()

    def _write_event(self, evt_dict: dict):
        if not self._log_file or self._log_file.closed:
            self._log_file = open(self.out_path, "a", buffering=1)
        self._log_file.write(json.dumps(evt_dict) + "\n")

    def load_bpf(self):
        try:
            from bcc import BPF
        except ImportError:
            print("[tracer] ERROR: python3-bpfcc not installed.", file=sys.stderr)
            sys.exit(1)

        print(f"[tracer] Loading BPF programs (agent_pid={self.agent_pid})...")
        try:
            self.bpf = BPF(text=BPF_SRC)
        except Exception as e:
            print(f"[tracer] BPF load failed: {e}", file=sys.stderr)
            sys.exit(1)

        # Seed tracked_pids
        tracked = self.bpf["tracked_pids"]
        tgid = ctypes.c_uint32(self.agent_pid)
        tracked[tgid] = ctypes.c_uint8(1)

        # Open log file
        self._log_file = open(self.out_path, "a", buffering=1)

        def handle_event(cpu, data, size):
            evt = self.bpf["events"].event(data)
            pid        = evt.pid
            tgid       = evt.tgid
            ppid       = evt.ppid
            cgroup_id  = evt.cgroup_id
            comm       = evt.comm.decode("utf-8", errors="replace").rstrip("\x00")
            syscall    = evt.syscall_name.decode("utf-8", errors="replace").rstrip("\x00")
            target_raw = evt.target.decode("utf-8", errors="replace").rstrip("\x00")
            dport      = evt.dport
            daddr      = evt.daddr

            target = target_raw
            port   = None
            if syscall == "connect":
                port = dport if dport else None
                if daddr:
                    target = _ip_from_u32(daddr)

            record = {
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "pid":        pid,
                "tgid":       tgid,
                "ppid":       ppid,
                "cgroup_id":  cgroup_id,
                "comm":       comm,
                "syscall":    syscall,
                "target":     target,
                "port":       port,
                "status":     "OBSERVED",
                "agent_state": self._get_agent_state(),
                "details":    f"eBPF trace (tgid={tgid})",
                "source":     "ebpf",
            }
            self._write_event(record)

        self.bpf["events"].open_perf_buffer(handle_event)
        print(f"[tracer] Running. Writing events to {self.out_path}. Ctrl-C to stop.", flush=True)

    def start_background(self):
        self.load_bpf()
        self._running = True
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def _poll_loop(self):
        while self._running:
            try:
                self.bpf.perf_buffer_poll(timeout=50)
            except Exception:
                break

    def stop(self):
        # Drain remaining events
        if self.bpf:
            try:
                self.bpf.perf_buffer_poll(timeout=200)
            except Exception:
                pass
        self._running = False
        if self._thread:
            self._thread.join(timeout=1.0)
        if self._log_file and not self._log_file.closed:
            self._log_file.flush()
            self._log_file.close()
        print("[tracer] Stopped.")

    def start(self):
        self.load_bpf()
        self._running = True

        def _stop(sig, frame):
            self.stop()
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

        while self._running:
            try:
                self.bpf.perf_buffer_poll(timeout=200)
            except KeyboardInterrupt:
                break
        self.stop()


def main():
    parser = argparse.ArgumentParser(description="AgentGuard real BCC tracer (requires sudo)")
    parser.add_argument("--agent-pid", type=int, default=os.getpid(),
                        help="Seed PID to track (default: this process)")
    parser.add_argument("--out", type=str, default=DEFAULT_EVENT_LOG,
                        help="Output JSONL file")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("[tracer] ERROR: Must run as root.", file=sys.stderr)
        sys.exit(1)

    tracer = AgentGuardTracer(agent_pid=args.agent_pid, out_path=args.out)
    tracer.start()


if __name__ == "__main__":
    main()
