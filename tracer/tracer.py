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

This is NOT the stub — it loads real BPF programs. Never import tracer_stub by default.
"""

import os
import sys
import json
import time
import signal
import argparse
import ctypes
from datetime import datetime, timezone
from typing import Optional

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT_DIR, "data")
DEFAULT_EVENT_LOG = os.path.join(DATA_DIR, "events.jsonl")

# ─── BPF C source ─────────────────────────────────────────────────────────────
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

    struct event_t evt = {};
    evt.pid        = id & 0xFFFFFFFF;
    evt.tgid       = tgid;
    evt.ppid       = get_ppid();
    evt.cgroup_id  = bpf_get_current_cgroup_id();
    evt.is_tracked = *tracked;
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
    __builtin_memcpy(evt.syscall_name, "openat", 7);
    bpf_probe_read_user_str(evt.target, sizeof(evt.target), args->filename);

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

    // Parse sockaddr_in for IPv4 destinations
    struct sockaddr_in sa = {};
    bpf_probe_read_user(&sa, sizeof(sa), (void *)args->uservaddr);
    if (sa.sin_family == AF_INET) {
        evt.dport = ntohs(sa.sin_port);
        evt.daddr = sa.sin_addr.s_addr;
        // Format dest as string in target
        u8 *b = (u8 *)&sa.sin_addr.s_addr;
        bpf_snprintf(evt.target, sizeof(evt.target), "%d.%d.%d.%d",
                     b[0], b[1], b[2], b[3]);
    } else {
        __builtin_memcpy(evt.target, "non-ipv4", 9);
    }

    events.perf_submit(args, &evt, sizeof(evt));
    return 0;
}

// ── fork: add child to tracked set ────────────────────────────────────────────
TRACEPOINT_PROBE(sched, sched_process_fork) {
    u32 parent_tgid = args->parent_pid;  // actually tgid in sched_process_fork

    u8 *tracked = tracked_pids.lookup(&parent_tgid);
    if (!tracked) return 0;

    u32 child_tgid = args->child_pid;
    u8 val = 1;
    tracked_pids.update(&child_tgid, &val);

    // Emit a fork event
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
    """Convert little-endian u32 to dotted-decimal IP."""
    return ".".join(str((daddr >> (8 * i)) & 0xFF) for i in range(4))


class AgentGuardTracer:
    def __init__(self, agent_pid: int, out_path: str = DEFAULT_EVENT_LOG):
        self.agent_pid = agent_pid
        self.out_path = out_path
        self.bpf = None
        self._running = False
        os.makedirs(os.path.dirname(out_path), exist_ok=True)

    def _write_event(self, evt_dict: dict):
        with open(self.out_path, "a") as f:
            f.write(json.dumps(evt_dict) + "\n")

    def start(self):
        try:
            from bcc import BPF
        except ImportError:
            print("[tracer] ERROR: python3-bpfcc not installed. Run: sudo apt-get install python3-bpfcc",
                  file=sys.stderr)
            sys.exit(1)

        print(f"[tracer] Loading BPF programs (agent_pid={self.agent_pid})...")
        try:
            self.bpf = BPF(text=BPF_SRC)
        except Exception as e:
            print(f"[tracer] BPF load failed: {e}", file=sys.stderr)
            sys.exit(1)

        # Seed tracked_pids with agent PID
        tracked = self.bpf["tracked_pids"]
        tgid = ctypes.c_uint32(self.agent_pid)
        tracked[tgid] = ctypes.c_uint8(1)
        print(f"[tracer] Seeded tracked_pids with tgid={self.agent_pid}")

        self._running = True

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
            if syscall == "connect" and daddr:
                target = _ip_from_u32(daddr)
                port   = dport if dport else None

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
                "agent_state": "UNKNOWN",
                "details":    f"eBPF trace (tgid={tgid})",
                "source":     "ebpf",
            }
            self._write_event(record)
            print(f"[ebpf] {syscall:<8} comm={comm:<14} pid={pid} ppid={ppid} "
                  f"target={target:<30} port={port or '-'}")

        self.bpf["events"].open_perf_buffer(handle_event)
        print(f"[tracer] Running. Writing events to {self.out_path}. Ctrl-C to stop.")

        def _stop(sig, frame):
            self._running = False
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

        while self._running:
            try:
                self.bpf.perf_buffer_poll(timeout=200)
            except KeyboardInterrupt:
                break

        print("[tracer] Stopped.")


def main():
    parser = argparse.ArgumentParser(description="AgentGuard real BCC tracer (requires sudo)")
    parser.add_argument("--agent-pid", type=int, default=os.getpid(),
                        help="Seed PID to track (default: this process)")
    parser.add_argument("--out", type=str, default=DEFAULT_EVENT_LOG,
                        help="Output JSONL file")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("[tracer] ERROR: Must run as root (sudo python3 tracer/tracer.py)", file=sys.stderr)
        sys.exit(1)

    tracer = AgentGuardTracer(agent_pid=args.agent_pid, out_path=args.out)
    tracer.start()


if __name__ == "__main__":
    main()
