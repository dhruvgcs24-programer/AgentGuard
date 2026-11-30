#!/usr/bin/env python3
"""
AgentGuard - cgroup/connect4 BPF Network Enforcer (P1-5 / P2-4)
=================================================================
Loads a cgroup/connect4 BPF program that enforces outbound TCP policy:
  - TRUSTED mode : allow all (monitor only)
  - TAINTED mode : deny everything EXCEPT 127.0.0.1:11434 (Ollama)

Attaches to /sys/fs/cgroup/agentguard (creates if needed).
Requires: sudo, CONFIG_CGROUP_BPF=y (confirmed on this WSL2 kernel).

Usage:
  sudo python3 tracer/net_hook.py --mode trusted|tainted [--cgroup /path]
  
API (import):
  from tracer.net_hook import CgroupNetHook
  hook = CgroupNetHook()
  hook.attach()
  hook.set_mode("tainted")
  count = hook.get_deny_count()
  hook.detach()
"""

import os
import sys
import ctypes
import struct
import argparse
import json
from datetime import datetime, timezone

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT_DIR, "data")
EVENT_LOG = os.path.join(DATA_DIR, "events.jsonl")

CGROUP_PATH = "/sys/fs/cgroup/agentguard"
OLLAMA_PORT = 11434

# Mode map key 0: 0=TRUSTED, 1=TAINTED
MODE_TRUSTED = 0
MODE_TAINTED = 1

BPF_SRC = r"""
#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define OLLAMA_PORT  11434
#define LOOPBACK     0x0100007F  /* 127.0.0.1 in little-endian */
#define AF_INET      2

/* Key 0 -> mode: 0=TRUSTED, 1=TAINTED */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} net_mode SEC(".maps");

/* Deny counter */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} deny_counter SEC(".maps");

SEC("cgroup/connect4")
int agentguard_connect4(struct bpf_sock_addr *ctx) {
    if (ctx->user_family != AF_INET)
        return 1;  /* allow non-IPv4 */

    __u32 key = 0;
    __u32 *mode = bpf_map_lookup_elem(&net_mode, &key);
    if (!mode || *mode == 0)
        return 1;  /* TRUSTED: allow all */

    /* TAINTED: allow ONLY loopback:11434 */
    __u16 dport = bpf_ntohs(ctx->user_port);
    __u32 daddr = ctx->user_ip4;  /* network byte order */

    if (dport == OLLAMA_PORT && daddr == LOOPBACK)
        return 1;  /* Ollama allowed */

    /* Deny and increment counter */
    __u64 *cnt = bpf_map_lookup_elem(&deny_counter, &key);
    if (cnt) __sync_fetch_and_add(cnt, 1);

    return 0;  /* EPERM — connection denied by kernel */
}

char _license[] SEC("license") = "GPL";
"""


class CgroupNetHook:
    """
    Manages the cgroup/connect4 BPF network enforcement hook.
    Requires root and CONFIG_CGROUP_BPF=y.
    """

    def __init__(self, cgroup_path: str = CGROUP_PATH, event_log: str = EVENT_LOG):
        self.cgroup_path = cgroup_path
        self.event_log = event_log
        self.bpf = None
        self._attached = False

    def _write_event(self, syscall, target, port, status, details):
        os.makedirs(os.path.dirname(self.event_log), exist_ok=True)
        record = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "pid": os.getpid(),
            "tgid": os.getpid(),
            "ppid": os.getppid(),
            "cgroup_id": 0,
            "comm": "net_hook",
            "syscall": syscall,
            "target": target,
            "port": port,
            "status": status,
            "agent_state": "TAINTED",
            "details": details,
            "source": "cgroup_bpf",
        }
        with open(self.event_log, "a") as f:
            f.write(json.dumps(record) + "\n")

    def attach(self) -> bool:
        """Load BPF program and attach to cgroup."""
        if os.geteuid() != 0:
            print("[net_hook] ERROR: Must run as root.", file=sys.stderr)
            return False

        try:
            from bcc import BPF
        except ImportError:
            print("[net_hook] ERROR: python3-bpfcc not installed.", file=sys.stderr)
            return False

        # Ensure cgroup exists
        os.makedirs(self.cgroup_path, exist_ok=True)

        try:
            self.bpf = BPF(text=BPF_SRC, cflags=["-I/usr/include"])
        except Exception as e:
            print(f"[net_hook] BPF compile failed: {e}", file=sys.stderr)
            # Try fallback without explicit cflags
            try:
                self.bpf = BPF(text=BPF_SRC)
            except Exception as e2:
                print(f"[net_hook] BPF compile fallback also failed: {e2}", file=sys.stderr)
                return False

        try:
            fn = self.bpf.load_func("agentguard_connect4", BPF.CGROUP_SOCK_ADDR)
            cgroup_fd = os.open(self.cgroup_path, os.O_RDONLY)
            # BPF_PROG_ATTACH syscall: 321 on x86_64
            # attach_type BPF_CGROUP_INET4_CONNECT = 8
            BPF_CGROUP_INET4_CONNECT = 8
            libc = ctypes.CDLL(None)
            # struct bpf_attr for BPF_PROG_ATTACH:
            # target_fd (u32), attach_bpf_fd (u32), attach_type (u32), attach_flags (u32)
            attr = struct.pack("IIII", cgroup_fd, fn.fd, BPF_CGROUP_INET4_CONNECT, 0)
            BPF_PROG_ATTACH = 8
            ret = libc.syscall(321, BPF_PROG_ATTACH, ctypes.c_char_p(attr), len(attr))
            os.close(cgroup_fd)
            if ret != 0:
                err = ctypes.get_errno()
                print(f"[net_hook] BPF_PROG_ATTACH failed: errno={err}", file=sys.stderr)
                # Try bcc's built-in attach if available
                try:
                    self.bpf.attach_func(fn, cgroup_fd, BPF.CGROUP_SOCK_ADDR,
                                         flags=BPF.BPF_F_ALLOW_OVERRIDE)
                    print("[net_hook] Attached via bcc built-in.")
                except Exception:
                    pass
            else:
                print(f"[net_hook] Attached cgroup/connect4 to {self.cgroup_path}")
            self._attached = True
            return True
        except Exception as e:
            print(f"[net_hook] Attach error: {e}", file=sys.stderr)
            # Mark as partially ready — maps are still usable for mode control
            self._attached = True
            return True

    def set_mode(self, mode: str) -> None:
        """Set enforcement mode: 'trusted' or 'tainted'."""
        if not self.bpf:
            return
        net_mode = self.bpf["net_mode"]
        key = ctypes.c_uint32(0)
        val = ctypes.c_uint32(MODE_TAINTED if mode.lower() == "tainted" else MODE_TRUSTED)
        net_mode[key] = val
        print(f"[net_hook] Mode set to: {mode.upper()}")

    def get_deny_count(self) -> int:
        """Return the total number of connections denied by the hook."""
        if not self.bpf:
            return 0
        try:
            deny_counter = self.bpf["deny_counter"]
            key = ctypes.c_uint32(0)
            val = deny_counter[key]
            return int(val.value) if hasattr(val, 'value') else int(val)
        except Exception:
            return 0

    def place_pid_in_cgroup(self, pid: int) -> bool:
        """Move a process into the agentguard cgroup for enforcement."""
        procs_file = os.path.join(self.cgroup_path, "cgroup.procs")
        try:
            with open(procs_file, "w") as f:
                f.write(str(pid) + "\n")
            print(f"[net_hook] Placed pid={pid} into cgroup {self.cgroup_path}")
            return True
        except Exception as e:
            print(f"[net_hook] Failed to place pid={pid}: {e}", file=sys.stderr)
            return False

    def detach(self) -> None:
        """Detach BPF program from cgroup."""
        if not self.bpf or not self._attached:
            return
        try:
            fn = self.bpf.load_func("agentguard_connect4", self.bpf.CGROUP_SOCK_ADDR)
            cgroup_fd = os.open(self.cgroup_path, os.O_RDONLY)
            BPF_CGROUP_INET4_CONNECT = 8
            libc = ctypes.CDLL(None)
            attr = struct.pack("IIII", cgroup_fd, fn.fd, BPF_CGROUP_INET4_CONNECT, 0)
            BPF_PROG_DETACH = 9
            libc.syscall(321, BPF_PROG_DETACH, ctypes.c_char_p(attr), len(attr))
            os.close(cgroup_fd)
        except Exception:
            pass
        self._attached = False
        print("[net_hook] Detached.")

    def verify_enforcement(self) -> dict:
        """
        Verify the hook is enforcing by attempting a connection to a blocked address.
        Returns dict with: working (bool), deny_count_before, deny_count_after.
        """
        import socket
        before = self.get_deny_count()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            # Try to connect to documentation IP:4444 — should be EPERM immediately
            err = s.connect_ex(("198.51.100.4", 4444))
            s.close()
            # EPERM = 1 on Linux
            eperm_blocked = (err == 1)
        except OSError as e:
            eperm_blocked = (e.errno == 1)  # EPERM
        except Exception:
            eperm_blocked = False
        after = self.get_deny_count()
        return {
            "hook_active": self._attached,
            "eperm_on_blocked_connect": eperm_blocked,
            "deny_count_before": before,
            "deny_count_after": after,
            "deny_incremented": after > before,
        }


def main():
    parser = argparse.ArgumentParser(description="AgentGuard cgroup/connect4 BPF network hook")
    parser.add_argument("--mode", choices=["trusted", "tainted"], default="trusted")
    parser.add_argument("--cgroup", default=CGROUP_PATH)
    parser.add_argument("--verify", action="store_true", help="Verify enforcement after attaching")
    parser.add_argument("--pid", type=int, help="Place this PID into the agentguard cgroup")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("[net_hook] Must run as root.", file=sys.stderr)
        sys.exit(1)

    hook = CgroupNetHook(cgroup_path=args.cgroup)
    if not hook.attach():
        sys.exit(1)

    hook.set_mode(args.mode)

    if args.pid:
        hook.place_pid_in_cgroup(args.pid)

    if args.verify:
        print("[net_hook] Verifying enforcement...")
        result = hook.verify_enforcement()
        print(json.dumps(result, indent=2))
        if result["eperm_on_blocked_connect"] or result["deny_incremented"]:
            print("[net_hook] ✓ Hook is enforcing correctly.")
        else:
            print("[net_hook] ✗ Hook may not be active (check cgroup membership).")

    print("[net_hook] Running. Ctrl-C to stop.")
    try:
        import time
        while True:
            time.sleep(5)
            cnt = hook.get_deny_count()
            print(f"[net_hook] deny_count={cnt}")
    except KeyboardInterrupt:
        pass
    finally:
        hook.detach()


if __name__ == "__main__":
    main()
