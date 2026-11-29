#!/bin/bash
# AgentGuard P1-1: Environment Check Script
# Run inside WSL2 Ubuntu: bash tracer/env_check_wsl.sh
set -euo pipefail

PASS=0; FAIL=0
ok()  { echo "  [PASS] $1"; PASS=$((PASS+1)); }
fail(){ echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }
info(){ echo "  [INFO] $1"; }

echo "=================================================="
echo " AgentGuard Environment Check"
echo "=================================================="

echo ""
echo "[1] Kernel version"
KV=$(uname -r)
info "Kernel: $KV"
[[ "$KV" == *"WSL2"* || "$KV" == *"microsoft"* ]] && ok "WSL2 kernel detected" || info "Not explicitly WSL2 (may still work)"

echo ""
echo "[2] User / sudo"
info "User: $(id)"
if sudo -n true 2>/dev/null; then
  ok "passwordless sudo available"
else
  fail "sudo requires password - some steps need sudo. Run: sudo bash tracer/env_check_wsl.sh"
fi

echo ""
echo "[3] Landlock LSM"
ABI=$(python3 -c "import ctypes; l=ctypes.CDLL(None); v=l.syscall(444,0,0,1); print(v)" 2>/dev/null || echo "-1")
if [ "$ABI" -ge 1 ] 2>/dev/null; then
  ok "Landlock ABI: v$ABI"
  [ "$ABI" -ge 4 ] && info "ABI>=4: TCP network rules available" || info "ABI<4: TCP network rules NOT available; cgroup/BPF fallback required"
else
  fail "Landlock not available (ABI query failed)"
fi

echo ""
echo "[4] BPF kernel config"
MISSING=""
for flag in CONFIG_BPF CONFIG_BPF_SYSCALL CONFIG_BPF_JIT CONFIG_CGROUP_BPF \
            CONFIG_SECURITY_LANDLOCK CONFIG_BPF_EVENTS CONFIG_PERF_EVENTS; do
  val=$(zcat /proc/config.gz 2>/dev/null | grep "^${flag}=" | cut -d= -f2 || echo "missing")
  if [ "$val" = "y" ] || [ "$val" = "m" ]; then
    ok "$flag=$val"
  else
    fail "$flag not set (got: $val)"
    MISSING="$MISSING $flag"
  fi
done

echo ""
echo "[5] BTF (CO-RE support)"
if [ -f /sys/kernel/btf/vmlinux ]; then
  ok "BTF present: /sys/kernel/btf/vmlinux ($(stat -c%s /sys/kernel/btf/vmlinux) bytes)"
else
  fail "BTF missing: /sys/kernel/btf/vmlinux not found - CO-RE BPF programs require BTF"
fi

echo ""
echo "[6] cgroup v2 mount"
if mount | grep -q "cgroup2"; then
  CGPATH=$(mount | grep cgroup2 | awk '{print $3}' | head -1)
  ok "cgroup v2 mounted at: $CGPATH"
  # Try creating agentguard subgroup
  if sudo mkdir -p "${CGPATH}/agentguard" 2>/dev/null; then
    ok "Can create /agentguard subgroup in cgroup v2"
  else
    fail "Cannot create agentguard subgroup (may need root on cgroup dir)"
  fi
else
  fail "cgroup v2 not mounted"
  info "Fix: sudo mount -t cgroup2 none /sys/fs/cgroup (or update /etc/wsl.conf)"
fi

echo ""
echo "[7] bpftool"
if command -v bpftool &>/dev/null; then
  ok "bpftool: $(bpftool version 2>&1 | head -1)"
else
  fail "bpftool not found"
  info "Fix: sudo apt-get install -y linux-tools-common linux-tools-generic"
fi

echo ""
echo "[8] BCC python bindings"
if python3 -c "import bcc; print('bcc version:', bcc.__version__)" 2>/dev/null; then
  ok "BCC python3 bindings available"
else
  fail "BCC python3 not available"
  info "Fix: sudo apt-get install -y python3-bpfcc bpfcc-tools"
fi

echo ""
echo "[9] libbpf-dev"
if dpkg -l libbpf-dev 2>/dev/null | grep -q "^ii"; then
  ok "libbpf-dev installed"
else
  fail "libbpf-dev not installed"
  info "Fix: sudo apt-get install -y libbpf-dev"
fi

echo ""
echo "[10] perf_event_paranoia (BPF tracing)"
PARAN=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo "unknown")
info "perf_event_paranoid = $PARAN"
if [ "$PARAN" -le 1 ] 2>/dev/null; then
  ok "perf_event_paranoid <= 1: BPF tracing usable without root"
else
  fail "perf_event_paranoid = $PARAN: BPF tracing may require root"
  info "Fix: sudo sysctl kernel.perf_event_paranoid=1"
fi

echo ""
echo "[11] clang (eBPF compilation)"
if command -v clang &>/dev/null; then
  ok "clang: $(clang --version | head -1)"
else
  fail "clang not found"
  info "Fix: sudo apt-get install -y clang llvm"
fi

echo ""
echo "[12] Python3 ctypes + cffi"
python3 -c "import ctypes, cffi; print('ctypes OK; cffi OK')" 2>/dev/null \
  && ok "ctypes + cffi available" || fail "ctypes/cffi not fully available"

echo ""
echo "=================================================="
echo " Results: $PASS PASS, $FAIL FAIL"
echo "=================================================="
[ $FAIL -eq 0 ] && echo "STATUS: ALL PASS" || echo "STATUS: $FAIL CHECK(S) FAILED"
exit $FAIL
