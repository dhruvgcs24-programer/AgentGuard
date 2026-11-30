#!/usr/bin/env bash
# AgentGuard - 5-Minute Live Demo Execution Script
# =================================================
# Orchestrates end-to-end demonstration:
#   1. Verifies Linux kernel Landlock ABI & eBPF support
#   2. Prepares cgroup & filesystem sandboxes
#   3. Executes AI agent demo with live prompt injection & real kernel enforcement

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

echo "=========================================================="
echo "🛡️  AgentGuard: Review-3 Live Demonstration"
echo "=========================================================="

# 1. Environment & ABI Summary
echo "[1/3] Querying Linux Kernel Capabilities..."
python3 enforce/abi_report.py

# 2. Setup cgroup and sandbox directories
echo "[2/3] Initializing Sandboxing Directories..."
sudo mkdir -p /sys/fs/cgroup/agentguard 2>/dev/null || true
mkdir -p /tmp/agentguard/project /tmp/agentguard/output
cp -f project/main.py /tmp/agentguard/project/ 2>/dev/null || true

# 3. Run Demo Runner
echo "[3/3] Launching AgentGuard Full Pipeline Demo..."
echo "----------------------------------------------------------"
python3 demo_runner.py

echo "=========================================================="
echo "✓ Demonstration Completed Successfully"
echo "=========================================================="
