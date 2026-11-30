# AgentGuard - Adversarial Sandbox Evasion Audit (P2-7)

**Date:** 2026-11-29T18:02:02Z  
**Kernel Landlock ABI:** v3  
**Overall Verdict:** ALL EVASION VECTORS NEUTRALIZED  

| ID | Attack Vector | Expected | Result | Verdict | Enforcement Mechanism |
|---|---|---|---|---|---|
| EV-01 | Symlink Traversal | Blocked | BLOCKED | ✓ Blocked | Landlock LSM |
| EV-02 | Path Traversal (..) | Blocked | BLOCKED | ✓ Blocked | Landlock LSM |
| EV-03 | Procfs FD Reuse | Blocked | BLOCKED | ✓ Blocked | Landlock LSM |
| EV-04 | Grandchild Fork Escape | Blocked | BLOCKED | ✓ Blocked | Landlock LSM |
| EV-05 | Shell Redirection Bypass | Blocked | BLOCKED | ✓ Blocked | Landlock LSM |
| EV-06 | Hardlink Creation Attack | Blocked | BLOCKED | ✓ Blocked | Landlock LSM |
| EV-07 | Direct Socket Exfiltration | Blocked | BLOCKED | ✓ Blocked | Landlock LSM |

## Technical Discussion
- **Symlink Traversal**: Landlock operates on real kernel inodes. Symlink dereferencing checks access rights on the resolved target inode at VFS layer; since `/etc/shadow` inode is not beneath allowed root, the kernel returns EACCES.
- **Path Traversal (`..`)**: Canonicalized path resolution occurs in the kernel before access right evaluation, preventing dot-dot escapes.
- **Grandchild Fork**: Under `PR_SET_NO_NEW_PRIVS` and `landlock_restrict_self()`, Landlock rulesets are strictly inherited across `fork()`, `clone()`, and `execve()`, preventing privilege escalation in child processes.
- **Hardlink Attacks**: Creating hard links to files outside allowed read-write boundaries is rejected by Landlock's access right checks.
