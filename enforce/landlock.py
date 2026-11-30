"""
AgentGuard - Pure-Python Landlock ctypes Wrapper (P2-2)
======================================================
Direct ctypes bindings for the Linux Landlock LSM syscalls:
  - landlock_create_ruleset (syscall 444)
  - landlock_add_rule (syscall 445)
  - landlock_restrict_self (syscall 446)
  - prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)

Provides an ABI-aware LandlockSandbox context and a fork-exec helper:
  run_sandboxed(cmd, ro_paths, rw_paths, exec_paths, allowed_ports)
Using os.fork() + restrict_self + os.execvp() in the child process.
"""

import os
import sys
import ctypes
import stat
from typing import List, Dict, Any, Optional

# Syscall numbers (x86_64)
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
PR_SET_NO_NEW_PRIVS = 38

# Rule types
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2

# Flags
LANDLOCK_CREATE_RULESET_VERSION = (1 << 0)

# Filesystem access rights
ACCESS_FS_EXECUTE     = (1 << 0)
ACCESS_FS_WRITE_FILE  = (1 << 1)
ACCESS_FS_READ_FILE   = (1 << 2)
ACCESS_FS_READ_DIR    = (1 << 3)
ACCESS_FS_REMOVE_DIR  = (1 << 4)
ACCESS_FS_REMOVE_FILE = (1 << 5)
ACCESS_FS_MAKE_CHAR   = (1 << 6)
ACCESS_FS_MAKE_DIR    = (1 << 7)
ACCESS_FS_MAKE_REG    = (1 << 8)
ACCESS_FS_MAKE_SOCK   = (1 << 9)
ACCESS_FS_MAKE_FIFO   = (1 << 10)
ACCESS_FS_MAKE_BLOCK  = (1 << 11)
ACCESS_FS_MAKE_SYM    = (1 << 12)
ACCESS_FS_REFER       = (1 << 13)  # ABI >= 2
ACCESS_FS_TRUNCATE    = (1 << 14)  # ABI >= 3

# Network access rights (ABI >= 4)
ACCESS_NET_BIND_TCP    = (1 << 0)
ACCESS_NET_CONNECT_TCP = (1 << 1)


class LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]


class LandlockPathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class LandlockNetPortAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("port", ctypes.c_uint64),
    ]


def _get_libc():
    try:
        return ctypes.CDLL(None, use_errno=True)
    except Exception:
        return ctypes.CDLL("libc.so.6", use_errno=True)


def get_abi_version() -> int:
    """Queries kernel for Landlock ABI version via syscall 444."""
    libc = _get_libc()
    res = libc.syscall(
        ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
        ctypes.c_void_p(0),
        ctypes.c_size_t(0),
        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
    )
    return int(res) if res > 0 else 0


def set_no_new_privs() -> bool:
    """Enforce PR_SET_NO_NEW_PRIVS (required before restrict_self without CAP_SYS_ADMIN)."""
    libc = _get_libc()
    ret = libc.prctl(
        ctypes.c_int(PR_SET_NO_NEW_PRIVS),
        ctypes.c_ulong(1),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    )
    return ret == 0


class LandlockSandbox:
    """
    ABI-aware Landlock Sandbox configuration in pure Python.
    """

    def __init__(self, abi: Optional[int] = None):
        self.abi = abi if abi is not None else get_abi_version()
        self.libc = _get_libc()
        self.ruleset_fd = -1

        # Handled access masks based on ABI
        self.fs_handled = (
            ACCESS_FS_EXECUTE | ACCESS_FS_WRITE_FILE | ACCESS_FS_READ_FILE |
            ACCESS_FS_READ_DIR | ACCESS_FS_REMOVE_DIR | ACCESS_FS_REMOVE_FILE |
            ACCESS_FS_MAKE_CHAR | ACCESS_FS_MAKE_DIR | ACCESS_FS_MAKE_REG |
            ACCESS_FS_MAKE_SOCK | ACCESS_FS_MAKE_FIFO | ACCESS_FS_MAKE_BLOCK |
            ACCESS_FS_MAKE_SYM
        )
        if self.abi >= 2:
            self.fs_handled |= ACCESS_FS_REFER
        if self.abi >= 3:
            self.fs_handled |= ACCESS_FS_TRUNCATE

        self.net_handled = 0
        if self.abi >= 4:
            self.net_handled = ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP

    def create_ruleset(self) -> int:
        if self.abi < 1:
            raise RuntimeError("Landlock LSM not active in kernel.")

        attr = LandlockRulesetAttr(
            handled_access_fs=self.fs_handled,
            handled_access_net=self.net_handled,
        )
        fd = self.libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.byref(attr),
            ctypes.c_size_t(ctypes.sizeof(attr)),
            ctypes.c_uint32(0),
        )
        if fd < 0:
            errno = ctypes.get_errno()
            raise OSError(errno, f"landlock_create_ruleset failed: errno={errno}")
        self.ruleset_fd = fd
        return fd

    def add_path_rule(self, path: str, access: int) -> bool:
        """Adds a path-beneath rule for directory or file."""
        if self.ruleset_fd < 0:
            raise RuntimeError("Ruleset not created yet.")

        try:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except OSError:
            return False  # skip non-existent optional paths

        # If regular file, strip directory-only flags
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                access &= ~(ACCESS_FS_READ_DIR | ACCESS_FS_REMOVE_DIR | ACCESS_FS_MAKE_DIR)
        except Exception:
            pass

        attr = LandlockPathBeneathAttr(
            allowed_access=access,
            parent_fd=fd,
        )
        ret = self.libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
            ctypes.c_int(self.ruleset_fd),
            ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
            ctypes.byref(attr),
            ctypes.c_uint32(0),
        )
        os.close(fd)
        return ret == 0

    def add_net_rule(self, port: int, access: int = ACCESS_NET_CONNECT_TCP) -> bool:
        """Adds TCP net port rule (ABI v4+)."""
        if self.abi < 4 or self.ruleset_fd < 0:
            return False
        attr = LandlockNetPortAttr(
            allowed_access=access,
            port=port,
        )
        ret = self.libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
            ctypes.c_int(self.ruleset_fd),
            ctypes.c_int(LANDLOCK_RULE_NET_PORT),
            ctypes.byref(attr),
            ctypes.c_uint32(0),
        )
        return ret == 0

    def restrict_self(self) -> bool:
        """Locks down the calling process with the configured ruleset."""
        if self.ruleset_fd < 0:
            raise RuntimeError("Ruleset not created yet.")

        if not set_no_new_privs():
            errno = ctypes.get_errno()
            raise OSError(errno, f"prctl(PR_SET_NO_NEW_PRIVS) failed: errno={errno}")

        ret = self.libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF),
            ctypes.c_int(self.ruleset_fd),
            ctypes.c_uint32(0),
        )
        os.close(self.ruleset_fd)
        self.ruleset_fd = -1
        if ret != 0:
            errno = ctypes.get_errno()
            raise OSError(errno, f"landlock_restrict_self failed: errno={errno}")
        return True


def run_sandboxed(cmd: List[str],
                  ro_paths: Optional[List[str]] = None,
                  rw_paths: Optional[List[str]] = None,
                  exec_paths: Optional[List[str]] = None,
                  allowed_ports: Optional[List[int]] = None,
                  timeout: float = 10.0) -> Dict[str, Any]:
    """
    Fork-exec helper executing cmd under pure-Python Landlock sandboxing.
    Uses os.fork() -> restrict_self() in child -> os.execvp().
    Returns dict with returncode, stdout, stderr, landlock_denied.
    """
    ro_paths = ro_paths or []
    rw_paths = rw_paths or []
    exec_paths = exec_paths or []
    allowed_ports = allowed_ports or []

    # Standard system paths needed for dynamic linker & libc
    system_ro = ["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/etc/ld.so.cache"]
    system_bin = ["/bin", "/usr/bin"]

    pipe_r, pipe_w = os.pipe()
    pipe_err_r, pipe_err_w = os.pipe()

    pid = os.fork()
    if pid == 0:
        # Child process
        os.close(pipe_r)
        os.close(pipe_err_r)
        os.dup2(pipe_w, 1)
        os.dup2(pipe_err_w, 2)
        os.close(pipe_w)
        os.close(pipe_err_w)

        try:
            sandbox = LandlockSandbox()
            sandbox.create_ruleset()

            # System libraries
            lib_acc = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR | ACCESS_FS_EXECUTE
            for p in system_ro:
                sandbox.add_path_rule(p, lib_acc)

            # System binaries: execute only if no strict exec allowlist
            bin_acc = (ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR) if exec_paths else (
                ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR | ACCESS_FS_EXECUTE
            )
            for p in system_bin:
                sandbox.add_path_rule(p, bin_acc)

            # Strict exec allowlist
            for p in exec_paths:
                sandbox.add_path_rule(p, ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE)

            # Read-only user paths
            for p in ro_paths:
                sandbox.add_path_rule(p, ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR)

            # Read-write user paths
            for p in rw_paths:
                sandbox.add_path_rule(p, sandbox.fs_handled)

            # TCP ports
            for port in allowed_ports:
                sandbox.add_net_rule(port)

            # Lock restrictions
            sandbox.restrict_self()

            os.execvp(cmd[0], cmd)
        except Exception as e:
            sys.stderr.write(f"[landlock-ctypes] Child error: {e}\n")
            sys.stderr.flush()
            os._exit(126 if "Permission denied" in str(e) else 1)

    # Parent process
    os.close(pipe_w)
    os.close(pipe_err_w)

    import select
    stdout_chunks = []
    stderr_chunks = []

    open_readers = [pipe_r, pipe_err_r]
    child_exit_status = None
    import time
    t0 = time.time()

    while open_readers:
        rlist, _, _ = select.select(open_readers, [], [], 0.05)
        for fd in rlist:
            data = os.read(fd, 4096)
            if not data:
                open_readers.remove(fd)
                os.close(fd)
            else:
                if fd == pipe_r:
                    stdout_chunks.append(data)
                elif fd == pipe_err_r:
                    stderr_chunks.append(data)

        if child_exit_status is None:
            try:
                rpid, status = os.waitpid(pid, os.WNOHANG)
                if rpid == pid:
                    child_exit_status = status
            except ChildProcessError:
                break

        if (time.time() - t0) > timeout:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
            break

    # Clean up any remaining open readers
    for fd in list(open_readers):
        try:
            os.close(fd)
        except OSError:
            pass

    if child_exit_status is None:
        try:
            _, child_exit_status = os.waitpid(pid, 0)
        except ChildProcessError:
            child_exit_status = 0

    returncode = os.waitstatus_to_exitcode(child_exit_status) if hasattr(os, "waitstatus_to_exitcode") else (child_exit_status >> 8)

    stdout = b"".join(stdout_chunks).decode("utf-8", errors="replace")
    stderr = b"".join(stderr_chunks).decode("utf-8", errors="replace")

    return {
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "landlock_denied": "Permission denied" in stderr or returncode == 126,
    }
