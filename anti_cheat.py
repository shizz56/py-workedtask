#!/usr/bin/env python3
"""Javelin Project - Python Anti-Cheat Monitor."""
from __future__ import annotations
import argparse, ctypes, os, platform, subprocess, sys, time
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

TAG = "[Javelin AntiCheat]"
EXIT_OK = 0
EXIT_DEBUGGER = 2
EXIT_SUSPICIOUS_PROCESS = 3

DEFAULT_SUSPICIOUS_PROCESSES: tuple[str, ...] = (
    "cheatengine", "cheatengine.exe", "cheatengine-x86_64.exe", "cheatengine-i386.exe",
    "ollydbg", "ollydbg.exe", "x64dbg", "x64dbg.exe", "x32dbg", "x32dbg.exe",
    "httpdebuggerui", "httpdebuggerui.exe", "ida", "ida.exe", "ida64", "ida64.exe",
    "scylla", "scylla.exe", "processhacker", "processhacker.exe", "ghidra", "ghidra.exe",
)

def _check_windows_debugger() -> bool:
    if platform.system().lower() != "windows":
        return False
    try:
        k32 = ctypes.windll.kernel32
        if k32.IsDebuggerPresent():
            return True
        remote = ctypes.c_int(0)
        if k32.CheckRemoteDebuggerPresent(k32.GetCurrentProcess(), ctypes.byref(remote)):
            return remote.value != 0
    except Exception:
        pass
    return False

def _check_linux_tracer_pid(status_path: Path = Path("/proc/self/status")) -> bool:
    if not status_path.exists():
        return False
    try:
        for line in status_path.read_text(errors="ignore").splitlines():
            if line.startswith("TracerPid:"):
                val = line.split(":", 1)[1].strip()
                return val.isdigit() and int(val) > 0
    except OSError:
        pass
    return False

def is_debugger_attached() -> bool:
    if sys.gettrace() is not None:
        return True
    mon = getattr(sys, "monitoring", None)
    if mon is not None:
        try:
            if any(mon.get_tool(i) is not None for i in range(6)):
                return True
        except Exception:
            pass
    if os.environ.get("PYDEVD_LOAD_VALUES_ASYNC") or os.environ.get("DEBUGPY_RUNNING"):
        return True
    return _check_windows_debugger() or _check_linux_tracer_pid()

def list_running_processes() -> List[str]:
    names: List[str] = []
    proc_dir = Path("/proc")
    if proc_dir.is_dir():
        for entry in proc_dir.iterdir():
            if entry.name.isdigit():
                try:
                    val = (entry / "comm").read_text(errors="ignore").strip()
                    if val:
                        names.append(val)
                except OSError:
                    pass
        if names:
            return names
    try:
        cmd = ["tasklist", "/FO", "CSV", "/NH"] if platform.system().lower() == "windows" else ["ps", "-eo", "comm="]
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            line = line.strip()
            if line.startswith('"'):
                names.append(line.split('"', 2)[1])
            elif line:
                names.append(os.path.basename(line))
    except Exception:
        pass
    return names

def find_suspicious_process(
    processes: Optional[Iterable[str]] = None,
    blacklist: Sequence[str] = DEFAULT_SUSPICIOUS_PROCESSES,
) -> Optional[str]:
    running = list_running_processes() if processes is None else list(processes)
    blocked = {b.lower() for b in blacklist}
    stems = {b[:-4].lower() if b.lower().endswith(".exe") else b.lower() for b in blacklist}
    for proc in running:
        norm = os.path.basename(proc.strip()).lower()
        if not norm:
            continue
        stem = norm[:-4] if norm.endswith(".exe") else norm
        if norm in blocked or stem in stems:
            return proc
    return None

def run_checks(
    processes: Optional[Iterable[str]] = None,
    blacklist: Sequence[str] = DEFAULT_SUSPICIOUS_PROCESSES,
    debugger_detected: Optional[bool] = None,
) -> None:
    if is_debugger_attached() if debugger_detected is None else debugger_detected:
        print(f"{TAG} Debugger detected. Exiting.", file=sys.stderr)
        sys.exit(EXIT_DEBUGGER)
    match = find_suspicious_process(processes=processes, blacklist=blacklist)
    if match is not None:
        print(f"{TAG} Suspicious process detected ({match}). Exiting.", file=sys.stderr)
        sys.exit(EXIT_SUSPICIOUS_PROCESS)

def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Javelin Project Anti-Cheat Monitor")
    p.add_argument("--watch", action="store_true")
    p.add_argument("--interval", type=float, default=2.0)
    args = p.parse_args(argv)
    print(f"{TAG} starting checks...")
    if not args.watch:
        run_checks()
        print(f"{TAG} All clear. Continue.")
        return EXIT_OK
    while True:
        run_checks()
        time.sleep(max(0.1, args.interval))

if __name__ == "__main__":
    raise SystemExit(main())
