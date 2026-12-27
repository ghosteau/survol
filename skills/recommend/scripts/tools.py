"""Starts outside programs without trusting the project being scanned."""

import os
import signal
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

DEFAULT_TIMEOUT = 300
LONGEST_ANSWER = 100_000_000  # bytes: understanding it takes four times as much memory

# Laid over the environment of every program Survol starts.
SAFE_ENVIRONMENT = {
    # Windows otherwise looks for programs in the current folder first.
    "NoDefaultCurrentDirectoryInExePath": "1",
    # A project's own git settings can name a program to run on `git status`.
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "core.fsmonitor",
    "GIT_CONFIG_VALUE_0": "false",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
    "GH_PROMPT_DISABLED": "1",
    "BETTERLEAKS_VALIDATE": "false",
    "BETTERLEAKS_ANALYZE": "false",
    "SEMGREP_SEND_METRICS": "off",
    "PYTHONUTF8": "1",
}


@dataclass
class ToolResult:
    status: str  # "ok" (it ran, whatever the exit code), "missing", "timed_out" or "too_long"
    code: int | None = None
    stdout: str = ""
    stderr: str = ""


def is_inside(path: Path, folder: Path) -> bool:
    return path == folder or folder in path.parents


def find_tool(name: str, project: Path) -> str | None:
    """Find a program on PATH, never one that belongs to the project."""
    project = project.resolve()
    if os.path.isabs(name):
        candidates = [Path(name)]
    else:
        # Only .exe on Windows: batch files reinterpret their arguments.
        file_name = f"{name}.exe" if os.name == "nt" else name
        folders = os.environ.get("PATH", "").split(os.pathsep)
        candidates = [Path(folder, file_name) for folder in folders if os.path.isabs(folder)]
    for candidate in candidates:
        if is_inside(candidate.parent.resolve(), project):
            continue
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def stop(process: subprocess.Popen) -> None:
    """Stop a program and everything it started."""
    if os.name == "nt":
        subprocess.run(
            [os.path.join(os.environ["SystemRoot"], "System32", "taskkill.exe"),
             "/F", "/T", "/PID", str(process.pid)],
            capture_output=True,
        )
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass  # it has just ended


def collect(stream: BinaryIO, pieces: list[bytes], give_up: Callable[[], None]) -> None:
    """Keep what a program writes. One that never stops would fill the computer's memory."""
    size = 0
    while piece := stream.read1(1 << 16):
        size += len(piece)
        if size > LONGEST_ANSWER:
            pieces.clear()
            give_up()
            return
        pieces.append(piece)


def wait_for(readers: list[threading.Thread], deadline: float) -> bool:
    """Have they all finished by then?"""
    for reader in readers:
        reader.join(max(0.0, deadline - time.monotonic()))
    return not any(reader.is_alive() for reader in readers)


def as_text(pieces: list[bytes]) -> str:
    return b"".join(pieces).decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def run_tool(args: list[str], project: Path, timeout: float = DEFAULT_TIMEOUT,
             settings: dict[str, str] | None = None) -> ToolResult:
    """Run a program in the project. `settings` are extra environment variables for it."""
    program = find_tool(args[0], project)
    if program is None:
        return ToolResult("missing")
    process = subprocess.Popen(
        [program, *args[1:]],
        cwd=project,
        env={**os.environ, **SAFE_ENVIRONMENT, **(settings or {})},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout
    too_long = threading.Event()

    def give_up() -> None:
        too_long.set()
        stop(process)

    streams = {process.stdout: [], process.stderr: []}
    readers = [threading.Thread(target=collect, args=(*each, give_up), daemon=True) for each in streams.items()]
    for reader in readers:
        reader.start()
    is_late = not wait_for(readers, deadline)
    try:
        process.wait(max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        is_late = True
    if is_late:
        stop(process)
        process.wait()
    # A program that it left behind can keep them waiting. They end when that one does.
    if wait_for(readers, time.monotonic() + 3):
        for stream in streams:
            stream.close()
    if too_long.is_set():
        return ToolResult("too_long")
    if is_late:
        return ToolResult("timed_out")
    return ToolResult("ok", process.returncode, *map(as_text, streams.values()))


def why_failed(name: str, result: ToolResult, good_codes: tuple[int, ...]) -> str | None:
    """Say in plain words why a tool gave no usable answer, or None if it did."""
    if result.status == "missing":
        return f"{name} isn't installed"
    if result.status == "timed_out":
        return f"{name} took too long and was stopped"
    if result.status == "too_long":
        return f"{name} found more than Survol can read, for example in a log full of keys, and was stopped"
    if result.code not in good_codes:
        return f"{name} stopped with an error (exit code {result.code})"
    return None
