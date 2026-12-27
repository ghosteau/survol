"""Stops a test that goes wrong before it fills the computer's memory.

The test then ends with a MemoryError, and the computer stays usable.
"""

import os
import sys

GIGABYTE = 1 << 30
LIMIT = 2 * GIGABYTE
LIMIT_WITH_SCANNERS = 6 * GIGABYTE  # semgrep needs a lot


def limit_memory(size: int) -> None:
    """Hold this program to this many bytes. On Windows that includes all the programs it starts, together."""
    if sys.platform == "win32":
        limit_on_windows(size)
    elif sys.platform == "linux":
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (size, resource.getrlimit(resource.RLIMIT_AS)[1]))


def limit_on_windows(size: int) -> None:
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [
            ("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64), ("flags", wintypes.DWORD),
            ("smallest_set", ctypes.c_size_t), ("largest_set", ctypes.c_size_t), ("processes", wintypes.DWORD),
            ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD), ("scheduling", wintypes.DWORD),
        ]

    class Extended(ctypes.Structure):
        _fields_ = [
            ("basic", Basic), ("io", ctypes.c_uint64 * 6), ("process_memory", ctypes.c_size_t),
            ("job_memory", ctypes.c_size_t), ("peak_process", ctypes.c_size_t), ("peak_job", ctypes.c_size_t),
        ]

    windows = ctypes.WinDLL("kernel32", use_last_error=True)
    windows.CreateJobObjectW.restype = windows.GetCurrentProcess.restype = wintypes.HANDLE
    windows.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    windows.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    windows.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]

    limits = Extended(job_memory=size)
    limits.basic.flags = 0x200  # JOB_OBJECT_LIMIT_JOB_MEMORY
    job = windows.CreateJobObjectW(None, None)  # stays open for as long as this program runs
    extended_limits = 9  # JobObjectExtendedLimitInformation
    if not (job and windows.SetInformationJobObject(job, extended_limits, ctypes.byref(limits), ctypes.sizeof(limits))
            and windows.AssignProcessToJobObject(job, windows.GetCurrentProcess())):
        raise ctypes.WinError(ctypes.get_last_error())


def limit_tests() -> None:
    if not os.environ.get("SURVOL_REAL_SCANNERS"):
        limit_memory(LIMIT)
    elif sys.platform == "win32":  # Linux counts memory that the scanners only reserve
        limit_memory(LIMIT_WITH_SCANNERS)
