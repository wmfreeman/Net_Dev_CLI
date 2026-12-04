"""Temporary capture files: deleted when finished with or at exit, and purged at the next start if a
run didn't get to."""

import contextlib
import os
import re
import secrets
import tempfile
from pathlib import Path


# Temporary files - a macro recording's capture of the SSH session - live in TEMP, never next to the
# tool. Each is deleted when its work is done, when the tool exits or its window closes, and (for one
# left by a run that was killed) at the next start. Anything kept goes to the log folder.
TEMP_DIR = Path(tempfile.gettempdir()) / 'Net_Dev_CLI'
TEMP_NAME = re.compile(r'^capture-(\d+)-[0-9a-f]+\.raw$')
TEMP_FILES = set()


def pid_running(pid):
    """Whether process pid is still running. True when it can't be told, so a file is never taken
    from a run that's still going."""
    if pid == os.getpid() or os.name != 'nt':
        return True
    import ctypes
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    handle = kernel32.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    try:
        code = ctypes.c_ulong()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return True
        return code.value == 259   # STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def purge_stale_temp():
    """Delete capture files left in TEMP by a run of the tool that has ended (killed, or a power loss)."""
    try:
        paths = list(TEMP_DIR.iterdir())
    except OSError:
        return
    for path in paths:
        match = TEMP_NAME.match(path.name)
        if match and not pid_running(int(match[1])):
            with contextlib.suppress(OSError):
                path.unlink()


def remove_temp(path):
    """Delete a temporary file. One that can't be deleted yet (still open) stays listed for the next
    cleanup, and the start-up purge catches it if the tool ends first."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        return
    TEMP_FILES.discard(path)


@contextlib.contextmanager
def temp_capture():
    """A new, empty capture file in TEMP for one recording; deleted when the block ends, however it ends."""
    TEMP_DIR.mkdir(parents=True, exist_ok=True)
    path = TEMP_DIR / f"capture-{os.getpid()}-{secrets.token_hex(4)}.raw"
    path.open('xb').close()
    TEMP_FILES.add(path)
    try:
        yield path
    finally:
        remove_temp(path)


def cleanup_temp_files():
    """Delete this run's temporary files: at exit, or when the console window closes."""
    for path in list(TEMP_FILES):
        remove_temp(path)
