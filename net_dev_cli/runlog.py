"""The run log: everything shown on screen, and every answer typed (never the password)."""

import contextlib
import datetime
import re
import sys
import threading
import time

from net_dev_cli.paths import config_folder


# Run logs: <log_folder>/<YYYY-MM-DD_HHMMSS>.log, and each action's results table as
# <log name>_<HHMMSS>_<action>.csv. Only files named like these are ever pruned.
LOG_NAME = re.compile(r'^\d{4}-\d{2}-\d{2}_\d{6}(?:_\d{6}_[a-z0-9-]+\.csv|\.log)$')


class RunLog:
    """Copies everything printed to the screen, and every answer typed, to a log file, each line
    with a timestamp. Passwords are read with getpass, which never passes through here."""

    def __init__(self, path):
        self.path = path
        self.file = open(path, 'a', encoding='utf-8')
        self.lock = threading.Lock()
        self.partial = ''
        # Set by screen_only(): what's printed meanwhile isn't logged
        self.paused = False
        self.streams = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = (_Tee(stream, self) for stream in self.streams)

    def record(self, text):
        """Add text to the log only (not the screen). Lines are written once they're complete."""
        with self.lock:
            if self.file.closed:
                return
            self.partial += text
            *lines, self.partial = self.partial.split('\n')
            for line in lines:
                self.file.write(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}  {line}\n")
            self.file.flush()

    def close(self):
        sys.stdout, sys.stderr = self.streams
        if self.partial:
            self.record('\n')
        with self.lock:
            self.file.close()


class _Tee:
    """A stand-in for sys.stdout or sys.stderr that also writes to the run log."""

    def __init__(self, stream, log):
        self.stream, self.log = stream, log

    def write(self, text):
        self.stream.write(text)
        if not self.log.paused:
            self.log.record(text)
        return len(text)

    def flush(self):
        self.stream.flush()

    def __getattr__(self, name):
        return getattr(self.stream, name)


LOG = None


def log_only(text):
    """Write a line to the run log without showing it."""
    if LOG:
        LOG.record(text + '\n')


@contextlib.contextmanager
def screen_only():
    """Show what's printed inside the block without writing it to the run log (log search results)."""
    if LOG:
        LOG.paused = True
    try:
        yield
    finally:
        if LOG:
            LOG.paused = False


def start_log(config):
    """Open this run's log file and prune logs older than log_retention_days. Returns the RunLog, or
    None if the folder can't be written to (the tool carries on without a log)."""
    folder = config_folder(config['log_folder'])
    try:
        folder.mkdir(parents=True, exist_ok=True)
        days = config['log_retention_days']
        if days:
            cutoff = time.time() - days * 86400
            for old in folder.iterdir():
                if LOG_NAME.match(old.name) and old.stat().st_mtime < cutoff:
                    old.unlink()
        log = RunLog(folder / f"{datetime.datetime.now():%Y-%m-%d_%H%M%S}.log")
    except OSError as e:
        print(f"WARNING: can't write the log file in {folder} ({e.strerror}) - carrying on without one.")
        return None
    print(f"Logging to {log.path}")
    return log
