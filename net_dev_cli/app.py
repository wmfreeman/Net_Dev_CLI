"""The Main Menu, Check for Tool Updates, and what happens when the console window closes."""

import contextlib
import os
import re
import subprocess
import traceback

import urllib3

from net_dev_cli import runlog
from net_dev_cli.paths import APP_TITLE, BASE_DIR, CERTS_PATH, FROZEN
from net_dev_cli.state import ACTIVITY, CONNECTION, IdleDisconnect
from net_dev_cli.runlog import log_only, start_log
from net_dev_cli.console import ask, confirm, menu, stage
from net_dev_cli.tempfiles import cleanup_temp_files, purge_stale_temp
from net_dev_cli.devices import DEVICES, load_data_menu, view_devices, write_data_file
from net_dev_cli.config import ConfigLoadError, load_config
from net_dev_cli.paloalto.macros.record import restore_console_modes
from net_dev_cli.settings import settings_menu
from net_dev_cli.paloalto.menu import manage_devices
from net_dev_cli.paloalto.connection import connect, disconnect

REPO_URL = 'https://github.com/wmfreeman/Net_Dev_CLI'
GIT_TIMEOUT = 60
# A change to either means the dependencies need reinstalling after an update
DEPENDENCY_FILES = ('pyproject.toml', 'poetry.lock')

# Closing the console window: Windows ends the process about 5 seconds later, so each logout gets
# this many seconds, after waiting at most CLOSE_LOCK_WAIT for a request already in flight
CLOSE_LOGOUT_TIMEOUT = 3
CLOSE_LOCK_WAIT = 1


def watch_console_close():
    """Windows: closing the console window (or signing out, or shutting down) runs Disconnect before
    the process ends. Windows allows about 5 seconds, so each logout gets CLOSE_LOGOUT_TIMEOUT."""
    if os.name != 'nt':
        return
    import ctypes
    from ctypes import wintypes
    close_events = {2, 5, 6}  # CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
    def handler(event):
        # A recording in progress changed the console's modes; give the console back as it was
        if event == 1 or event in close_events:
            with contextlib.suppress(BaseException):
                restore_console_modes()
        if event not in close_events:
            return False  # Ctrl+C and Ctrl+Break: Python's own handler (KeyboardInterrupt)
        # Temporary files first: it's quick, and the logouts can use most of the time Windows allows
        with contextlib.suppress(BaseException):
            cleanup_temp_files()
        try:
            disconnect('window closed', CLOSE_LOGOUT_TIMEOUT, CLOSE_LOCK_WAIT, quiet=True)
        except BaseException:
            pass
        return False
    global _CLOSE_HANDLER
    # Kept referenced for as long as the tool runs
    _CLOSE_HANDLER = handler
    ctypes.windll.kernel32.SetConsoleCtrlHandler(handler, True)


_CLOSE_HANDLER = None


def git(*args):
    """Run git in this tool's folder. Never prompts in the terminal: if the repo needs credentials,
    they come from the Git Credential Manager like any other git command."""
    env = {**os.environ, 'GIT_TERMINAL_PROMPT': '0'}
    return subprocess.run(['git', '-C', str(BASE_DIR), *args], capture_output=True, text=True,
                          timeout=GIT_TIMEOUT, env=env)


def check_tool_updates():
    """Main Menu option 8: fetch from the repo it was cloned from, list any new commits, and offer to pull them."""
    stage('Check for updates')
    if FROZEN:
        print(f"This is the standalone EXE, which can't update itself.\n"
              f"Get the latest version from {REPO_URL}, or build a new EXE from it with build_exe.ps1.")
        return
    if not (BASE_DIR / '.git').exists():
        print(f"This copy wasn't installed with git clone, so it can't update itself.\n"
              f"Get the latest version from {REPO_URL}")
        return
    try:
        # The repo this clone actually fetches from, shown without any credentials in its URL
        remote = re.sub(r'//[^/@]*@', '//', git('ls-remote', '--get-url').stdout.strip())
        print(f"Checking {remote or 'the remote repo'}...")
        fetch = git('fetch', '--quiet')
        if fetch.returncode:
            print(f"Could not reach the repo: {fetch.stderr.strip()}")
            return
        upstream = git('rev-parse', '--abbrev-ref', '@{upstream}')
        if upstream.returncode:
            print("This branch doesn't track a remote branch, so there's nothing to compare against.")
            return
        upstream = upstream.stdout.strip()
        new = git('log', '--format=%h  %ad  %s', '--date=short', f"HEAD..{upstream}").stdout.splitlines()
        if not new:
            print(f"Up to date with {upstream}.")
            return

        print(f"\n{len(new)} update(s) available on {upstream}:")
        for line in new:
            print(f"  {line}")
        changed = git('diff', '--name-only', 'HEAD', upstream).stdout.split()
        print()
        if not confirm("Download and apply them now?"):
            return
        # Fast-forward only: never merges over local edits or local commits
        pull = git('pull', '--ff-only', '--quiet')
        if pull.returncode:
            print(f"Update failed: {pull.stderr.strip()}")
            print("This usually means files in this folder were changed locally. "
                  "Nothing was overwritten.")
            return
    except FileNotFoundError:
        print("git isn't installed, or isn't on PATH.")
        return
    except subprocess.TimeoutExpired:
        print(f"git didn't finish within {GIT_TIMEOUT}s.")
        return

    print("Updated.")
    if any(name in changed for name in DEPENDENCY_FILES):
        print("The dependencies changed - run 'poetry install' before starting the tool again.")
    print("Exit and start the tool again to use the new version.")




def main():
    """Returns the exit code."""
    try:
        try:
            config = load_config()
        except ConfigLoadError as e:
            print(f"\nThe tool can't start: {e}")
            if FROZEN:
                # Started by double-click, the window would close before the message could be read
                ask("\nPress Enter to close this window.")
            return 1
        # The run's settings, for what reads them outside a menu (Disconnect, the CSV writer)
        CONNECTION.config = config
        runlog.LOG = start_log(config)
        purge_stale_temp()
        if config['verify_ssl'] is False:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            print(f"verify_ssl is false - certificates aren't checked against a CA. Each firewall's is trusted the "
                  f"first time it connects, and has to match every time after ({CERTS_PATH.name}).")
        watch_console_close()
        while True:
            try:
                # Manage Devices and Disconnect only while firewalls are connected
                connected = bool(CONNECTION.firewalls)
                choice = menu(f"{APP_TITLE} - Main Menu", [
                    'Connect to Device(s)',
                    f"Manage Devices ({CONNECTION.connected} connected)" if connected else None,
                    'Disconnect' if connected else None,
                    'Load Local Data File',
                    'Write Local Data File',
                    'View Devices' if len(DEVICES) else None,
                    'Settings',
                    'Check for Tool Updates',
                ], zero='Exit')
                if choice == '1':
                    connect(config)
                elif choice == '2':
                    manage_devices(config)
                elif choice == '3':
                    disconnect('Disconnect')
                elif choice == '4':
                    # Just a one-line summary; View Devices shows them
                    load_data_menu(config)
                elif choice == '5':
                    write_data_file(config)
                elif choice == '6':
                    view_devices()
                elif choice == '7':
                    settings_menu(config)
                elif choice == '8':
                    check_tool_updates()
                else:
                    break
            except IdleDisconnect:
                # The idle timeout disconnected while at the Main Menu or in one of its options
                print("Disconnected by the application idle timeout - back to the Main Menu.")
                ACTIVITY.disconnected.clear()
    except KeyboardInterrupt:
        print()
    except Exception:
        if not FROZEN:
            # Python prints the traceback once the log is closed, so record it here
            log_only(traceback.format_exc())
            disconnect('the tool stopped with an error')
            raise
        # Started by double-click, the console window would close before the error could be read
        traceback.print_exc()
        disconnect('the tool stopped with an error')
        ask("\nThe tool stopped with an error. Press Enter to close this window.")
    finally:
        # Exit, Ctrl+C or an error: log out of anything still connected before the tool ends
        try:
            disconnect('exit')
        except BaseException:
            log_only(f"Disconnect at exit stopped: {traceback.format_exc()}")
        cleanup_temp_files()
        if runlog.LOG:
            runlog.LOG.close()
            runlog.LOG = None
