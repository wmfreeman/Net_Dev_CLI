"""Where the tool's files are: its folder (the EXE's, or the repo's when run from source), the files
bundled into the EXE, and paths in config.yml relative to the tool's folder."""

import os
import sys
from pathlib import Path


# Built into an EXE by PyInstaller (build_exe.ps1): config.yml lives in a config folder next to
# the EXE, and the skeleton is unpacked with the bundled code into sys._MEIPASS
FROZEN = getattr(sys, 'frozen', False)
BASE_DIR = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent.parent
BUNDLE_DIR = Path(getattr(sys, '_MEIPASS', BASE_DIR))
CONFIG_PATH = BASE_DIR / 'config' / 'config.yml'
SKELETON_PATH = BUNDLE_DIR / 'config' / 'skeleton_config.yml'
# verify_ssl false: each firewall's certificate, trusted the first time it connects (check_certificates)
CERTS_PATH = BASE_DIR / 'config' / 'known_certs.txt'

APP_TITLE = 'Net_Dev_CLI'


def config_folder(value):
    """A folder named in config.yml: environment variables (%USERPROFILE%) and ~ are expanded,
    and a relative path is relative to the tool's folder (the EXE's folder when frozen)."""
    path = Path(os.path.expandvars(os.path.expanduser(str(value))))
    return path if path.is_absolute() else BASE_DIR / path
