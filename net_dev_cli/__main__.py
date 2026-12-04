"""Start the tool: poetry run python -m net_dev_cli. The EXE (build_exe.ps1) starts here too."""
import os
import sys

from net_dev_cli.app import main
from net_dev_cli.ssh import ASKPASS_ENV, askpass_main

if __name__ == '__main__':
    if ASKPASS_ENV in os.environ:
        # Started by ssh to answer a prompt during Connect via SSH - not a new run of the tool
        sys.exit(askpass_main(sys.argv[1:]))
    sys.exit(main())
