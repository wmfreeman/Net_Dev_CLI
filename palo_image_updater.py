"""The tool is now the net_dev_cli package. Start it with:  poetry run python -m net_dev_cli

This file only starts it under the old command, so a clone that updates itself (Check for Tool
Updates) keeps working with the command it used before. It will be removed."""
import runpy

if __name__ == '__main__':
    print("palo_image_updater.py has moved - start the tool with:  poetry run python -m net_dev_cli\n")
    runpy.run_module('net_dev_cli', run_name='__main__', alter_sys=True)
