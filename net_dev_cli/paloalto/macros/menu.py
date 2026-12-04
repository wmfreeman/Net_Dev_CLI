"""The Macros menu, and its settings: the allow list and the macro settings."""

import yaml

from net_dev_cli.runlog import log_only
from net_dev_cli.console import CANCEL, confirm, edit_value, menu, pick, print_table, stage
from net_dev_cli.config import SETTINGS, backup_of, edit_setting, save_settings
from net_dev_cli.paloalto.macros.gate import (
    ALLOWLIST_PATH, allow_entry_problem, allowlist_items, load_allowlist,
)
from net_dev_cli.paloalto.macros.record import import_session_log, record_macro
from net_dev_cli.paloalto.macros.run import run_macro
from net_dev_cli.paloalto.macros.edit import edit_macro, validate_macro, view_macros
from net_dev_cli.settings import revert_settings


def allow_list_menu():
    """Macros > Settings > Allow List: the commands macros may run. Each change is saved straight away,
    with the copy before it kept as macro_allowlist.yaml.bak (Revert Allow List)."""
    while True:
        stage('Allow List')
        try:
            items = allowlist_items()
        except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as e:
            print(f"Can't read {ALLOWLIST_PATH}: {getattr(e, 'strerror', None) or e}. Fix it by hand, or revert it.")
            items = None
        print(f"{ALLOWLIST_PATH}\nA macro command runs only if it starts with one of these. Each change is saved "
              f"straight away; the copy before it is {backup_of(ALLOWLIST_PATH).name}.")
        if items:
            print_table([{'#': str(n), 'Command': item['command'] or '(empty)', 'Note': item['note'] or '-',
                          'Problem': allow_entry_problem(item['command']) or '-'} for n, item in enumerate(items, 1)])
        elif items is not None:
            print("The allow list is empty - no macro command will run.")
        choice = menu('Allow List', ['Add a Command' if items is not None else None,
                                     'Remove Commands' if items else None, 'Revert Allow List'])
        if choice == '0':
            return
        if choice == '1':
            def parse_entry(text):
                command = ' '.join(text.split())
                problem = allow_entry_problem(command)
                if problem:
                    raise ValueError(f"Not allowed: {problem}.")
                if any(item['command'] == command for item in items):
                    raise ValueError("That's already in the list.")
                return command
            print("The first words of the commands to allow, as you'd type them, e.g. show system state")
            command = edit_value('Command', '', '', parse_entry, required=True)
            if command is CANCEL:
                continue
            note = edit_value('Note (what it shows)', '', '')
            if confirm(f"Allow macros to run '{command}' commands"):
                new = items + [{'command': command, 'note': '' if note is CANCEL else note}]
                if save_settings({}, {'allowed': new}, ALLOWLIST_PATH):
                    print(f"Added: {command}")
                    log_only(f"Macro allow list: added {command}")
            else:
                print("Nothing changed.")
        elif choice == '2':
            gone = pick('Remove', dict(enumerate(items, 1)), explicit=True)
            if gone and confirm(f"Remove {len(gone)} command(s) from the allow list? Macros using them stop running"):
                new = [item for item in items if not any(item is g for g in gone)]
                if save_settings({}, {'allowed': new}, ALLOWLIST_PATH):
                    print(f"Removed {len(gone)} command(s).")
                    log_only(f"Macro allow list: removed {', '.join(g['command'] for g in gone)}")
            else:
                print("Nothing changed.")
        else:
            revert_settings({}, ALLOWLIST_PATH)


def macro_settings(config):
    """Macros option 7: the allow list, and where macros are kept (saved in config.yml)."""
    setting = SETTINGS['macro_folder']
    while True:
        allow = load_allowlist(quiet=True)
        choice = menu('Macro Settings', [f"Allow List ({len(allow)} command(s))",
                                         f"{setting.key} [{setting.show(config.get(setting.key))}]"])
        if choice == '1':
            allow_list_menu()
        elif choice == '2':
            edit_setting(config, setting)
        else:
            return


def macros_menu(firewalls, config):
    """Palo Firewall Management option 9."""
    while True:
        choice = menu('Macros', ['View Macros', 'Edit Macro', 'Run Macro', 'Record Macro (SSH)',
                                 'Import Session Log', 'Validate Macro', 'Settings'])
        if choice == '1':
            view_macros(config)
        elif choice == '2':
            edit_macro(firewalls, config)
        elif choice == '3':
            run_macro(firewalls, config)
        elif choice == '4':
            record_macro(firewalls, config)
        elif choice == '5':
            import_session_log(firewalls, config)
        elif choice == '6':
            validate_macro(firewalls, config)
        elif choice == '7':
            macro_settings(config)
        else:
            return
