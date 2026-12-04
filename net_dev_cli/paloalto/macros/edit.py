"""View, Edit, Delete and Validate Macro."""

import os
import sys
import xml.etree.ElementTree as ET

from net_dev_cli.state import ACTIVITY
from net_dev_cli.runlog import log_only, screen_only
from net_dev_cli.console import CANCEL, EDIT_HINT, confirm, edit_value, menu, pick, print_table, stage
from net_dev_cli.tempfiles import temp_capture
from net_dev_cli.config import Setting
from net_dev_cli.ssh import SshLaunchError, ssh_host, ssh_launch, ssh_target
from net_dev_cli.paloalto.macros.parse import (
    MACRO_BLOCKED, MACRO_OK, command_cli, command_xml, recorded_commands, source_text,
)
from net_dev_cli.paloalto.macros.gate import (
    MACRO_MAX_VALUE, MACRO_VALUE, MACRO_VALUE_CHARS, check_macro_command, load_allowlist,
)
from net_dev_cli.paloalto.macros.store import (
    Macro, MacroKeyError, choose_macros, load_macros, log_pointer, log_validation, macro_file_name,
    macro_folder, macro_key, macro_name_problem, macro_problems, macro_rows, now_text, validated_text,
    write_macro,
)
from net_dev_cli.paloalto.macros.record import (
    ReplaySession, evaluate_recorded, record_session, reference_lines,
)
from net_dev_cli.paloalto.macros.run import short_value


def delete_macros(chosen):
    """Delete macros after a confirmation. Each file is kept as <name>.yaml.bak, so a delete can be undone."""
    print("To delete:")
    for macro in chosen:
        print(f"  {macro.name} - {macro.path}")
    if not confirm(f"Delete {len(chosen)} macro(s)? Each file is kept as <file>.bak"):
        print("Nothing deleted.")
        return
    for macro in chosen:
        try:
            os.replace(macro.path, macro.path.with_name(macro.path.name + '.bak'))
        except OSError as e:
            print(f"Couldn't delete {macro.name}: {e.strerror or e}")
            continue
        print(f"Deleted {macro.name}.")
        log_only(f"Macro {macro.name} ({macro.path.name}) deleted")


def view_macros(config):
    """Macros option 1: every macro in the macro folder; pick some to delete."""
    while True:
        macros = load_macros(config)
        stage('View Macros')
        allow = load_allowlist(quiet=True)
        print(f"Macro folder: {macro_folder(config)}. Only a validated macro runs: recorded here, or validated "
              f"with Validate Macro (you run each command on a live firewall).")
        if not macros:
            print("No macros yet - record one with Record Macro (SSH), or import a raw session log.")
            return
        print_table(macro_rows(macros, allow))
        choice = menu('View Macros', ['Delete Macros'])
        if choice == '0':
            return
        print()
        chosen = pick('Delete', dict(enumerate(macros, 1)), explicit=True)
        if chosen:
            delete_macros(chosen)
        else:
            print("Nothing changed.")


def macro_value_parse(text):
    value = text.strip()
    if not value:
        raise ValueError("A value can't be empty.")
    if not MACRO_VALUE.match(value):
        raise ValueError(f"That has a character that isn't allowed - only {MACRO_VALUE_CHARS}.")
    if len(value) > MACRO_MAX_VALUE:
        raise ValueError(f"A value can be up to {MACRO_MAX_VALUE} characters.")
    return value


class MacroEditor:
    """Edit Macro: the command stack (remove, move, change a value, add by recording), the name and
    description, or delete it. Changes are kept until Save Changes, which refuses while any command
    fails the tool's checks. Keywords can't be edited - a command with different keywords is recorded
    again - so a command's CLI and XML always stay in step.

    A validated macro stays validated when nothing unrun goes into it: removing, moving, renaming, or
    adding commands by recording (you ran those live). Changing a value puts a command in that nobody
    has run, so the macro is saved not validated, and has to go through Validate Macro."""

    def __init__(self, macro, firewalls, config):
        self.macro, self.firewalls, self.config = macro, firewalls, config
        self.name, self.description = macro.name, macro.description
        # changed: its value was changed here, so nobody has run it as it is now
        self.commands = [dict(command, changed=False) for command in macro.commands]
        self.changed = False

    def run(self):
        while True:
            title = (f"Edit Macro: {self.name}" + ('' if self.macro.stamped else ' - not validated')
                     + (' - not saved' if self.changed else ''))
            choice = menu(title, [f"Commands ({len(self.commands)})", 'Name and Description', 'Delete Macro',
                                  'Save Changes' if self.changed else None])
            if choice == '1':
                self.commands_menu()
            elif choice == '2':
                self.rename()
            elif choice == '3':
                if self.changed:
                    print("Save Changes, or leave without saving, first.")
                    continue
                delete_macros([self.macro])
                return
            elif choice == '4':
                if self.save():
                    return
            else:
                if self.changed and not confirm("Leave without saving? The changes are lost"):
                    continue
                return

    def command_rows(self, allow):
        rows = []
        for number, command in enumerate(self.commands, 1):
            status, reason = check_macro_command(command, allow)
            state = 'Passes the checks' if status == MACRO_OK else f"{status} - {reason}"
            if command['changed']:
                state += ' (value changed - the macro needs validating once saved)'
            rows.append({'#': str(number), 'Command': command['cli'], 'Status': state})
        return rows

    def commands_menu(self):
        while True:
            allow = load_allowlist(quiet=True)
            stage(f"Commands: {self.name}")
            if self.commands:
                print_table(self.command_rows(allow))
            else:
                print("No commands - add some by recording.")
            choice = menu('Commands', ['Remove Commands' if self.commands else None,
                                       'Move a Command' if len(self.commands) > 1 else None,
                                       'Change a Value' if self.commands else None,
                                       'Add Commands by Recording (SSH)'])
            if choice == '0':
                return
            numbered = dict(enumerate(self.commands, 1))
            if choice == '1':
                gone = pick('Remove', numbered, explicit=True)
                if gone:
                    self.commands = [c for c in self.commands if not any(c is g for g in gone)]
                    self.changed = True
                    print(f"Removed {len(gone)} command(s).")
            elif choice == '2':
                self.move(numbered)
            elif choice == '3':
                self.change_value(numbered)
            else:
                fw, added = record_session(self.firewalls, self.config)
                if added:
                    self.commands += [dict(command, changed=False) for command in added]
                    self.changed = True
                    print(f"\nAdded {len(added)} command(s) at the end - Move a Command puts them elsewhere.")

    def move(self, numbered):
        chosen = pick('Move', numbered, single=True)
        if not chosen:
            return
        setting = Setting('position', 'number', 1, '', 1, len(self.commands))
        position = edit_value(f"New position (1-{len(self.commands)})", 1, 1, setting.parse)
        if position is CANCEL:
            return
        command = chosen[0]
        rest = [c for c in self.commands if c is not command]
        rest.insert(position - 1, command)
        if rest != self.commands:
            self.commands = rest
            self.changed = True
            print(f"Moved to #{position}.")

    def change_value(self, numbered):
        chosen = pick('Change a value in', numbered, single=True)
        if not chosen:
            return
        command = chosen[0]
        status, reason = check_macro_command(command, load_allowlist(quiet=True))
        if status != MACRO_OK:
            # Its XML has to be readable and in the plain form for a value to be changed safely
            print(f"Only a command that passes the checks can be changed - this one is {status} ({reason}). "
                  + ("Add it to the allow list first, or record" if status == MACRO_BLOCKED else "Remove it, or record")
                  + " the command you want.")
            return
        element = ET.fromstring(command['xml'])
        values = [item for item in element.iter() if (item.text or '').strip()]
        if not values:
            print("This command has no values to change. Its keywords can't be edited - record the command "
                  "you want instead, and remove this one.")
            return
        print()
        for number, item in enumerate(values, 1):
            print(f"  {number} - {item.tag}: {item.text.strip()}")
        which = pick('Value', dict(enumerate(values, 1)), single=True)
        if not which:
            return
        item = which[0]
        current = item.text.strip()
        new = edit_value(item.tag, current, current, macro_value_parse)
        if new is CANCEL or new == current:
            print("No change.")
            return
        item.text = new
        command['xml'] = command_xml(element)
        command['cli'] = command_cli(element)
        command['changed'] = True
        self.changed = True
        print(f"Changed: {command['cli']} - once saved, the macro has to be validated (Validate Macro) before it runs.")

    def rename(self):
        macros = load_macros(self.config)
        folder = self.macro.path.parent

        def parse_name(text):
            name = ' '.join(text.split())
            problem = macro_name_problem(name, macros, folder, keep=next((m for m in macros if m.path == self.macro.path), None))
            if problem:
                raise ValueError(f"Not that name: {problem}.")
            return name
        print(EDIT_HINT)
        name = edit_value('Macro name', self.name, self.name, parse_name, required=True)
        if name is CANCEL:
            return
        description = edit_value('Description', self.description, self.description)
        if description is CANCEL:
            description = self.description
        if (name, description) != (self.name, self.description):
            self.name, self.description = name, description
            self.changed = True

    def save(self):
        allow = load_allowlist(quiet=True)
        if not self.commands:
            print("Not saved: a macro needs at least one command.")
            return False
        updated = Macro(self.macro.path, {'commands': self.commands})
        failing = [str(number) for number, _, _ in macro_problems(updated, allow)]
        if failing:
            print(f"Not saved: command(s) {', '.join(failing)} fail the tool's checks - remove them, or add the "
                  f"command to the allow list (Macros > Settings), first.")
            return False
        value_changed = any(c['changed'] for c in self.commands)
        # Validated stays validated only if the macro was, and nothing unrun went into it
        validated = self.macro.validated if self.macro.stamped and not value_changed else None
        old = self.macro.path
        path = old if self.name == self.macro.name else old.with_name(macro_file_name(self.name))
        updated = Macro(path, {'name': self.name, 'description': self.description,
                               'recorded': self.macro.recorded, 'modified': now_text(),
                               'commands': [{'cli': c['cli'], 'xml': c['xml']} for c in self.commands]})
        try:
            write_macro(updated, path, validated)
            if path != old and old.exists():
                os.replace(old, old.with_name(old.name + '.bak'))
        except OSError as e:
            print(f"Not saved: {e.strerror or e}.")
            return False
        if validated:
            print(f"Saved {self.name} to {path} - still validated.")
        else:
            print(f"Saved {self.name} to {path} - not validated" + (" (a value changed)" if value_changed else '')
                  + ": it can't run until you validate it (Macros > Validate Macro).")
        log_only(f"Macro {self.name} ({path.name}) saved: {len(self.commands)} command(s), "
                 + ('validated' if validated else 'not validated'))
        self.macro, self.changed = updated, False
        for command in self.commands:
            command['changed'] = False
        return True


def reply_problem(response):
    """Why a recorded reply isn't a successful one, or None."""
    if not response:
        return "no reply was recorded for it"
    try:
        element = ET.fromstring(response)
    except ET.ParseError:
        return "its reply can't be read"
    if element.get('status') != 'success':
        message = ' '.join(''.join(element.itertext()).split())
        return f"the firewall answered with an error ({short_value(message, 120) or element.get('status')})"
    return None


def replay_results(macro, text, allow, session):
    """Compare a replay's capture with the macro: ([table rows], [(number, cli, why)] problems,
    [(number, reference lines)]). Each command run has to show, in order, as typed at an operational
    prompt, with its parser line and XML passing every check, the XML exactly the macro's, and a
    successful reply. A command not run (the replay stopped) is a problem too."""
    found, refused = recorded_commands(text)
    rows, problems, references = [], [], []
    for number, command in enumerate(macro.commands, 1):
        why = None
        if number > session.submitted:
            why = f"not run - {session.stopped or 'the replay stopped'}"
        elif number > len(found):
            why = "no XML request was recorded for it" + (f" - the CLI said: {refused[0][1]}" if refused else '')
        else:
            record = found[number - 1]
            status, reason, recorded = evaluate_recorded(record, allow)
            if status != MACRO_OK:
                why = reason
            elif record['typed'] != command['cli']:
                why = f"the firewall echoed '{record['typed']}', not the command typed"
            elif recorded != command:
                why = f"the firewall's XML for it ({recorded['xml']}) isn't the macro's XML ({command['xml']})"
            else:
                why = reply_problem(record['response'])
            references.append((number, reference_lines(record['response'])))
        if why:
            problems.append((number, command['cli'], why))
        rows.append({'#': str(number), 'Command': command['cli'],
                     'Result': f"FAILED - {why}" if why else "Matches - the firewall sent the macro's XML"})
    if len(found) > session.submitted:
        problems.append(('', '', f"{len(found) - session.submitted} more request(s) were recorded than commands run"))
    for typed, message in refused:
        problems.append(('', typed, f"the CLI refused it ({message})"))
    return rows, problems, references


def validate_macro(firewalls, config):
    """Macros option 6: validate one macro. The tool's checks come first (fixed rules, allow list).
    Then you run every command, one at a time, on a live firewall over SSH (ReplaySession): the tool
    types each one, you press Enter and see its reply. Each has to match the macro exactly; once all do,
    and you confirm, the macro is stamped validated. A failure is logged, and takes away an earlier
    validation."""
    macros = load_macros(config)
    allow = load_allowlist()
    stage('Validate Macro')
    chosen = choose_macros(macros, 'Validate', allow, single=True)
    if not chosen:
        return
    macro = chosen[0]
    label = f"{macro.name} ({macro.path.name})"
    stage(f"Validate Macro: {macro.name}")
    problems = macro_problems(macro, allow)
    if problems:
        number, cli, why = problems[0]
        log_validation(label, problems)
        print(f"Not validated: {len(problems)} command(s) fail the tool's checks - the first, #{number} {cli}: {why}.")
        print(f"What failed is in {log_pointer()}. Remove them under Edit Macro, or add the command to the allow "
              f"list (Macros > Settings), then validate again.")
        return
    try:
        macro_key()
    except MacroKeyError as e:
        print(f"Not validated: {e}.")
        return
    print(f"{len(macro.commands)} command(s). On the firewall you pick, the tool types each one for you: press "
          f"Enter to run it and check its reply, or Esc to cancel. Nothing else you type is sent.")
    target = ssh_target(firewalls, config, 'Validate on')
    if not target:
        return
    fw, username, jump, fill = target
    with temp_capture() as capture:
        session, code = None, None
        with ACTIVITY.hold():
            try:
                with ssh_launch(fw, username, fill, config, jump, extra=('-tt',)) as (command, env):
                    session = ReplaySession(command, env, capture,
                                            wait=config['keygen_timeout'] + config['request_timeout'],
                                            lines=[c['cli'] for c in macro.commands],
                                            reply_wait=config['check_timeout'])
                    log_only(f"Macro validation of {label} on {fw} ({ssh_host(fw)}) as {username} started")
                    sys.stdout.flush()
                    try:
                        code = session.run()
                    except KeyboardInterrupt:
                        session.problem = "cancelled with Ctrl+C"
            except SshLaunchError as e:
                print(e)
                return
            except OSError as e:
                print(f"Could not start ssh: {e.strerror or e}")
                return
        log_only(f"Macro validation session on {fw} ended (ssh exit code {code})")
        print(f"\nSSH session to {fw} ended.")
        if not session.began:
            print(f"Validation didn't start{': ' + session.problem if session.problem else ''}. Nothing changed.")
            return
        if session.cancelled:
            print("Validation cancelled - nothing changed.")
            log_only(f"Macro validation of {label} cancelled")
            return
        text = source_text(capture.read_bytes()[session.start:session.end])
    rows, problems, references = replay_results(macro, text, allow, session)
    stage(f"Validation: {macro.name}")
    print_table(rows)
    if references:
        print("\nReplies, as the firewall printed them:")
        # Reply values: on the screen, not in the run log (as Search Logs)
        with screen_only():
            for number, lines in references:
                for i, line in enumerate(lines or ['(no reply recorded)']):
                    print(f"  {number if i == 0 else '':>3}  {line}")
    if problems:
        log_validation(label, problems)
        print(f"\nNot validated: {len(problems)} problem(s). What failed is in {log_pointer()}.")
        if macro.stamped:
            try:
                write_macro(macro, macro.path, None)
                print("Its earlier validation is taken away - it can't run until it's validated again.")
                log_only(f"Macro {label}: earlier validation taken away")
            except OSError as e:
                print(f"Its earlier validation couldn't be taken away ({e.strerror or e}) - delete or fix the file.")
        return
    print()
    if not confirm(f"Every command matched. You've seen each reply - stamp {macro.name} as validated"):
        print("Not stamped - nothing changed.")
        log_only(f"Macro validation of {label}: all matched, not stamped")
        return
    try:
        write_macro(macro, macro.path, validated_text(fw))
    except OSError as e:
        print(f"Not stamped: {e.strerror or e}.")
        return
    print(f"Validated: {macro.name} can run.")
    log_only(f"Macro {label} validated on {fw}: {macro.validated}")


def edit_macro(firewalls, config):
    """Macros option 2: pick one macro from all of them and edit it."""
    macros = load_macros(config)
    stage('Edit Macro')
    chosen = choose_macros(macros, 'Edit', load_allowlist(quiet=True), single=True)
    if chosen:
        MacroEditor(chosen[0], firewalls, config).run()
