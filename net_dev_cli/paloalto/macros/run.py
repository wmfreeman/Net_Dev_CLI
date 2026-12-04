"""Run Macro: a macro's commands over the XML API on many firewalls, the replies to a CSV."""

import requests

from net_dev_cli.runlog import log_only, screen_only
from net_dev_cli.console import print_table, stage
from net_dev_cli.paloalto.api import PanError, connection_error_text, ident, parallel
from net_dev_cli.paloalto.ha import unit_text
from net_dev_cli.paloalto.selection import print_skipped, select_firewalls, skipped_rows
from net_dev_cli.paloalto.jobs import FAILED, write_results
from net_dev_cli.paloalto.health import PERMISSION_ERROR
from net_dev_cli.paloalto.macros.parse import MACRO_EMPTY, MACRO_OK, reply_rows
from net_dev_cli.paloalto.macros.gate import load_allowlist
from net_dev_cli.paloalto.macros.store import (
    choose_macros, load_macros, log_pointer, log_validation, macro_problems,
)


# On screen, a command whose replies have more values than this is summed up, with the detail in the CSV
MACRO_SUMMARY_KEYS = 5


def run_macro_on(fw, runnable):
    """[(command number, status, key, value)] for one firewall: each command in turn over the API."""
    out = []
    for position, (number, command) in enumerate(runnable):
        try:
            result = fw.op(command['xml'], fw.check_timeout)
        except requests.ConnectionError as e:
            out.append((number, FAILED, '', connection_error_text(e)))
            out += [(later, FAILED, '', "not run - the firewall stopped answering") for later, _ in runnable[position + 1:]]
            break
        except (PanError, requests.RequestException) as e:
            reason = connection_error_text(e)
            if isinstance(e, PanError) and fw.authenticated and (e.status_code == 403 or PERMISSION_ERROR.search(reason)):
                reason += " - the admin role needs XML API > Operational Requests permission"
            out.append((number, FAILED, '', reason))
            if not fw.authenticated:
                out += [(later, FAILED, '', "not run - the session ended") for later, _ in runnable[position + 1:]]
                break
            continue
        out += [(number, status, key, value) for status, key, value in reply_rows(result)]
    return out


def short_value(value, width=70):
    first = value.split('\n')[0]
    return first if len(first) <= width and '\n' not in value else first[:width - 3] + '...'


def firewall_list(fws, limit=8):
    return ', '.join(unit_text(fw) for fw in fws[:limit]) + (f" and {len(fws) - limit} more" if len(fws) > limit else '')


def print_macro_summary(runnable, selected, results):
    """Per command: the firewalls grouped by what they answered. A command with many values per reply
    (show system info) is summed up - every value is in the CSV."""
    for number, command in runnable:
        print(f"\n{number}. {command['cli']}")
        groups, keys = {}, set()
        for fw in selected:
            for index, status, key, value in results[fw]:
                if index == number:
                    if status == MACRO_OK:
                        keys.add(key)
                    groups.setdefault((status, key, value), [])
                    if fw not in groups[(status, key, value)]:
                        groups[(status, key, value)].append(fw)
        if len(keys) > MACRO_SUMMARY_KEYS:
            answered = [fw for fw in selected if any(i == number and s == MACRO_OK for i, s, _, _ in results[fw])]
            print(f"  {len(answered):>4} firewall(s) answered, {len(keys)} values each - every value is in the CSV")
            groups = {k: v for k, v in groups.items() if k[0] != MACRO_OK}
        order = {MACRO_OK: 0, MACRO_EMPTY: 1, FAILED: 2}
        for (status, key, value), fws in sorted(groups.items(), key=lambda g: (order.get(g[0][0], 3), -len(g[1]), g[0])):
            if status == MACRO_OK:
                label = f"{key}: {short_value(value)}" if key and key != '(text)' else short_value(value)
            else:
                label = status + (f" - {short_value(value, 160)}" if value else '')
            line = f"  {len(fws):>4} x  {label}  [{firewall_list(fws)}]"
            if status == MACRO_OK:
                # A reply's values go on the screen and in the CSV, not in the run log (as Search Logs)
                with screen_only():
                    print(line)
            else:
                print(line)


def run_macro(firewalls, config):
    """Macros option 3: one macro on the chosen firewalls at once, over the API. Only a validated
    macro runs (its stamp matches - Record, or Validate Macro); any other is refused. Every command is
    checked again against the fixed rules and the allow list, and if any fails, none of the macro runs.
    The replies are grouped on screen and saved as a CSV: one row per firewall, command and value."""
    macros = load_macros(config)
    allow = load_allowlist()
    stage('Run Macro')
    chosen = choose_macros(macros, 'Run', allow, single=True)
    if not chosen:
        return
    macro = chosen[0]
    label = f"{macro.name} ({macro.path.name})"
    stage(f"Run Macro: {macro.name}")
    if not macro.stamped:
        print(f"Not run: {macro.name} isn't validated. Validate it under Macros > Validate Macro - you run each "
              f"command on a live firewall - then run it.")
        log_only(f"Macro {label} not run - not validated")
        return
    problems = macro_problems(macro, allow)
    if problems:
        log_validation(label, problems)
        print(f"Not run: {len(problems)} command(s) fail the tool's checks - the first, #{problems[0][0]} "
              f"{problems[0][1]}: {short_value(problems[0][2], 160)}.")
        print(f"What failed is in {log_pointer()}. Put the command back on the allow list, or remove it under "
              f"Edit Macro, then try again.")
        log_only(f"Macro {label} not run - failed the tool's checks")
        return
    print(f"Validated {macro.validated or ''}".rstrip() + '.')
    print_table([{'#': str(i), 'Command': command['cli']} for i, command in enumerate(macro.commands, 1)])
    runnable = list(enumerate(macro.commands, 1))
    selected = select_firewalls(f"Run {macro.name} on", firewalls)
    if not selected:
        return
    print(f"\nRunning {len(runnable)} command(s) on {len(selected)} firewall(s)...")
    results = parallel(lambda fw: run_macro_on(fw, runnable), selected)
    rows = []
    for fw in selected:
        if isinstance(results[fw], Exception):
            error = results[fw]
            results[fw] = [(number, FAILED, '', f"tool error - {type(error).__name__}: {error}") for number, _ in runnable]
        rows += [{**ident(fw), 'Macro': macro.name, 'Command': macro.commands[number - 1]['cli'], 'Status': status,
                  'Key': key, 'Value': value} for number, status, key, value in results[fw]]
    print_macro_summary(runnable, selected, results)
    failed = sum(any(s == FAILED for _, s, _, _ in results[fw]) for fw in selected)
    print(f"\n{macro.name}: {len(runnable)} command(s) on {len(selected)} firewall(s)"
          + (f", {failed} with a failure" if failed else '') + '.')
    print_skipped(selected)
    log_only(f"Macro {label} run on {len(selected)} firewall(s): {len(runnable)} command(s)")
    write_results(f"macro {macro.name}", rows + skipped_rows(selected, 'Status'), selected)
