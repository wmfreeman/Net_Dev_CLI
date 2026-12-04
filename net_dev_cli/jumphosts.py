"""The JumpHosts menu (Settings > Application Settings > JumpHosts)."""

import ipaddress
import os
import re
import socket
import subprocess
from pathlib import Path

from net_dev_cli.console import CANCEL, EDIT_HINT, confirm, edit_value, menu, print_table, prompt, stage
from net_dev_cli.hosts import HOSTNAME_PATTERN, IPV4_PATTERN
from net_dev_cli.config import (
    JUMP_CHAINING, JUMP_FIELDS, JUMP_REQUIRED, OFF_WORDS, ON_WORDS, edit_setting, save_settings,
)
from net_dev_cli.targets import INDEX_PATTERN
from net_dev_cli.ssh import (
    SSH_CLIENT, jump_block, jump_number, jump_route, jump_rows, pick_jump_host, route_text, ssh_config_file,
    ssh_env,
)

JUMP_ALIAS = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*$')
JUMP_USER = re.compile(r'^[^\s@:"]+$')


def jump_key_path(value):
    return Path(os.path.expandvars(os.path.expanduser(value)))


def jump_parser(key, others):
    """The check for one JumpHost field as typed: returns the value to store, or raises ValueError.
    others are the other JumpHosts, {number: JumpHost}."""
    def host(text):
        if not JUMP_ALIAS.match(text):
            raise ValueError("Use letters, digits, '.', '_' or '-' (starting with a letter or digit).")
        if jump_number(others, text) is not None:
            raise ValueError(f"JumpHost #{jump_number(others, text)} is already called {text}.")
        return text

    def hostname(text):
        try:
            ipaddress.ip_address(text)
            return text
        except ValueError:
            pass
        if IPV4_PATTERN.match(text) or not HOSTNAME_PATTERN.match(text):
            raise ValueError(f"'{text}' isn't a valid IP address or hostname.")
        return text

    def user(text):
        if not JUMP_USER.match(text):
            raise ValueError("A username can't contain spaces, '@', ':' or quotes.")
        return text

    def port(text):
        if not text.isdigit() or not 1 <= int(text) <= 65535:
            raise ValueError("Enter a port from 1 to 65535.")
        return int(text)

    def onoff(text):
        if text.lower() not in ON_WORDS | OFF_WORDS:
            raise ValueError("Enter yes or no.")
        return text.lower() in ON_WORDS

    def proxy(text):
        number = int(text) if text.isdigit() else jump_number(others, text)
        if number not in others:
            raise ValueError(f"'{text}' isn't another JumpHost - enter its Host or number.")
        return others[number]['host']

    return {'host': host, 'hostname': hostname, 'user': user, 'port': port,
            'identities_only': onoff, 'proxy_jump': proxy}.get(key, lambda text: text.strip('"'))


def jump_show(key):
    if key == 'identities_only':
        return lambda value: 'yes' if value else 'no'
    return lambda value: str(value)


def list_jump_hosts(config):
    stage('List JumpHosts')
    if not config['jump_hosts']:
        print("No JumpHosts yet - add one with Add/Update a JumpHost.")
        return
    print_table(jump_rows(config))
    print(f"\nChained JumpHosts is {JUMP_CHAINING.show(config[JUMP_CHAINING.key])}.")


def view_jump_host(config):
    stage('View a JumpHost Config')
    number = pick_jump_host(config, 'View JumpHost')
    if number is None:
        return
    hosts, chaining = config['jump_hosts'], config[JUMP_CHAINING.key]
    jh = hosts[number]
    print()
    print('\n'.join(jump_block(number, jh, chaining=True)))
    if jh['proxy_jump'] and not chaining:
        print("    (ProxyJump is ignored while Chained JumpHosts is Off)")
    try:
        print(f"\nRoute: {route_text(hosts, jump_route(hosts, number, chaining))} -> firewall")
    except ValueError as e:
        print(f"\nThis JumpHost can't be used: {e}.")


def edit_jump_host(config):
    """Add/Update a JumpHost: Enter takes the next free number (CREATING); a number that exists is
    shown for UPDATING, one that doesn't starts blank (CREATING). Every field is asked in turn, with
    its current value in [ ]; Esc at any field cancels the lot. Saved to config.yml at the end."""
    stage('Add/Update a JumpHost')
    hosts = config['jump_hosts']
    if hosts:
        print_table(jump_rows(config))
    following = max(hosts, default=0) + 1
    text = prompt('JumpHost number', str(following)).strip()
    if not INDEX_PATTERN.match(text) or int(text) < 1:
        print("Enter a JumpHost number (1 or more). Nothing changed.")
        return
    number = int(text)
    old = hosts.get(number)
    print(f"\n{'UPDATING' if old else 'CREATING'} JumpHost #{number}")
    print(EDIT_HINT)
    entry = dict(old) if old else {key: default for key, _, _, default in JUMP_FIELDS}
    others = {n: jh for n, jh in hosts.items() if n != number}
    chaining = config[JUMP_CHAINING.key]
    for key, keyword, help, default in JUMP_FIELDS:
        print(f"\n  {help}" + (f" (now {JUMP_CHAINING.show(chaining)})." if key == 'proxy_jump' else ''))
        while True:
            value = edit_value(keyword, entry[key], default, jump_parser(key, others), jump_show(key),
                               required=key in JUMP_REQUIRED)
            if value is CANCEL:
                print("Cancelled - nothing saved.")
                return
            if key == 'identity_file' and value and not jump_key_path(value).is_file():
                print(f"  There's no file at {jump_key_path(value)}.")
                if not confirm("  Keep it anyway?"):
                    continue
            if key == 'proxy_jump' and value:
                # As it will be saved: a rename of this JumpHost carried into the others' ProxyJump
                trial = {n: ({**jh, 'proxy_jump': entry['host']}
                             if old and jh['proxy_jump'].lower() == old['host'].lower() else jh)
                         for n, jh in others.items()}
                try:
                    jump_route({**trial, number: {**entry, key: value}}, number)
                except ValueError as e:
                    print(f"  {e}.")
                    continue
            break
        entry[key] = value
    if entry == old:
        print("\nNo changes - nothing saved.")
        return
    updated = {n: dict(jh) for n, jh in hosts.items()}
    if old and old['host'] != entry['host']:
        for n, jh in updated.items():
            if n != number and jh['proxy_jump'].lower() == old['host'].lower():
                jh['proxy_jump'] = entry['host']
                print(f"#{n} {jh['host']}'s ProxyJump now says {entry['host']}.")
    updated[number] = entry
    updated = dict(sorted(updated.items()))
    print()
    print('\n'.join(jump_block(number, entry, chaining=True)))
    if save_settings(config, {'jump_hosts': updated}):
        print(f"\nSaved JumpHost #{number} {entry['host']}.")


def delete_jump_host(config):
    stage('Delete a JumpHost')
    hosts = config['jump_hosts']
    number = pick_jump_host(config, 'Delete JumpHost')
    if number is None:
        return
    alias = hosts[number]['host']
    users = [f"#{n} {jh['host']}" for n, jh in hosts.items()
             if n != number and jh['proxy_jump'].lower() == alias.lower()]
    if users:
        print(f"#{number} {alias} can't be deleted: {', '.join(users)} reach(es) it through ProxyJump. "
              f"Change that first.")
        return
    print()
    print('\n'.join(jump_block(number, hosts[number], chaining=True)))
    if not confirm(f"Delete JumpHost #{number} {alias}?"):
        print("Nothing deleted.")
        return
    if save_settings(config, {'jump_hosts': {n: jh for n, jh in hosts.items() if n != number}}):
        print(f"Deleted JumpHost #{number} {alias}.")


def ssh_test_verdict(code, stderr):
    """(what a JumpHost test's ssh result means, whether the JumpHost wants a password the test
    couldn't type)."""
    if code == 0:
        return "OK - logged in with ssh and ran exit.", False
    low = stderr.lower()
    if 'remote host identification has changed' in low:
        return ("FAIL - a host key on the route has CHANGED since you last connected. Check with whoever runs "
                "the JumpHost before connecting."), False
    if 'host key verification failed' in low:
        return ("FAIL - a host key on the route isn't in your known_hosts yet. Connect to it once with ssh and "
                "check the fingerprint before accepting it."), False
    if 'could not resolve hostname' in low:
        return "FAIL - a hostname on the route can't be resolved.", False
    if 'timed out' in low:
        return "FAIL - timed out connecting (request_timeout).", False
    if 'connection refused' in low:
        return "FAIL - the connection was refused.", False
    denied = re.search(r'permission denied \(([^)]*)\)', low)
    if denied:
        methods = [m.strip() for m in denied[1].split(',')]
        typed = any(m in methods for m in ('password', 'keyboard-interactive'))
        if 'publickey' not in methods:
            return f"FAIL - it doesn't take keys (it allows {denied[1]}), and the test can't type a password.", typed
        unreadable = ' The IdentityFile can\'t be read.' if 'no such' in low else ''
        return (f"FAIL - the key wasn't accepted (it allows {denied[1]}).{unreadable}"
                + (" It also takes a password, which the test can't type." if typed else '')), typed
    if 'connection closed' in low or 'kex_exchange_identification' in low or 'connection reset' in low:
        return "FAIL - the connection was closed while it was being set up.", False
    return f"FAIL - ssh exit code {code}.", False


def test_jump_host(config):
    """Test JumpHost Connectivity: reach the first JumpHost on the route, then log in to the chosen one
    with ssh, end to end through any ProxyJump, with no prompts (a key login), and run exit. Uses
    request_timeout to connect and check_timeout for the whole test."""
    stage('Test JumpHost Connectivity')
    number = pick_jump_host(config, 'Test JumpHost')
    if number is None:
        return
    hosts = config['jump_hosts']
    alias = hosts[number]['host']
    try:
        route = jump_route(hosts, number, config[JUMP_CHAINING.key])
    except ValueError as e:
        print(f"This JumpHost can't be used: {e}.")
        return
    first = hosts[route[0]]
    print(f"\nRoute: {route_text(hosts, route)}")
    try:
        socket.create_connection((first['hostname'], first['port']), timeout=config['request_timeout']).close()
        print(f"  Reached {first['hostname']} port {first['port']}.")
    except socket.gaierror:
        print(f"  FAIL - can't resolve {first['hostname']}.")
        return
    except OSError as e:
        print(f"  FAIL - can't reach {first['hostname']} port {first['port']}: {e.strerror or e}.")
        return
    if not SSH_CLIENT.exists():
        print(f"  Can't test the login: Windows' OpenSSH client isn't installed ({SSH_CLIENT}).")
        return
    print(f"  Logging in to #{number} {alias} with ssh (key login only, no prompts)...")
    try:
        with ssh_config_file(config, batch=True) as path:
            result = subprocess.run([str(SSH_CLIENT), '-F', path, alias, 'exit'], capture_output=True, text=True,
                                    timeout=config['check_timeout'], env=ssh_env(), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        print(f"  FAIL - no answer within check_timeout ({config['check_timeout']}s).")
        return
    except (OSError, ValueError) as e:
        print(f"  FAIL - {e}")
        return
    verdict, typed = ssh_test_verdict(result.returncode, result.stderr)
    print(f"  {verdict}")
    if result.returncode:
        for line in [ln for ln in result.stderr.splitlines() if ln.strip()][-3:]:
            print(f"    ssh: {line.strip()}")
    if typed and confirm("Test again, typing the password (and anything else ssh asks) yourself?"):
        print()
        try:
            with ssh_config_file(config) as path:
                code = subprocess.run([str(SSH_CLIENT), '-F', path, alias, 'exit'], env=ssh_env()).returncode
        except (OSError, ValueError) as e:
            print(f"  FAIL - {e}")
            return
        print(f"  {'OK - logged in and ran exit.' if code == 0 else f'FAIL - ssh exit code {code}; its message is above.'}")


def jump_hosts_menu(config):
    """Settings option 5: the JumpHosts Connect via SSH can go through, kept in config.yml."""
    while True:
        choice = menu('JumpHosts', [
            'List JumpHosts', 'View a JumpHost Config', 'Test JumpHost Connectivity', 'Add/Update a JumpHost',
            'Delete a JumpHost', f"Chained JumpHosts [{JUMP_CHAINING.show(config[JUMP_CHAINING.key])}]",
        ])
        if choice == '0':
            return
        {'1': list_jump_hosts, '2': view_jump_host, '3': test_jump_host, '4': edit_jump_host,
         '5': delete_jump_host, '6': lambda c: edit_setting(c, JUMP_CHAINING)}[choice](config)
