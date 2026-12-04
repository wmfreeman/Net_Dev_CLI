"""Running Windows' OpenSSH client: JumpHost routes and the temporary ssh config they need, filling in
the firewall password (askpass), and choosing what to connect to."""

import contextlib
import getpass
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
from pathlib import Path

from net_dev_cli.paths import APP_TITLE, FROZEN
from net_dev_cli.state import CREDENTIALS
from net_dev_cli.console import confirm, pick, print_table, prompt
from net_dev_cli.config import JUMP_CHAINING


# Connect via SSH (Palo Firewall Management option 8) uses Windows' built-in OpenSSH client
SSH_CLIENT = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'OpenSSH' / 'ssh.exe'
SSH_VERSION = re.compile(r'OpenSSH\w*?_(\d+)\.(\d+)')
# Filling in the password needs OpenSSH 8.5: SSH_ASKPASS_REQUIRE (8.4) lets ssh take it from this
# tool, and 8.5 starts every keyboard-interactive prompt with '(user@host)', so a prompt a JumpHost
# sends can't pass for the firewall's (prompt_names)
SSH_ASKPASS_VERSION = (8, 5)
# Set only in ssh's environment: tells this tool, started again by ssh to answer a prompt, where to
# fetch the password (AskpassServer)
ASKPASS_ENV = 'NET_DEV_CLI_ASKPASS'
# ssh prompts: a password (filled in once) and a yes/no question (the host key; typed, with echo)
SSH_PASSWORD_PROMPT = re.compile(r'password', re.IGNORECASE)
SSH_CONFIRM_PROMPT = re.compile(r'\(yes/no', re.IGNORECASE)


class AskpassServer:
    """Hands the password to one ssh session, once, over a local named pipe.

    ssh asks for a password by running the program named in SSH_ASKPASS: this tool's EXE, started
    again in askpass mode (askpass_main). That copy connects to the pipe, proves it holds this
    session's random key, and gets the password. The pipe then closes, so any later password prompt
    (a wrong password, or an MFA code) is left to you. The password never goes on a command line, in
    an environment variable or on disk, and Windows limits the pipe to your own account.
    """

    def __init__(self, password, target=''):
        from multiprocessing.connection import Listener
        self.password = password
        # 'user@host' of the firewall: askpass_main only fetches the password for a prompt naming it,
        # so a JumpHost's prompts never get it
        self.target = target
        self.key = secrets.token_bytes(32)
        self.address = rf"\\.\pipe\net-dev-cli-askpass-{secrets.token_hex(16)}"
        self.listener = Listener(self.address, family='AF_PIPE', authkey=self.key)
        self.done = threading.Event()
        self.served = False
        self.thread = threading.Thread(target=self.serve, name='ssh askpass', daemon=True)

    @property
    def env_value(self):
        """Where askpass_main finds the pipe, the key it proves itself with, and the firewall's
        user@host it may fill in for (not the password)."""
        return f"{self.address}|{self.key.hex()}|{self.target}"

    def __enter__(self):
        self.thread.start()
        return self

    def serve(self):
        from multiprocessing import AuthenticationError
        failures = 0
        try:
            while not self.done.is_set() and failures < 20:
                try:
                    conn = self.listener.accept()
                except (AuthenticationError, EOFError, OSError):
                    # A caller without the key, or one that hung up: keep waiting for ssh's
                    failures += 1
                    continue
                with conn:
                    password = self.password
                    if password is not None and not self.done.is_set():
                        conn.send_bytes(password.encode('utf-8'))
                        self.served = True
                return
        finally:
            self.password = None
            self.listener.close()

    def __exit__(self, *exc):
        self.done.set()
        self.password = None
        if self.thread.is_alive():
            # accept() can't be interrupted, so connect once to end it; it sends nothing once done
            from multiprocessing.connection import Client
            try:
                Client(self.address, family='AF_PIPE', authkey=self.key).close()
            except Exception:
                pass
            self.thread.join(timeout=5)


def fetch_password(value):
    """Askpass mode: the password from AskpassServer (value is ASKPASS_ENV), or None once it has
    been handed over or the session is over."""
    from multiprocessing import AuthenticationError
    from multiprocessing.connection import Client
    address, _, rest = value.partition('|')
    key = rest.partition('|')[0]
    try:
        with Client(address, family='AF_PIPE', authkey=bytes.fromhex(key)) as conn:
            return conn.recv_bytes().decode('utf-8')
    except (OSError, EOFError, ValueError, AuthenticationError):
        return None


def console_answer(prompt, echo):
    """Askpass mode: ask on the console itself, since ssh reads this program's output for the answer."""
    if not echo:
        # On Windows getpass reads and writes the console directly
        return getpass.getpass(prompt)
    with open('CONOUT$', 'w') as out, open('CONIN$') as inp:
        out.write(prompt)
        out.flush()
        line = inp.readline()
    if not line:
        raise EOFError
    return line.rstrip('\r\n')


def prompt_names(prompt, target):
    """Whether an ssh prompt is the firewall's own password prompt for target (['user@host'], from
    ASKPASS_ENV). It has to start with target, the way ssh writes those prompts: "user@host's password: "
    (a password login) or "(user@host) ..." (keyboard-interactive, OpenSSH 8.5+). A JumpHost can put any
    text in its own keyboard-interactive prompt, but ssh starts that prompt with the JumpHost's
    (user@host) - so a prompt that only mentions the firewall further on never gets the password. The
    name has to be followed by "'s password" or ")", so admin@10.1.0.2 doesn't match admin@10.1.0.25."""
    target = target[0] if target else ''
    name = re.escape(target)
    return bool(target) and bool(re.match(rf"(?:{name}'s password|\({name}\))", prompt, re.IGNORECASE))


def askpass_main(args):
    """Askpass mode: this tool started by ssh (SSH_ASKPASS) to answer one prompt, passed as the
    argument; the answer goes to ssh on stdout. Returns the exit code (non-zero cancels the prompt).

    A password prompt naming the firewall ('admin@10.1.0.2's password:' or '(admin@10.1.0.2)
    Password:') gets the session's password from AskpassServer, once. Anything else - a JumpHost's
    password or key passphrase, the host key to confirm, a second password prompt, an MFA code - is
    asked on the console.
    """
    prompt = ' '.join(args)
    try:
        confirming = bool(SSH_CONFIRM_PROMPT.search(prompt))
        value = os.environ.get(ASKPASS_ENV, '')
        answer = None
        if SSH_PASSWORD_PROMPT.search(prompt) and not confirming and prompt_names(prompt, value.split('|')[2:3]):
            answer = fetch_password(value)
        if answer is None:
            answer = console_answer(prompt, echo=confirming)
        sys.stdout.buffer.write(answer.encode('utf-8') + b'\n')
        sys.stdout.flush()
        return 0
    except BaseException:
        # Ctrl+C, no console, or anything unexpected: ssh treats it as no answer
        return 1


def ssh_version():
    """(major, minor) of the built-in OpenSSH client, or None if it can't be read."""
    try:
        result = subprocess.run([str(SSH_CLIENT), '-V'], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = SSH_VERSION.search(result.stderr + result.stdout)
    return (int(match[1]), int(match[2])) if match else None


def ssh_fill_blocker(version):
    """Why the password can't be filled in for any firewall, or None if it can."""
    if not FROZEN:
        return "running from source, and ssh can only take a password from a program - the EXE fills it in"
    needed = '.'.join(map(str, SSH_ASKPASS_VERSION))
    if not version:
        return f"the OpenSSH client's version couldn't be read, and filling in needs {needed} or later"
    if version < SSH_ASKPASS_VERSION:
        return (f"this OpenSSH client ({version[0]}.{version[1]}) is older than {needed}, which the tool "
                f"needs to fill in the password safely")
    return None


def ssh_host(fw):
    """The address the API connects to, without its HTTPS port."""
    return fw.host.rsplit(':', 1)[0] if fw.host.count(':') == 1 else fw.host


class SshLaunchError(Exception):
    pass


def ssh_target(firewalls, config, label, key_reason=None):
    """List the firewalls, pick one, and get the username and JumpHost for an SSH session:
    (firewall, username, JumpHost number or None, fill the password). None if nothing was picked.
    With key_reason (why it's needed), only firewalls holding an API key can be picked."""
    if not SSH_CLIENT.exists():
        print(f"Windows' OpenSSH client isn't installed ({SSH_CLIENT} not found). Add 'OpenSSH Client' "
              f"under Settings > System > Optional features, then try again.")
        return None
    blocker = ssh_fill_blocker(ssh_version())
    if blocker:
        print(f"ssh will ask for the password: {blocker}.")
    print()
    blocked = {fw.number: f"not authenticated - {key_reason}" for fw in firewalls
               if key_reason and not fw.authenticated}
    for fw in firewalls:
        if fw.number in blocked:
            note = f"  ({blocked[fw.number]})"
        elif blocker:
            note = ''
        elif CREDENTIALS.fills(fw):
            note = '  (password filled in)'
        else:
            note = f"  (you type the password - not authenticated: {fw.auth_result or 'not tried'})"
        print(f"  {fw}{note}")
    chosen = pick(label, {fw.number: fw for fw in firewalls if fw.number not in blocked}, blocked, single=True)
    if not chosen:
        return None
    fw = chosen[0]
    username = CREDENTIALS.username or prompt('Username', getpass.getuser())
    jump = None
    if config['jump_hosts'] and confirm("Use a JumpHost?"):
        jump = pick_jump_host(config, 'JumpHost')
        if jump is None:
            print("No JumpHost picked - nothing started.")
            return None
        try:
            jump_route(config['jump_hosts'], jump, config[JUMP_CHAINING.key])
        except ValueError as e:
            print(f"That JumpHost can't be used: {e}. Fix it under Settings > Application Settings > JumpHosts.")
            return None
    return fw, username, jump, not blocker and CREDENTIALS.fills(fw)


@contextlib.contextmanager
def ssh_launch(fw, username, fill, config=None, jump=None, extra=()):
    """The ssh command line and environment for a session to fw (through JumpHost number jump if
    given: ssh -F <the JumpHosts> -J <its Host>), with the password pipe open while the block runs.
    SshLaunchError if the JumpHost settings can't be written."""
    host = ssh_host(fw)
    env = ssh_env()
    command = [str(SSH_CLIENT), *extra, '-l', username, host]
    with contextlib.ExitStack() as stack:
        if jump:
            try:
                path = stack.enter_context(ssh_config_file(config))
            except (OSError, ValueError) as e:
                raise SshLaunchError(f"Could not write the JumpHost settings for ssh: {e}")
            command = [str(SSH_CLIENT), *extra, '-F', path, '-J', config['jump_hosts'][jump]['host'],
                       '-l', username, host]
        if fill:
            server = stack.enter_context(AskpassServer(CREDENTIALS.password, f"{username}@{host}"))
            env.update({'SSH_ASKPASS': sys.executable, 'SSH_ASKPASS_REQUIRE': 'force',
                        ASKPASS_ENV: server.env_value})
        yield command, env


def jump_number(hosts, alias):
    """The number of the JumpHost named alias, or None."""
    return next((n for n, jh in hosts.items() if jh['host'].lower() == alias.lower()), None)


def jump_route(hosts, number, chaining=True):
    """JumpHost numbers from the first one connected to through to number, following ProxyJump while
    chaining is on. Raises ValueError for a ProxyJump that names no JumpHost or loops."""
    route = []
    current = number
    while True:
        if current in route:
            raise ValueError(f"ProxyJump loops back to #{current} {hosts[current]['host']}")
        route.append(current)
        alias = hosts[current]['proxy_jump'] if chaining else ''
        if not alias:
            return list(reversed(route))
        following = jump_number(hosts, alias)
        if following is None:
            raise ValueError(f"#{current} {hosts[current]['host']}'s ProxyJump '{alias}' isn't a JumpHost")
        current = following


def route_text(hosts, route, target=None):
    return ' -> '.join(['you'] + [f"#{n} {hosts[n]['host']}" for n in route] + ([target] if target else []))


def ssh_quote(value):
    return f'"{value}"' if re.search(r'\s', value) else value


def jump_block(number, jh, chaining, extra=()):
    """One JumpHost as ssh_config lines (the form View a JumpHost Config shows)."""
    lines = [f"# {number}. {jh['host']}", f"Host {jh['host']}", f"    HostName {jh['hostname']}",
             f"    User {jh['user']}", f"    Port {jh['port']}"]
    if jh['identity_file']:
        lines += [f"    IdentityFile {ssh_quote(jh['identity_file'])}",
                  f"    IdentitiesOnly {'yes' if jh['identities_only'] else 'no'}"]
    lines += [f"    {line}" for line in extra]
    if jh['proxy_jump'] and chaining:
        lines.append(f"    ProxyJump {jh['proxy_jump']}")
    return lines


def ssh_config_text(config, batch=False):
    """Every JumpHost as an ssh config file, for ssh -F. Each one waits request_timeout to connect; a
    JumpHost with no ProxyJump (or every one, with Chained JumpHosts off) says ProxyJump none so
    nothing else can route it. batch turns every prompt off (Test JumpHost Connectivity). Your own
    ~/.ssh/config is included after them, as ssh would read it without -F."""
    chaining = config[JUMP_CHAINING.key]
    lines = [f"# Written by {APP_TITLE} from jump_hosts in config.yml for one ssh run, then deleted.", '']
    for number, jh in config['jump_hosts'].items():
        extra = [f"ConnectTimeout {config['request_timeout']}"] + (['BatchMode yes'] if batch else [])
        block = jump_block(number, jh, chaining, extra)
        if not (jh['proxy_jump'] and chaining):
            block.append('    ProxyJump none')
        lines += block + ['']
    lines += ['# Your own ssh settings, after the ones above', 'Match all', '    Include ~/.ssh/config', '']
    return '\n'.join(lines)


def short_path(path):
    """path in its 8.3 short form where Windows has one (no spaces), else as it is."""
    import ctypes
    buffer = ctypes.create_unicode_buffer(1024)
    length = ctypes.windll.kernel32.GetShortPathNameW(str(path), buffer, len(buffer))
    return Path(buffer.value) if 0 < length < len(buffer) else Path(path)


@contextlib.contextmanager
def ssh_config_file(config, batch=False):
    """The JumpHosts written to a temporary ssh config file for one ssh run; yields its path and
    deletes it afterwards. It holds no passwords. ssh hands the path on to each JumpHost connection
    without quotes, so it has to have no spaces (ValueError otherwise)."""
    import tempfile
    folder = Path(tempfile.mkdtemp(prefix='net-dev-cli-ssh-'))
    try:
        path = folder / 'ssh_config'
        path.write_text(ssh_config_text(config, batch), encoding='utf-8')
        path = short_path(path)
        if re.search(r'\s', str(path)):
            raise ValueError(f"ssh can't use a JumpHost config file in a folder with a space in its path ({path}) - "
                             f"set TEMP to a folder without spaces")
        yield str(path)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def jump_rows(config):
    chaining = config[JUMP_CHAINING.key]
    return [{
        '#': str(number), 'Host': jh['host'], 'HostName': jh['hostname'], 'User': jh['user'],
        'Port': str(jh['port']), 'IdentityFile': jh['identity_file'] or '-',
        'ProxyJump': (jh['proxy_jump'] + ('' if chaining else ' (Chained off)')) if jh['proxy_jump'] else '-',
    } for number, jh in config['jump_hosts'].items()]


def pick_jump_host(config, label):
    """List the JumpHosts and pick one by its number; None if there are none or none is picked."""
    if not config['jump_hosts']:
        print("No JumpHosts yet - add one under Settings > Application Settings > JumpHosts > Add/Update a JumpHost.")
        return None
    print()
    print_table(jump_rows(config))
    chosen = pick(label, {n: n for n in config['jump_hosts']}, single=True)
    return chosen[0] if chosen else None


def ssh_env():
    """This tool's environment without any SSH_ASKPASS settings, for ssh."""
    return {name: value for name, value in os.environ.items()
            if name.upper() not in ('SSH_ASKPASS', 'SSH_ASKPASS_REQUIRE', ASKPASS_ENV)}
