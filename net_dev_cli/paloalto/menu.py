"""The Palo Firewall Management menu, with Connect via SSH and Retry Authentication."""

import signal
import subprocess
import sys

from net_dev_cli.state import ACTIVITY, CONNECTION, IdleDisconnect
from net_dev_cli.runlog import log_only
from net_dev_cli.console import menu, stage
from net_dev_cli.config import JUMP_CHAINING
from net_dev_cli.ssh import SshLaunchError, jump_route, route_text, ssh_host, ssh_launch, ssh_target
from net_dev_cli.paloalto.api import EXPIRED
from net_dev_cli.paloalto.auth import authenticate, review_inventory
from net_dev_cli.paloalto.selection import select_firewalls
from net_dev_cli.paloalto.versions import show_content_versions, show_panos_versions
from net_dev_cli.paloalto.content import manage_content_updates
from net_dev_cli.paloalto.panos import manage_panos_updates
from net_dev_cli.paloalto.logsearch import search_logs
from net_dev_cli.paloalto.health import config_snapshots, run_health_check
from net_dev_cli.paloalto.macros.menu import macros_menu


def retry_authentication(firewalls, config):
    """Authenticate the chosen firewalls that have no key (failed, skipped or expired) again."""
    selected = select_firewalls('Retry authentication for', firewalls, need_key=False)
    if selected:
        authenticate(selected, config)
        review_inventory(firewalls)


def connect_ssh(firewalls, config):
    """Palo Firewall Management option 8: an SSH session to one firewall with Windows' built-in OpenSSH client,
    in this window, as the username from Authentication, directly or through a JumpHost. The
    password is filled in for a firewall that accepted it (CREDENTIALS, AskpassServer). Back at the
    Palo Firewall Management menu when the session ends.

    Host keys are checked as ssh always does (your known_hosts); the tool never turns that off.
    """
    stage('Connect via SSH')
    target = ssh_target(firewalls, config, 'Connect to')
    if target:
        fw, username, jump, fill = target
        run_ssh(fw, username, fill=fill, config=config, jump=jump)


def run_ssh(fw, username, fill, config=None, jump=None):
    """ssh to fw, through JumpHost number jump if given (ssh -F <the JumpHosts> -J <its Host>)."""
    host = ssh_host(fw)
    route = ''
    if jump:
        hosts = config['jump_hosts']
        route = route_text(hosts, jump_route(hosts, jump, config[JUMP_CHAINING.key]), str(fw))
    print(f"\nOpening SSH to {fw} as {username}" + (f" (route: {route})" if route else '') + ". "
          + ("The password is filled in" if fill else "Type the password when ssh asks")
          + " - approve the MFA push if one arrives.")
    if jump:
        print("Type anything a JumpHost asks for (its password or key passphrase) yourself - the firewall "
              "password is only filled in at the firewall's own prompt.")
    print("If ssh asks you to confirm a host key, check the fingerprint before answering yes.")
    print(f"Type exit on the firewall to come back to {MANAGEMENT_MENU}.\n")
    log_only(f"SSH session to {fw} ({host}) as {username}" + (f" via {route}" if route else '') + " started"
             + (' - password filled in' if fill else ''))
    code = None
    with ACTIVITY.hold():
        try:
            with ssh_launch(fw, username, fill, config, jump) as (command, env):
                sys.stdout.flush()
                # Ctrl+C belongs to ssh (and the firewall's CLI) while the session runs, not to this tool
                previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
                try:
                    code = subprocess.run(command, env=env).returncode
                except OSError as e:
                    print(f"Could not start ssh: {e.strerror or e}")
                finally:
                    signal.signal(signal.SIGINT, previous)
        except SshLaunchError as e:
            print(e)
            return
    if code is None:
        return
    log_only(f"SSH session to {fw} ended (ssh exit code {code})")
    if code == 255:
        print(f"\nssh couldn't connect or log in to {fw} - its message is above.")
    else:
        print(f"\nSSH session to {fw} ended.")


MANAGEMENT_MENU = 'Palo Firewall Management'


def command_list(firewalls, config, keepalive=None):
    """The Palo Firewall Management menu (Main Menu > Manage Devices) for the connected firewalls.
    0 goes back to the Main Menu, still connected."""
    announced, paused_announced = set(), set()
    while True:
        restarted = keepalive.check() if keepalive else None
        if restarted:
            print(f"\n{restarted}")
        # Say once when a firewall's session has ended, rather than leaving it to the next failure.
        # A firewall that's re-authenticated is dropped from announced, so a later expiry shows too.
        announced &= {fw for fw in firewalls if fw.auth_result == EXPIRED}
        ended = [fw for fw in firewalls if fw.auth_result == EXPIRED and fw not in announced]
        if ended:
            print(f"\nSession ended on {', '.join(str(fw) for fw in ended)} - "
                  f"re-authenticate with Retry Authentication.")
            announced.update(ended)
        # Same for firewalls whose keep-alive polls stopped (the key is still held)
        paused = {(fw, fw.keepalive_stopped) for fw in firewalls if fw.authenticated and fw.keepalive_stopped}
        paused_announced &= paused
        for fw, reason in sorted(paused - paused_announced, key=lambda item: item[0].number):
            print(f"\nKeep-alive stopped for {fw}: {reason}. It starts again after the next action "
                  f"that reaches it.")
        paused_announced |= paused
        # Counted each time the menu is shown, so it follows failures, expiries and retries
        pending = sum(not fw.authenticated for fw in firewalls)
        choice = menu(MANAGEMENT_MENU, [
            'List Currently Installed Content Versions',
            'List Currently Installed PAN-OS Version',
            'Manage Content Updates',
            'Manage PAN-OS Updates',
            'Config Snapshots',
            'Search Logs',
            'Run Health Check',
            'Connect via SSH',
            'Macros',
            f"Retry Authentication ({pending} firewall(s) not authenticated)" if pending else None,
        ], zero='Main Menu')
        if choice in ('1', '2'):
            selected = select_firewalls('List for', firewalls)
            if selected:
                (show_content_versions if choice == '1' else show_panos_versions)(selected)
        elif choice == '3':
            manage_content_updates(firewalls)
        elif choice == '4':
            manage_panos_updates(firewalls, config)
        elif choice == '5':
            config_snapshots(firewalls, config)
        elif choice == '6':
            search_logs(firewalls, config)
        elif choice == '7':
            run_health_check(firewalls)
        elif choice == '8':
            connect_ssh(firewalls, config)
        elif choice == '9':
            macros_menu(firewalls, config)
        elif choice == '10':
            retry_authentication(firewalls, config)
        else:
            return


def manage_devices(config):
    """Main Menu option 2 (shown while connected): Palo Firewall Management for the connected firewalls."""
    if not CONNECTION.firewalls:
        print("Nothing is connected - use Connect to Device(s).")
        return
    try:
        command_list(CONNECTION.firewalls, config, CONNECTION.keepalive)
    except IdleDisconnect:
        print("Disconnected by the application idle timeout - back to the Main Menu.")
        ACTIVITY.disconnected.clear()
