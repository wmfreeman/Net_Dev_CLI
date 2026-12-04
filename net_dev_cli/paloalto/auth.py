"""Authentication (keygen, so MFA is approved once) and the review of what connected."""

import getpass
import time

import requests

from net_dev_cli.state import ACTIVITY, CREDENTIALS, IdleDisconnect
from net_dev_cli.runlog import log_only
from net_dev_cli.console import print_table, prompt, stage
from net_dev_cli.hosts import same_hostname
from net_dev_cli.devices import DEVICES, state_text
from net_dev_cli.paloalto.api import (
    CONNECT_TIMEOUT, FAIL, PASS, SKIPPED, PanError, connection_error_text, is_rejection,
)
from net_dev_cli.paloalto.ha import find_peer, ha_label, poll_ha, unit_text
from net_dev_cli.paloalto.certificates import check_certificates


def failure_reason(error, config, first_use=False):
    """Turn a keygen (or first-use) exception into a one-line reason a person can act on."""
    if first_use:
        if is_rejection(error):
            return f"Key generated, but rejected on first use ({error}) - the second MFA push was denied or expired"
        return f"Key generated, but failed on first use: {failure_reason(error, config)}"
    if isinstance(error, PanError):
        if is_rejection(error):
            return f"Rejected ({error}) - wrong password, or the MFA push was denied or expired"
        return f"Firewall error: {error}"
    if isinstance(error, requests.exceptions.SSLError):
        return f"TLS handshake failed: {connection_error_text(error)}"
    if isinstance(error, requests.ConnectTimeout):
        return f"Management interface did not answer within {CONNECT_TIMEOUT}s"
    if isinstance(error, requests.ReadTimeout):
        return f"No reply within {config['keygen_timeout']}s - MFA push not approved in time"
    if isinstance(error, requests.ConnectionError):
        return f"Could not connect: {connection_error_text(error)}"
    return f"{type(error).__name__}: {error}"


def authenticate(firewalls, config):
    """Stage 2: ask for credentials once, then on each firewall in turn generate a key and use it once.

    Every MFA push happens here, one firewall at a time, so the later stages never wait on one.
    A firewall only passes once its key has been accepted. Once a firewall has accepted the
    password, it's kept in memory for Connect via SSH (CREDENTIALS) until Disconnect
    (the Disconnect option, Exit, or the idle timeout); retrying asks for it again. With verify_ssl
    false, each firewall's certificate is checked (pinned) first, before the password is asked for.
    """
    firewalls = check_certificates(firewalls)
    if not firewalls:
        return
    stage('Authentication')
    username = prompt('Username', getpass.getuser())
    password = getpass.getpass('Password: ')
    log_only('Password: (not logged)')
    try:
        ACTIVITY.check()
    except IdleDisconnect:
        del password
        raise
    ACTIVITY.touch()
    # The firewalls whose keygen accepted this password
    accepted = []
    try:
        rejected = None
        for fw in firewalls:
            if rejected:
                fw.auth_result = SKIPPED
                fw.auth_reason = f"Not tried after {rejected} rejected the login, to avoid an account lockout"
                print(f"\n{fw}: {fw.auth_result} - {fw.auth_reason}")
                continue
            print(f"\n{fw}: keygen request sent - approve the MFA push "
                  f"(waiting up to {config['keygen_timeout']}s)...")
            # How long each request took, to compare with when the pushes arrived
            timings = []
            started = time.monotonic()
            first_use = False
            try:
                fw.keygen(username, password)
                accepted.append(fw)
                timings.append(f"keygen {time.monotonic() - started:.0f}s")
                print(f"{fw}: API key generated - confirming it works. "
                      f"Approve the MFA push if a second one arrives...")
                first_use = True
                started = time.monotonic()
                fw.confirm_key()
                timings.append(f"first use {time.monotonic() - started:.0f}s")
            except (PanError, requests.RequestException) as e:
                fw.forget_key()
                fw.auth_result, fw.auth_reason = FAIL, failure_reason(e, config, first_use)
                # A rejected keygen means the password is wrong everywhere
                if not first_use and is_rejection(e):
                    rejected = fw
            else:
                fw.auth_result, fw.auth_reason = PASS, 'API key generated and accepted'
                poll_ha(fw)
            if timings:
                fw.auth_reason += f" ({', '.join(timings)})"
            print(f"{fw}: {fw.auth_result} - {fw.auth_reason}")
    finally:
        CREDENTIALS.keep(username, password, accepted)
        # Python can't wipe a str in place; CREDENTIALS now holds the only copy, if any firewall took it
        del password


def hostname_note(fw):
    """A note when the hostname the target list gave isn't the one the firewall reports."""
    if fw.expected_hostname and fw.hostname and not same_hostname(fw.expected_hostname, fw.hostname):
        return f"hostname is {fw.hostname}, the list says {fw.expected_hostname} - check the list"
    return None


def known_data_notes(fw):
    """Differences between what the data file knew about fw and what it reports now, for the values
    that identify it or its HA pair: serial number, HA on or off, and the HA peer's serial number."""
    known, notes = fw.known, []
    if known.get('serial') and fw.serial and known['serial'] != fw.serial:
        notes.append(f"serial number is {fw.serial}, the data file says {known['serial']} - a different "
                     f"firewall answers at this address")
    if fw.ha is None:
        return notes
    if known.get('ha_enabled') in ('yes', 'no') and known['ha_enabled'] != ('yes' if fw.ha['enabled'] else 'no'):
        notes.append(f"HA is {'on' if fw.ha['enabled'] else 'off'}, the data file says "
                     f"{'on' if known['ha_enabled'] == 'yes' else 'off'}")
    peer_serial = fw.ha['peer'].get('serial') if fw.ha['enabled'] else None
    if known.get('ha_peer_serial') and peer_serial and known['ha_peer_serial'] != peer_serial:
        notes.append(f"HA peer serial number is {peer_serial}, the data file says {known['ha_peer_serial']}")
    return notes


def drop_duplicates(firewalls):
    """A firewall reached twice (two lines - e.g. a public and a private IP - leading to the same serial
    number) keeps only its first session, so no action runs on it twice."""
    first = {}
    for fw in firewalls:
        if not fw.authenticated or not fw.serial:
            continue
        if fw.serial in first:
            original = first[fw.serial]
            fw.forget_key()
            fw.auth_result = SKIPPED
            fw.auth_reason = (f"same firewall as {unit_text(original)} (serial {fw.serial}) - listed twice; "
                              f"only #{original.number} is used")
        else:
            first[fw.serial] = fw


def correlate_ha(firewalls):
    """Match each HA firewall to its peer in the list (fw.peer). Returns {fw: [notes]} for pairing
    problems: a peer that names a different unit as its own peer, or both units in the same state."""
    for fw in firewalls:
        fw.peer = None
    for fw in firewalls:
        if fw.authenticated and fw.ha and fw.ha['enabled']:
            fw.peer = find_peer(fw, firewalls, need_ha=False)
    notes = {}
    for fw in firewalls:
        other = fw.peer
        if not other or not (other.authenticated and other.ha and other.ha['enabled']):
            continue
        if other.peer is not fw:
            if other.peer:
                named = unit_text(other.peer)
            else:
                named = other.ha['peer'].get('mgmt_ip') or other.ha['peer'].get('serial') or 'no peer'
            notes.setdefault(fw, []).append(f"its HA peer {unit_text(other)} names {named} as its peer instead")
            continue
        state, peer_state = fw.ha['local'].get('state'), other.ha['local'].get('state')
        if state and state == peer_state and state in ('active', 'passive'):
            notes.setdefault(fw, []).append(f"both units of the HA pair report {state_text(state)}")
    return notes


def peer_text(fw):
    """The HA Peer column: the peer's # and hostname when it's in the list, else its management IP."""
    if not fw.authenticated or not fw.ha or not fw.ha['enabled']:
        return '-'
    if fw.peer:
        return unit_text(fw.peer) + ('' if fw.peer.authenticated else ' (not authenticated)')
    peer = fw.ha['peer']
    address = peer.get('mgmt_ip') or peer.get('serial') or 'unknown'
    # Not in this session's list, but the device database may know it by its serial number
    known = DEVICES.devices.get(peer.get('serial'), {})
    if known.get('hostname'):
        return f"{known['hostname']} ({address}, not in list)"
    return f"{address} (not in list)"


def record_devices(firewalls):
    """Store every authenticated firewall in the device database, by serial number - twice, so each
    peer's hostname is filled in whichever unit was recorded first."""
    for _ in range(2):
        for fw in firewalls:
            if fw.authenticated:
                DEVICES.record(fw)


def review_inventory(firewalls):
    """After authentication: drop duplicate sessions, check each firewall's reported details against
    the target list, pair up HA units, and show the result for the whole list."""
    for fw in firewalls:
        fw.notes = []
    drop_duplicates(firewalls)
    for fw in firewalls:
        if fw.authenticated:
            note = hostname_note(fw)
            fw.notes += ([note] if note else []) + known_data_notes(fw)
    for fw, notes in correlate_ha(firewalls).items():
        fw.notes += notes
    record_devices(firewalls)

    print()
    print_table([{
        '#': str(fw.number),
        'Firewall': fw.name,
        'Hostname': fw.hostname or (f"{fw.expected_hostname} (list)" if fw.expected_hostname else '-'),
        'Model': fw.model or '-',
        'PAN-OS': fw.sw_version or '-',
        'HA': ha_label(fw) if fw.authenticated else '-',
        'HA Peer': peer_text(fw),
        'Result': fw.auth_result or '-',
        'Notes': '; '.join(fw.notes) if fw.auth_result == PASS and fw.authenticated else fw.auth_reason,
    } for fw in firewalls])
    counts = {result: sum(fw.auth_result == result for fw in firewalls) for result in (PASS, FAIL, SKIPPED)}
    print(f"\nAuthentication: {counts[PASS]} passed, {counts[FAIL]} failed"
          + (f", {counts[SKIPPED]} skipped" if counts[SKIPPED] else ''))
    pairs = {frozenset((fw, fw.peer)) for fw in firewalls if fw.peer}
    unpaired = [fw for fw in firewalls if fw.authenticated and fw.ha and fw.ha['enabled'] and not fw.peer]
    if pairs or unpaired:
        print(f"HA: {len(pairs)} pair(s) in the list"
              + (f"; peer not in the list for {', '.join(f'#{fw.number}' for fw in unpaired)}" if unpaired else ''))
    flagged = [fw for fw in firewalls if fw.notes and fw.authenticated]
    if flagged:
        print("\nCheck these firewalls:")
        for fw in flagged:
            for note in fw.notes:
                print(f"  {fw}: {note}")
