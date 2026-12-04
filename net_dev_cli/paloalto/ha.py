"""HA state: reading it, how it's shown, and finding each firewall's peer."""

import requests

from net_dev_cli.devices import state_text
from net_dev_cli.paloalto.api import PanError, connection_error_text


# The active unit of a pair (listed first)
HA_ACTIVE_STATES = ('active', 'active-primary')


def ha_label(fw):
    """HA_Active, HA_Passive or Standalone - or HA_ plus any other state the firewall reports
    (HA_Active-Primary, HA_Suspended, HA_Non-Functional...). '-' if the state couldn't be read."""
    if fw.ha is None:
        return '-'
    if not fw.ha['enabled']:
        return 'Standalone'
    return f"HA_{state_text(fw.ha['local'].get('state'))}"


def poll_ha(fw):
    """Read the HA state after authentication. A failure only leaves the state unknown."""
    try:
        fw.read_ha()
    except (PanError, requests.RequestException) as e:
        fw.ha = None
        print(f"{fw}: could not read the HA state: {connection_error_text(e)}")


# Versions compared between the two units of a pair
HA_VERSION_FIELDS = ('PAN-OS', 'Apps & Threats', 'Antivirus')


def unit_text(fw):
    return f"#{fw.number} {fw.hostname or fw.expected_hostname or fw.name}"


def find_peer(fw, firewalls, need_ha=True):
    """The firewall in firewalls that fw's HA state names as its peer, or None if it isn't there.

    Matched by the peer serial number fw's HA detail reports, against each firewall's serial number
    (reported, or from the data file for one not connected yet). Failing that, by the peer's
    management IP against each firewall's own management IP, its HA management IP and the IP this
    session connects to - so a peer reached through NAT is still found. Hostnames are never used to
    pair firewalls. A firewall whose serial is known and differs never matches. With need_ha (the default) only
    firewalls whose HA state was read and shows HA are considered; without it, a listed firewall that
    isn't authenticated can match by IP too.
    """
    peer = fw.ha['peer']
    serial, mgmt_ip = peer.get('serial'), peer.get('mgmt_ip')
    candidates = []
    for other in firewalls:
        if other is fw:
            continue
        if other.ha is not None and not other.ha['enabled']:
            continue
        if need_ha and other.ha is None:
            continue
        candidates.append(other)
    def serials(other):
        """What other's serial number is: reported, or (not connected yet) from the data file."""
        local = other.ha['local'] if other.ha else {}
        found = {other.serial, local.get('serial')} - {None, ''}
        return found or ({other.known.get('serial')} - {None, ''})

    if serial:
        for other in candidates:
            if serial in serials(other):
                return other
    if mgmt_ip:
        for other in candidates:
            local = other.ha['local'] if other.ha else {}
            # A unit whose serial is known and differs is a different firewall, whatever its IP
            known = serials(other)
            if serial and known and serial not in known:
                continue
            if mgmt_ip in {other.mgmt_ip, local.get('mgmt_ip'), other.ip} - {None, ''}:
                return other
    return None


def ha_pair(fw, other):
    """One HA pair for the status table. fw is a connected unit; other is its connected peer, or None
    (then fw.peer, from correlate_ha, names a listed peer that isn't authenticated). The active (or
    active-primary) unit goes first."""
    units = sorted([fw] + ([other] if other else []), key=lambda u: u.ha['local']['state'] not in HA_ACTIVE_STATES)
    first, second = units[0], (units[1] if other else None)
    peer_view = second.ha['local'] if second else first.ha['peer']
    differences = [f"{name} {first.ha['local'][name]} / {peer_view[name]}" for name in HA_VERSION_FIELDS
                   if first.ha['local'].get(name) and peer_view.get(name)
                   and first.ha['local'][name] != peer_view[name]]
    return {
        'first': first,
        'second': second,
        'second_text': unit_text(second) if second else
                       f"{unit_text(first.peer)} ({'HA state unknown' if first.peer.authenticated else 'not authenticated'})"
                       if getattr(first, 'peer', None) else
                       f"{peer_view.get('mgmt_ip') or peer_view.get('serial') or 'peer'} (not in list)",
        'states': f"{state_text(first.ha['local']['state'])} / {state_text(peer_view.get('state'))}",
        'link': first.ha['peer'].get('conn') or '-',
        'sync': first.ha['running_sync'],
        'differences': differences,
    }


def sync_text(sync):
    return sync.capitalize() if sync else 'Unknown'
