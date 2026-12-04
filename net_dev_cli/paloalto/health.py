"""Run Health Check: the checks, HA pair validation, and the results."""

import datetime
import re
import textwrap
import time

import requests

from net_dev_cli.runlog import log_only
from net_dev_cli.console import menu, print_table, stage
from net_dev_cli.devices import state_text
from net_dev_cli.paloalto.api import (
    DISK_SPACE_CMD, FAIL, HA_STATE_CMD, JOBS_ALL_CMD, PASS, PanError, connection_error_text, ident, parallel,
    parse_disk_space, parse_ha,
)
from net_dev_cli.paloalto.ha import find_peer, ha_pair, poll_ha, sync_text, unit_text
from net_dev_cli.paloalto.auth import correlate_ha, record_devices
from net_dev_cli.paloalto.selection import print_skipped, select_firewalls, skipped_rows
from net_dev_cli.paloalto.jobs import PANREPO, write_results
from net_dev_cli.paloalto.snapshots import create_snapshots, download_device_state, download_snapshots
from net_dev_cli.paloalto.logsearch import fetch_logs, log_failure_text, log_time
from net_dev_cli.paloalto.health_thresholds import HEALTH_CHECKS, HEALTH_PATH, load_health_checks


def ha_pairs(selected, firewalls):
    """The HA pairs among the selected firewalls, from each unit's latest HA state (fw.ha), for the
    pairs table: [ha_pair(...)], plus {fw: [pairing notes]}. A connected
    peer that wasn't selected is read too, so both sides are current."""
    # Re-pair from the fresh states (a failover or a fixed config may have changed them)
    notes = correlate_ha(firewalls)
    record_devices(selected)
    connected = [fw for fw in firewalls if fw.authenticated]
    pairs, paired = [], set()
    for fw in selected:
        if fw in paired or not fw.ha or not fw.ha['enabled']:
            continue
        other = find_peer(fw, connected)
        if other and other not in selected:
            poll_ha(other)
            other = other if other.ha and other.ha['enabled'] else None
        paired.update(u for u in (fw, other) if u)
        pairs.append(ha_pair(fw, other))
    return pairs, notes


def print_ha_pairs(pairs, selected, notes):
    """One row per HA pair: both units, their states, the peer link, config sync and any version difference."""
    stage('HA Pairs')
    if pairs:
        print_table([{
            '#': str(number),
            'Unit 1': unit_text(pair['first']),
            'Unit 2': pair['second_text'],
            'HA State': pair['states'],
            'Peer Link': pair['link'],
            'Config Sync': sync_text(pair['sync']),
            'Versions': '; '.join(pair['differences']) or 'Match',
        } for number, pair in enumerate(pairs, 1)])
    else:
        print("No HA pairs among the chosen firewalls.")
    standalone = [fw for fw in selected if fw.ha is not None and not fw.ha['enabled']]
    unknown = [fw for fw in selected if fw.ha is None]
    if standalone:
        print(f"\nStandalone: {', '.join(unit_text(fw) for fw in standalone)}")
    if unknown:
        print(f"\nHA state unknown: {', '.join(unit_text(fw) for fw in unknown)}")
    flagged = [(fw, note) for fw in selected for note in notes.get(fw, [])]
    if flagged:
        print("\nCheck these HA pairs:")
        for fw, note in flagged:
            print(f"  {fw}: {note}")




# Run Health Check (Palo Firewall Management option 7). Every check is read-only. PASS and FAIL as above.
WARN, ERROR, NOT_APPLICABLE = 'WARN', 'ERROR', 'N/A'
# Order in the details: the worst first
STATUS_ORDER = {FAIL: 0, ERROR: 1, WARN: 2, PASS: 3, NOT_APPLICABLE: 4}
CHASSIS_LEDS_CMD = '<show><system><state><filter>chassis.leds</filter></state></system></show>'
MP_EXPORTS_CMD = '<show><system><state><filter>sys.monitor.s0.mp.exports</filter></state></system></show>'
RESOURCES_CMD = '<show><system><resources></resources></system></show>'
ENVIRONMENT_CMD = '<show><system><environmentals></environmentals></system></show>'
SESSION_INFO_CMD = '<show><session><info></info></session></show>'
RESOURCE_MONITOR_CMD = ('<show><running><resource-monitor><minute><last>5</last></minute></resource-monitor>'
                        '</running></show>')
INTERFACES_CMD = '<show><interface>all</interface></show>'
LOGGING_STATUS_CMD = '<show><logging-status></logging-status></show>'
PANORAMA_STATUS_CMD = '<show><panorama-status></panorama-status></show>'
LICENSE_INFO_CMD = '<request><license><info></info></license></request>'
PENDING_CHANGES_CMD = '<check><pending-changes></pending-changes></check>'
# Read from the firewall's own (candidate) config with type=config action=get
CERTIFICATE_XPATHS = ('/config/shared/certificate', '/config/devices/entry/vsys/entry/certificate')
# Most System log entries one health check reads from a firewall
HEALTH_LOG_LIMIT = 1000
UPTIME = re.compile(r'(\d+)\s+days?,\s*(\d+):(\d+):(\d+)')
# chassis.leds: { 'alarm': Off, 'fans': Green, 'ha': Off, 'status': Green, 'temp': Green, }
LED = re.compile(r"'([\w.-]+)'\s*:\s*'?([^,'}]*?)'?\s*(?:,|\})")
LED_PROBLEM = re.compile(r'red|amber|yellow|orange', re.IGNORECASE)
MP_CPU = re.compile(r"""["']cpu["']\s*:\s*\{[^}]{0,800}?["']1minavg["']\s*:\s*([\d.]+)""")
TOP_CPU_IDLE = re.compile(r'([\d.]+)\s*%?\s*id\b')
TOP_MEM = re.compile(r'^\s*(?:[KMGT]i?B\s+)?Mem\s*:(.*)$', re.MULTILINE | re.IGNORECASE)
TOP_SWAP = re.compile(r'^\s*(?:[KMGT]i?B\s+)?Swap\s*:(.*)$', re.MULTILINE | re.IGNORECASE)
TOP_FIELD = re.compile(r'([\d.]+)\s*[kmg]?\s+(total|free|used|buff/cache|buffers|avail|cached)', re.IGNORECASE)
GOOD_HA_STATES = {'active', 'passive', 'active-primary', 'active-secondary'}
HA_LINKS = (('conn-ha1', 'HA1', 'ha1_down'), ('conn-ha2', 'HA2', 'ha2_down'),
            ('conn-ha1-backup', 'HA1 backup', 'backup_link_down'), ('conn-ha2-backup', 'HA2 backup', 'backup_link_down'))
# Logical interfaces without a port of their own, and the HA and management ports (the HA check covers those)
UNCHECKED_INTERFACE = re.compile(r'^(tunnel|loopback|vlan|ha\d|mgmt)', re.IGNORECASE)
# A show logging-status row for a log type that has been forwarded: type, last created, last forwarded
LOG_FORWARDED_ROW = re.compile(r'^\s*[\w-]+\s+\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\s+\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}',
                               re.MULTILINE)
JOB_TIME = '%Y/%m/%d %H:%M:%S'
PERMISSION_ERROR = re.compile(r'privilege|permission|unauthori|not allowed', re.IGNORECASE)


class HealthContext:
    """What every check of one firewall shares: the firewall, its show system info reply and its own
    clock (log and job times are in the firewall's time zone)."""

    def __init__(self, fw, info):
        self.fw, self.info = fw, info
        self.now, self.clock_note = firewall_clock(info)
        model = (info.findtext('model') or '').strip().upper()
        self.vm = model.startswith('PA-VM') or info.find('vm-license') is not None


def firewall_clock(info):
    """(the firewall's local time from show system info, note): 'Mon Nov 16 19:34:01 2026'. This PC's
    clock, with a note saying so, if it can't be read."""
    text = re.sub(r'(\d+:\d+:\d+) [A-Za-z]{2,5} ', r'\1 ', ' '.join((info.findtext('time') or '').split()))
    try:
        return datetime.datetime.strptime(text, '%a %b %d %H:%M:%S %Y'), ''
    except ValueError:
        return datetime.datetime.now(), f"the firewall's clock couldn't be read ({text or 'no time'}) - this PC's clock used"


def text_of(element):
    """All the text in a reply element - for the commands that answer with a block of CLI text."""
    return '' if element is None else ''.join(element.itertext())


def severity_status(severity):
    """'warn' -> WARN, 'fail' -> FAIL, 'off' -> None (not reported)."""
    return {'warn': WARN, 'fail': FAIL}.get(severity)


def over(value, warn, fail):
    """FAIL, WARN or PASS for a value where higher is worse. A threshold of 0 is off."""
    if fail and value >= fail:
        return FAIL
    if warn and value >= warn:
        return WARN
    return PASS


def below(value, warn, fail):
    """FAIL, WARN or PASS for a value where lower is worse (uptime). A threshold of 0 is off."""
    if fail and value < fail:
        return FAIL
    if warn and value < warn:
        return WARN
    return PASS


def days_left_status(days, warn, fail):
    """For a license or certificate with this many days left: expired is always a FAIL."""
    if days < 0 or (fail and days <= fail):
        return FAIL
    if warn and days <= warn:
        return WARN
    return PASS


def hc_system_info(ctx, s):
    info, found, ok = ctx.info, [], []
    uptime = ' '.join((info.findtext('uptime') or '').split())
    match = UPTIME.search(uptime)
    if match:
        hours = int(match[1]) * 24 + int(match[2]) + int(match[3]) / 60
        status = below(hours, s('uptime_warn_hours'), s('uptime_fail_hours'))
        if status == PASS:
            ok.append(f"up {uptime}")
        else:
            found.append((status, f"up only {uptime} - it restarted recently",
                          "Check the System log for why it restarted: a planned restart, a crash or a power loss."))
    cert = (info.findtext('device-certificate-status') or '').strip()
    status = severity_status(s('device_certificate'))
    if cert and cert.lower() != 'valid' and status:
        found.append((status, f"device certificate {cert}",
                      "Fetch the device certificate: Device > Setup > Management > Device Certificate (needs a "
                      "one-time password from the Customer Support Portal)."))
    elif cert:
        ok.append(f"device certificate {cert}")
    if ctx.vm:
        vm_license = (info.findtext('vm-license') or '').strip()
        status = severity_status(s('vm_license'))
        if vm_license.lower() in ('', 'none', 'unknown') and status:
            found.append((status, f"no VM license (vm-license {vm_license or 'empty'})",
                          "License the VM-Series: Device > Licenses, or request license fetch."))
        elif vm_license:
            ok.append(f"VM license {vm_license}")
    return found or [(PASS, '; '.join(ok) or 'nothing to report', '')]


def hc_chassis_leds(ctx, s):
    if ctx.vm:
        return [(NOT_APPLICABLE, 'VM-Series - no chassis LEDs', '')]
    leds = [(name, value.strip()) for name, value in LED.findall(text_of(ctx.fw.op(CHASSIS_LEDS_CMD)))]
    if not leds:
        return [(NOT_APPLICABLE, 'no chassis LEDs reported', '')]
    ignore = {name.lower() for name in s('ignore')}
    bad = [f"{name} {value}" for name, value in leds if name.lower() not in ignore
           and ((name.lower() == 'alarm' and value.lower() not in ('off', '')) or LED_PROBLEM.search(value))]
    status = severity_status(s('not_green'))
    if bad and status:
        return [(status, f"LED {', '.join(bad)}",
                 "Look at the firewall and its hardware guide for what the LED means; Environmentals and the "
                 "System log usually say which part.")]
    return [(PASS, ', '.join(f"{name} {value}" for name, value in leds), '')]


def sensor_reading(values):
    for tag, unit in (('DegreesC', ' C'), ('RPMs', ' RPM'), ('Volts', ' V')):
        if values.get(tag):
            return f" ({values[tag]}{unit})"
    return ''


SENSOR_HINTS = {
    'thermal': "Check the airflow, the fans and the room temperature.",
    'fan': "A fan has failed or is failing - replace it (RMA).",
    'fantray': "A fan tray has failed or is failing - replace it (RMA).",
    'power': "Check the power feed and the power supply.",
    'power-supply': "Check the power supply and its power feed.",
}


def hc_environment(ctx, s):
    if ctx.vm:
        return [(NOT_APPLICABLE, 'VM-Series - no hardware sensors', '')]
    result = ctx.fw.op(ENVIRONMENT_CMD)
    sensors = [(section.tag, {child.tag: (child.text or '').strip() for child in entry})
               for section in (result if result is not None else []) for entry in section.iter('entry')]
    if not sensors:
        return [(NOT_APPLICABLE, 'no hardware sensors reported', '')]
    alarm, missing, margin = severity_status(s('alarm')), severity_status(s('power_supply_missing')), s('temp_margin_warn')
    found = []
    for section, values in sensors:
        name = values.get('description') or f"{section} slot {values.get('slot', '?')}"
        if section == 'power-supply' and values.get('Inserted', '').lower() == 'false':
            if missing:
                found.append((missing, f"{name}: not inserted",
                              "Insert the power supply - or, on a single-PSU install, set "
                              "environment_power_supply_missing to OFF."))
            continue
        if values.get('alarm', '').lower() == 'true':
            if alarm:
                found.append((alarm, f"{name}: alarm{sensor_reading(values)}", SENSOR_HINTS.get(section, '')))
            continue
        if section == 'thermal' and margin:
            try:
                degrees, highest = float(values['DegreesC']), float(values['max'])
            except (KeyError, ValueError):
                continue
            if highest - degrees <= margin:
                found.append((WARN, f"{name}: {degrees:g} C, within {margin} C of its {highest:g} C maximum",
                              SENSOR_HINTS['thermal']))
    return found or [(PASS, f"{len(sensors)} sensors, no alarms", '')]


def top_fields(pattern, text):
    match = pattern.search(text)
    return {label.lower(): float(number) for number, label in TOP_FIELD.findall(match[1])} if match else {}


def parse_top(text):
    """{'cpu': %, 'memory': % used, 'swap': % used} from show system resources (top), whichever it has.
    Memory used leaves out buffers and cache. Handles both top formats (MiB Mem ... avail Mem, and the
    older Mem: ...k total with buffers and cached)."""
    values = {}
    idle = TOP_CPU_IDLE.search(text)
    if idle:
        values['cpu'] = max(0.0, 100 - float(idle[1]))
    memory, swap = top_fields(TOP_MEM, text), top_fields(TOP_SWAP, text)
    if memory.get('total'):
        if 'avail' in swap:
            used = memory['total'] - swap['avail']
        elif 'buffers' in memory or 'cached' in swap:
            used = memory.get('used', 0) - memory.get('buffers', 0) - swap.get('cached', 0)
        else:
            used = memory.get('used', memory['total'] - memory.get('free', 0) - memory.get('buff/cache', 0))
        values['memory'] = max(0.0, used * 100 / memory['total'])
    if swap.get('total'):
        values['swap'] = swap.get('used', 0) * 100 / swap['total']
    return values


MP_HINTS = {
    'cpu': "See what's busy with show system resources (top): a commit, a log query, a report or a "
           "process stuck at high CPU.",
    'memory': "show system resources: look for a process using a lot of memory. A process (or firewall) "
              "restart may be needed - check with TAC first.",
    'swap': "Swap in use means management memory is short - see the memory figure and show system resources.",
}


def hc_mp_resources(ctx, s):
    """Management CPU (the 1-minute average), memory and swap. top's %Cpu(s) line is never used for the
    CPU: on models whose dataplane shares the CPU (pan_task busy-polls its cores) it reads 80-100% on an
    idle firewall. If the 1-minute average can't be read, CPU isn't judged and the reply goes to the run
    log, so its format can be checked."""
    cpu, exports = None, ''
    try:
        exports = text_of(ctx.fw.op(MP_EXPORTS_CMD))
        match = MP_CPU.search(exports)
        cpu = float(match[1]) if match else None
    except PanError as e:
        if not ctx.fw.authenticated:
            raise
        exports = f"(error: {e})"
    top = text_of(ctx.fw.op(RESOURCES_CMD))
    values = parse_top(top)
    values['cpu'] = cpu
    if cpu is None:
        log_only(f"{ctx.fw}: health check - no management CPU 1-minute average in "
                 f"sys.monitor.s0.mp.exports, so CPU wasn't judged. Reply: {' '.join(exports.split())[:1500]}"
                 f"\n  show system resources (first lines): {' | '.join(top.strip().splitlines()[:12])}")
    found, ok = [], []
    for key, label in (('cpu', 'CPU'), ('memory', 'memory'), ('swap', 'swap')):
        if values.get(key) is None:
            continue
        status = over(values[key], s(f'{key}_warn'), s(f'{key}_fail'))
        text = f"{label} {values[key]:.0f}%" + (' (1-minute average)' if key == 'cpu' else '')
        if status == PASS:
            ok.append(text)
        else:
            found.append((status, f"management {text}", MP_HINTS[key]))
    if not found and not ok:
        raise PanError("show system resources didn't give memory figures, and the CPU average couldn't be read")
    if cpu is None:
        ok.append("CPU not read (no 1-minute average reported)")
    return found or [(PASS, ', '.join(ok), '')]


def numbers(text):
    """'1,2,3' -> [1.0, 2.0, 3.0]"""
    return [float(n) for n in re.findall(r'\d+(?:\.\d+)?', text or '')]


DATAPLANE_HINTS = {
    'cpu': "See what's using the dataplane: show running resource-monitor, and the traffic and session trend "
           "(Monitor > ACC).",
    'packet_buffer': "Buffer pressure: look for a traffic burst or a flood (show counter global filter delta yes "
                     "severity drop) and check Zone/DoS Protection.",
    'packet_descriptor': "Descriptor pressure: look for a traffic burst or a flood (show counter global filter "
                         "delta yes severity drop).",
}


def hc_dataplane(ctx, s):
    result = ctx.fw.op(RESOURCE_MONITOR_CMD)
    processors = result.find('resource-monitor/data-processors') if result is not None else None
    if processors is None or not len(processors):
        return [(NOT_APPLICABLE, 'no dataplane figures reported', '')]
    found, ok = [], []

    def judge(key, value, text):
        status = over(value, s(f'{key}_warn'), s(f'{key}_fail'))
        if status == PASS:
            ok.append(text)
        else:
            found.append((status, text, DATAPLANE_HINTS[key]))

    for dp in processors:
        minute = dp.find('minute')
        minute = dp if minute is None else minute
        name = dp.tag + ' ' if len(processors) > 1 else ''
        loads = [sum(v) / len(v) for v in (numbers(e.findtext('value')) for e in minute.findall('cpu-load-average/entry')) if v]
        if loads:
            judge('cpu', sum(loads) / len(loads),
                  f"{name}CPU {sum(loads) / len(loads):.0f}% (busiest core {max(loads):.0f}%)")
        # 'packet buffer (average)' and '(maximum)', or plain 'packet buffer' on older releases. Where both
        # are reported, the average series is judged (its highest minute); the maximum is a momentary peak.
        entries = [((e.findtext('name') or '').strip(), numbers(e.findtext('value')))
                   for e in minute.findall('resource-utilization/entry')]
        labels = {label.lower() for label, _ in entries}
        for label, values in entries:
            lower = label.lower()
            key = ('packet_buffer' if lower.startswith('packet buffer') else
                   'packet_descriptor' if lower.startswith('packet descriptor') else None)
            if not key or not values or ('(maximum)' in lower and lower.replace('(maximum)', '(average)') in labels):
                continue
            judge(key, max(values), f"{name}{label} {max(values):.0f}%")
    if not found and not ok:
        return [(NOT_APPLICABLE, 'no dataplane figures reported', '')]
    return found or [(PASS, ', '.join(ok) + ' (5-minute)', '')]


def hc_sessions(ctx, s):
    result = ctx.fw.op(SESSION_INFO_CMD)
    try:
        active, maximum = (int((result.findtext(tag) or '').strip()) for tag in ('num-active', 'num-max'))
    except (AttributeError, ValueError):
        raise PanError("show session info gave no session counts")
    if not maximum:
        return [(NOT_APPLICABLE, f"{active:,} sessions (no maximum reported)", '')]
    percent = active * 100 / maximum
    status = over(percent, s('used_warn'), s('used_fail'))
    text = f"{active:,} of {maximum:,} sessions ({percent:.0f}%)"
    return [(status, text, '' if status == PASS else
             "Find the top sources (Monitor > ACC, show session all filter count yes), check the session "
             "timeouts, and look for a flood.")]


def hc_ha(ctx, s):
    fw = ctx.fw
    result = fw.op(HA_STATE_CMD)
    fw.ha = parse_ha(result)
    if not fw.ha['enabled']:
        return [(NOT_APPLICABLE, 'HA not enabled (standalone)', '')]
    group = result.find('group')
    group = result if group is None else group
    local, peer = group.find('local-info'), group.find('peer-info')
    state, peer_state = fw.ha['local']['state'], fw.ha['peer'].get('state', '')
    found = []

    def add(setting, text, hint):
        status = severity_status(s(setting))
        if status:
            found.append((status, text, hint))

    if state not in GOOD_HA_STATES:
        add('state', f"this unit is {state_text(state)}",
            "show high-availability all gives the reason (suspended by an admin, a link or path monitor, a "
            "version mismatch...). request high-availability state functional brings back a suspended unit.")
    elif state == peer_state == 'active':
        add('state', "both units are Active",
            "Split brain: the units can't see each other over HA1 - check the HA1 links (and backup) now.")
    connection = fw.ha['peer'].get('conn', '').lower()
    if connection and connection != 'up':
        peer_name = fw.ha['peer'].get('mgmt_ip') or fw.ha['peer'].get('serial') or 'peer'
        add('peer_down', f"peer {peer_name} not connected ({connection}, peer state {state_text(peer_state)})",
            "Check the peer is up, and the HA1 link between the units.")
    for tag, label, setting in HA_LINKS:
        link = peer.find(tag) if peer is not None else None
        link_status = (link.findtext('conn-status') or '').strip().lower() if link is not None else ''
        if link_status and link_status != 'up':
            add(setting, f"{label} link {link_status}", f"Check the {label} cable, ports and IP settings on both units.")
    sync = fw.ha['running_sync']
    if sync and sync != 'synchronized' and (group.findtext('running-sync-enabled') or 'yes').strip().lower() == 'yes':
        add('config_sync', f"config {sync_text(sync)}",
            "Sync it by hand from the active unit once the cause is fixed (Dashboard > High Availability > "
            "Sync to peer, or request high-availability sync-to-remote running-config).")
    mismatched = [child.tag[:-len('-compat')] for child in (local if local is not None else [])
                  if child.tag.endswith('-compat') and (child.text or '').strip().lower() == 'mismatch']
    if mismatched:
        add('version_mismatch', f"doesn't match the peer: {', '.join(mismatched)}",
            "Bring both units to the same PAN-OS and content versions.")
    summary = f"{state_text(state)}, peer {state_text(peer_state)}, config {sync_text(sync)}"
    return found or [(PASS, summary, '')]


def hc_interfaces(ctx, s):
    result = ctx.fw.op(INTERFACES_CMD)
    ports = {(e.findtext('name') or '').strip(): (e.findtext('state') or '').strip().lower()
             for e in (result.findall('hw/entry') if result is not None else [])}
    ignore = {name.lower() for name in s('ignore')}
    status = severity_status(s('down'))
    found, checked = [], 0
    for entry in result.findall('ifnet/entry') if result is not None else []:
        name = (entry.findtext('name') or '').strip()
        zone, ip, fwd = ((entry.findtext(tag) or '').strip() for tag in ('zone', 'ip', 'fwd'))
        if not name or UNCHECKED_INTERFACE.match(name) or fwd.lower() == 'ha':
            continue
        configured = [text for value, text in ((zone, f"zone {zone}"), (ip, ip), (fwd, fwd))
                      if value and value.upper() != 'N/A']
        port = name.split('.')[0]
        if not configured or name.lower() in ignore or port.lower() in ignore or port not in ports:
            continue
        checked += 1
        if ports[port] == 'down' and status:
            found.append((status, f"{name} down ({', '.join(configured)})",
                          "Check the cable, the transceiver and the switch port - or, if it's meant to be down, "
                          "add it to interfaces_ignore."))
    return found or [(PASS, f"{checked} configured interface(s) up", '')]


def hc_system_log(ctx, s):
    from collections import Counter
    hours = s('hours')
    since = ctx.now - datetime.timedelta(hours=hours)
    query = f"( severity geq high ) and ( receive_time geq '{since:%Y/%m/%d %H:%M:%S}' )"
    try:
        entries = fetch_logs(ctx.fw, 'system', query, HEALTH_LOG_LIMIT, ctx.fw.check_timeout[1])
    except PanError as e:
        raise PanError(log_failure_text(e), e.status_code)
    exclude = {eventid.lower() for eventid in s('exclude_eventids')}
    counted = [e for e in entries if (e.get('eventid') or '').lower() not in exclude]
    capped = '+' if len(entries) >= HEALTH_LOG_LIMIT else ''
    found, totals = [], []
    for severity in ('critical', 'high'):
        matching = [e for e in counted if (e.get('severity') or '').lower() == severity]
        totals.append(f"{len(matching)}{capped if matching else ''} {severity}")
        status = over(len(matching), s(f'{severity}_warn'), s(f'{severity}_fail'))
        if status == PASS:
            continue
        top = Counter(e.get('eventid') or '?' for e in matching).most_common(5)
        latest = matching[0]
        found.append((status, f"{len(matching)}{capped} {severity} in {hours}h ({', '.join(f'{eventid} x{n}' for eventid, n in top)}); "
                              f"latest {log_time(latest)}: {(latest.get('opaque') or '')[:150]}",
                      f"Monitor > Logs > System, filter ( severity eq {severity} ). Known noise can go in "
                      f"system_log_exclude_eventids."))
    excluded = len(entries) - len(counted)
    summary = f"{', '.join(totals)} in {hours}h" + (f" ({excluded} excluded by event ID)" if excluded else '')
    return found or [(PASS, summary, '')]


def hc_log_forwarding(ctx, s):
    text = text_of(ctx.fw.op(LOGGING_STATUS_CMD))
    connected = re.findall(r'[^\n]*\bactive and connected\b[^\n]*', text, re.IGNORECASE)
    forwarded = LOG_FORWARDED_ROW.findall(text)
    if connected or forwarded:
        return [(PASS, ' '.join(connected[0].split()) if connected else
                 f"forwarding - {len(forwarded)} log type(s) with a last-forwarded time", '')]
    reasons = sorted({' '.join(line.split()) for line in re.findall(r'[^\n]*Not Sending[^\n]*', text, re.IGNORECASE)})
    detail = f"logs not forwarded ({'; '.join(reasons[:3]) or 'no forwarding destination reported'})"
    status = severity_status(s('not_forwarding'))
    if not status:
        return [(NOT_APPLICABLE, detail, '')]
    return [(status, detail,
             "Check the Panorama / Log Collector connection (show logging-status, Device > Log Settings). Syslog "
             "isn't shown here - turn log_forwarding off for a firewall that only logs locally or to syslog.")]


def hc_panorama(ctx, s):
    text = text_of(ctx.fw.op(PANORAMA_STATUS_CMD))
    servers = re.findall(r'Panorama Server\s*(\d+)\s*:\s*(\S+)(.*?)(?=Panorama Server|\Z)', text, re.DOTALL)
    if not servers:
        return [(NOT_APPLICABLE, 'not managed by Panorama', '')]
    status = severity_status(s('disconnected'))
    found, ok = [], []
    for number, address, rest in servers:
        match = re.search(r'Connected\s*:\s*(\w+)', rest)
        if match and match[1].lower() == 'yes':
            ok.append(f"Panorama {address} connected")
        elif status:
            found.append((status, f"Panorama server {number} ({address}) not connected",
                          "Check the route and that TCP 3978 to Panorama is open, and that Panorama has this "
                          "firewall's serial number."))
    return found or [(PASS, '; '.join(ok) or 'Panorama status read', '')]


def license_date(text):
    """A license's expiry ('November 01, 2026') as a date; None for 'Never'. ValueError if unreadable."""
    text = ' '.join(text.split())
    if text.lower() == 'never':
        return None
    for layout in ('%B %d, %Y', '%b %d, %Y', '%Y/%m/%d', '%Y-%m-%d'):
        try:
            return datetime.datetime.strptime(text, layout).date()
        except ValueError:
            pass
    raise ValueError(text)


def hc_licenses(ctx, s):
    result = ctx.fw.op(LICENSE_INFO_CMD)
    # A renewal leaves the old entry beside the new one, so each feature keeps its latest expiry
    best = {}
    for entry in result.iter('entry') if result is not None else []:
        feature = (entry.findtext('feature') or entry.findtext('description') or '').strip()
        if not feature:
            continue
        expires = (entry.findtext('expires') or '').strip()
        try:
            date = license_date(expires)
            rank = (2, datetime.date.max) if date is None else (1, date)
        except ValueError:
            date, rank = expires, (0, datetime.date.min)
        expired = (entry.findtext('expired') or '').strip().lower() == 'yes'
        if feature not in best or rank > best[feature][0]:
            best[feature] = (rank, date, expired)
    if not best:
        return [(NOT_APPLICABLE, 'no licenses installed', '')]
    ignore = {name.lower() for name in s('ignore')}
    today = ctx.now.date()
    found, dated = [], []
    for feature, (rank, date, expired) in sorted(best.items()):
        if feature.lower() in ignore or rank[0] != 1:
            continue
        days = (date - today).days
        status = FAIL if expired else days_left_status(days, s('expiry_warn_days'), s('expiry_fail_days'))
        dated.append((days, feature, date))
        if status != PASS:
            found.append((status, f"{feature} {'expired' if days < 0 else 'expires'} {date:%Y-%m-%d}"
                                  + ('' if days < 0 else f" ({days} days)"),
                          "Renew it on the Customer Support Portal, then Device > Licenses > Retrieve license keys. "
                          "If it's no longer used, add it to licenses_ignore."))
    if found:
        return found
    if dated:
        days, feature, date = min(dated)
        return [(PASS, f"{len(best)} license(s); next to expire: {feature} {date:%Y-%m-%d} ({days} days)", '')]
    return [(PASS, f"{len(best)} license(s), none expiring", '')]


def hc_disk(ctx, s):
    disks = parse_disk_space(text_of(ctx.fw.op(DISK_SPACE_CMD)))
    if not disks:
        raise PanError("show system disk-space gave no partitions")
    ignore = set(s('ignore'))
    panrepo_fail = s('panrepo_free_fail_gb')
    found, ok = [], []
    for mount, sizes in disks.items():
        total = sizes['used'] + sizes['free']
        if mount in ignore or not total:
            continue
        percent = sizes['used'] * 100 / total
        status = over(percent, s('used_warn'), s('used_fail'))
        text = f"{mount} {percent:.0f}% used, {sizes['free'] / 1024:.1f} GB free"
        if mount == PANREPO and panrepo_fail and sizes['free'] < panrepo_fail * 1024:
            status = FAIL
            text += f" (under {panrepo_fail} GB)"
        if status == PASS:
            ok.append((percent, mount))
        else:
            found.append((status, text,
                          "Free space: Delete old PAN-OS images and content (Manage PAN-OS Updates / Manage Content "
                          "Updates), old config snapshots and tech-support files."))
    if found:
        return found
    percent, mount = max(ok, default=(0, '-'))
    return [(PASS, f"{len(ok)} partition(s); fullest {mount} {percent:.0f}%", '')]


def hc_pending_changes(ctx, s):
    answer = text_of(ctx.fw.op(PENDING_CHANGES_CMD)).strip().lower()
    status = severity_status(s('uncommitted'))
    if answer == 'yes' and status:
        return [(status, "the candidate config has changes that aren't committed",
                 "Commit them, or revert them (Config > Revert Changes) - an uncommitted change goes live with "
                 "the next commit, whoever makes it.")]
    return [(PASS, 'no uncommitted changes' if answer == 'no' else f"check pending-changes: {answer or 'no answer'}", '')]


def hc_jobs(ctx, s):
    result = ctx.fw.op(JOBS_ALL_CMD)
    hours, running_limit = s('hours'), s('running_warn_minutes')
    since = ctx.now - datetime.timedelta(hours=hours)
    failed, running = [], []
    for job in result.iter('job') if result is not None else []:
        values = {child.tag: (child.text or '').strip() for child in job if len(child) == 0}
        try:
            queued = datetime.datetime.strptime(' '.join(values.get('tenq', '').split()), JOB_TIME)
        except ValueError:
            continue
        status, outcome = values.get('status', '').upper(), values.get('result', '').upper()
        text = f"{values.get('id', '?')} {values.get('type') or 'job'} ({queued:%Y-%m-%d %H:%M})"
        if status == 'FIN' and outcome == 'FAIL' and queued >= since:
            failed.append(text)
        elif status == 'ACT' and running_limit and ctx.now - queued >= datetime.timedelta(minutes=running_limit):
            running.append(f"{text}, {int((ctx.now - queued).total_seconds() // 60)} min")
    found = []
    status = severity_status(s('failed'))
    if failed and status:
        found.append((status, f"{len(failed)} failed job(s) in {hours}h: {', '.join(failed[:5])}"
                              + (f" and {len(failed) - 5} more" if len(failed) > 5 else ''),
                      "show jobs id <id> gives the reason."))
    if running:
        found.append((WARN, f"still running: {', '.join(running[:5])}",
                      "show jobs id <id>: check it's progressing, not stuck."))
    return found or [(PASS, f"no failed jobs in {hours}h", '')]


def certificate_days(entry):
    """Days until a certificate entry (from the config) expires, or None if it doesn't say."""
    epoch = (entry.findtext('expiry-epoch') or '').strip()
    if epoch.isdigit():
        return (int(epoch) - time.time()) / 86400
    text = ' '.join((entry.findtext('not-valid-after') or '').split())
    try:
        return (datetime.datetime.strptime(text, '%b %d %H:%M:%S %Y GMT') - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).total_seconds() / 86400
    except ValueError:
        return None


def hc_certificates(ctx, s):
    certificates = {}
    for xpath in CERTIFICATE_XPATHS:
        result = ctx.fw.post({'type': 'config', 'action': 'get', 'xpath': xpath}).find('result')
        for entry in result.iter('entry') if result is not None else []:
            days = certificate_days(entry)
            if entry.get('name') and days is not None:
                certificates[entry.get('name')] = days
    if not certificates:
        return [(NOT_APPLICABLE, "no certificates in the firewall's own config", '')]
    ignore = {name.lower() for name in s('ignore')}
    found, checked = [], []
    for name, days in sorted(certificates.items(), key=lambda item: item[1]):
        if name.lower() in ignore:
            continue
        checked.append((days, name))
        status = days_left_status(int(days // 1), s('expiry_warn_days'), s('expiry_fail_days'))
        if status != PASS:
            found.append((status, f"{name} {'expired' if days < 0 else 'expires in'} "
                                  f"{f'{-days:.0f} days ago' if days < 0 else f'{days:.0f} days'}",
                          "Renew or replace it and update every profile that uses it (Device > Certificate "
                          "Management). If it's not used, delete it or add it to certificates_ignore."))
    if found or not checked:
        return found or [(PASS, 'every certificate is ignored', '')]
    days, name = checked[0]
    return [(PASS, f"{len(checked)} certificate(s); next to expire: {name} in {days:.0f} days", '')]


HEALTH_FUNCTIONS = {
    'system_info': hc_system_info, 'chassis_leds': hc_chassis_leds, 'environment': hc_environment,
    'mp_resources': hc_mp_resources, 'dataplane': hc_dataplane, 'sessions': hc_sessions, 'ha': hc_ha,
    'interfaces': hc_interfaces, 'system_log': hc_system_log, 'log_forwarding': hc_log_forwarding,
    'panorama': hc_panorama, 'licenses': hc_licenses, 'disk': hc_disk, 'pending_changes': hc_pending_changes,
    'jobs': hc_jobs, 'certificates': hc_certificates,
}


def run_health(fw, health):
    """Every enabled check on fw, in order: [(check label, status, detail, remediation)]. A check whose
    command fails is an ERROR and the rest still run - unless the firewall stops answering or the
    session ends, which stops the rest."""
    try:
        info = fw.system_info()
    except (PanError, requests.RequestException) as e:
        return [('Connection', ERROR, f"show system info failed: {connection_error_text(e)} - no checks run",
                 "Check the firewall is reachable; Retry Authentication if its session ended.")]
    ctx = HealthContext(fw, info)
    findings = []
    for key, label in HEALTH_CHECKS:
        if not health[f'{key}_enabled']:
            continue

        def setting(name, key=key):
            return health[f'{key}_{name}']
        try:
            findings += [(label, status, detail, hint) for status, detail, hint in HEALTH_FUNCTIONS[key](ctx, setting)]
        except requests.ConnectionError as e:
            findings.append((label, ERROR, f"could not read: {connection_error_text(e)}", ''))
            findings.append(('Connection', ERROR, "the firewall stopped answering - the remaining checks weren't run",
                             "Check the firewall's management interface."))
            break
        except (PanError, requests.RequestException) as e:
            refused = isinstance(e, PanError) and fw.authenticated and (
                e.status_code == 403 or PERMISSION_ERROR.search(str(e)))
            findings.append((label, ERROR, f"could not read: {connection_error_text(e)}",
                             "The admin role needs permission for this command (XML API > Operational Requests, "
                             "Configuration or Log)." if refused else ''))
            if not fw.authenticated:
                findings.append(('Connection', ERROR, "the session ended - the remaining checks weren't run",
                                 "Retry Authentication, then run the health check again."))
                break
        except Exception as e:
            # A reply this tool didn't expect: say so, and carry on with the other checks
            findings.append((label, ERROR, f"tool error reading the reply - {type(e).__name__}: {e}",
                             "Report this, with the run log."))
    if ctx.clock_note:
        findings.append(('Clock', NOT_APPLICABLE, ctx.clock_note, ''))
    return findings


def overall_status(findings):
    """The firewall's result: its worst finding - FAIL, then ERROR (a check couldn't run), then WARN."""
    statuses = {status for _, status, _, _ in findings}
    return next((status for status in (FAIL, ERROR, WARN) if status in statuses), PASS)


def run_health_check(firewalls):
    """Palo Firewall Management option 7: every health check turned on in health_checks.yaml, on the
    chosen firewalls at once. A summary row per firewall, the details of each WARN, FAIL and ERROR with
    what to do about it, the HA pairs, and a CSV of every result. Nothing is changed on the firewalls."""
    health = load_health_checks()
    enabled = [label for key, label in HEALTH_CHECKS if health[f'{key}_enabled']]
    if not enabled:
        print("\nEvery health check is turned off - turn them on under Settings > Health Check Thresholds.")
        return
    selected = select_firewalls('Run the health check on', firewalls)
    if not selected:
        return
    stage('Health Check')
    off = [label for key, label in HEALTH_CHECKS if not health[f'{key}_enabled']]
    print(f"Running {len(enabled)} checks on {len(selected)} firewall(s)..."
          + (f"\nTurned off in {HEALTH_PATH.name}: {', '.join(off)}." if off else ''))
    results = parallel(lambda fw: run_health(fw, health), selected)
    for fw, findings in results.items():
        if isinstance(findings, Exception):
            results[fw] = [('Health Check', ERROR, f"tool error - {type(findings).__name__}: {findings}",
                            "Report this, with the run log.")]
    print()
    summary = []
    for fw in selected:
        findings = results[fw]
        attention = []
        for label, status, _, _ in sorted(findings, key=lambda f: STATUS_ORDER[f[1]]):
            if status in (FAIL, WARN, ERROR) and label not in attention:
                attention.append(label)
        summary.append({**ident(fw), 'Result': overall_status(findings),
                        'FAIL': str(sum(f[1] == FAIL for f in findings)),
                        'WARN': str(sum(f[1] == WARN for f in findings)),
                        'ERROR': str(sum(f[1] == ERROR for f in findings) or '-'),
                        'Needs attention': ', '.join(attention) or '-'})
    print_table(summary + skipped_rows(selected, 'Result'))
    flagged = [fw for fw in selected if overall_status(results[fw]) != PASS]
    if flagged:
        print("\nWhat failed, and what to do about it:")
    for fw in flagged:
        print(f"\n{fw} - {overall_status(results[fw])}")
        for label, status, detail, hint in sorted(results[fw], key=lambda f: STATUS_ORDER[f[1]]):
            if status not in (FAIL, WARN, ERROR):
                continue
            print(textwrap.fill(f"{label}: {detail}", 110, initial_indent=f"  {status:<5}  ",
                                subsequent_indent=' ' * 11))
            if hint:
                print(textwrap.fill(hint, 110, initial_indent=' ' * 11 + '> ', subsequent_indent=' ' * 13))
    if not flagged:
        print(f"\nEvery firewall passed all {len(enabled)} checks.")
    counts = {status: sum(overall_status(results[fw]) == status for fw in selected)
              for status in (PASS, WARN, ERROR, FAIL)}
    print(f"\nHealth check: {counts[FAIL]} FAIL, {counts[ERROR]} ERROR, {counts[WARN]} WARN, {counts[PASS]} PASS")
    print_skipped(selected)
    write_results('health check', [{**ident(fw), 'Check': label, 'Status': status, 'Detail': detail,
                                    'Remediation': hint}
                                   for fw in selected for label, status, detail, hint in results[fw]], selected)
    if not health['ha_enabled']:
        return
    pairs, notes = ha_pairs(selected, firewalls)
    if not pairs and not notes:
        return
    print_ha_pairs(pairs, selected, notes)


def config_snapshots(firewalls, config):
    while True:
        choice = menu('Config Snapshots', ['Create Config Snapshot', 'Download Recent Config Snapshot',
                                           'Download System State Backup'])
        if choice == '1':
            create_snapshots(firewalls)
        elif choice == '2':
            download_snapshots(firewalls, config)
        elif choice == '3':
            download_device_state(firewalls, config)
        else:
            return
