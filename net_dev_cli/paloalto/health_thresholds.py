"""Health check thresholds (config/health_checks.yaml), as settings."""

import shutil

import yaml

from net_dev_cli.paths import BASE_DIR, BUNDLE_DIR
from net_dev_cli.config import Setting


# health_checks.yaml: each health check's on/off switch and its WARN and FAIL thresholds, in the same
# flat key: value form as config.yml, edited under Settings > Health Check Thresholds
HEALTH_PATH = BASE_DIR / 'config' / 'health_checks.yaml'
HEALTH_SKELETON = BUNDLE_DIR / 'config' / 'skeleton_health_checks.yaml'
PERCENT = {'low': 0, 'high': 100}


def health_setting(check, name, kind, default, help, **limits):
    return Setting(f"{check}_{name}", kind, default, help, **limits)


def enabled_setting(check, what):
    return health_setting(check, 'enabled', 'onoff', True, f"On: Run Health Check {what}. Off: it's left out.")


# (key, menu label): the checks Run Health Check makes, in report order. Every setting of a check
# starts with its key; <key>_enabled turns it on or off.
HEALTH_CHECKS = [
    ('system_info', 'System Info'), ('chassis_leds', 'Chassis LEDs'), ('environment', 'Environmentals'),
    ('mp_resources', 'MP Resources'), ('dataplane', 'Dataplane'), ('sessions', 'Sessions'), ('ha', 'HA'),
    ('interfaces', 'Interfaces'), ('system_log', 'System Log'), ('log_forwarding', 'Log Forwarding'),
    ('panorama', 'Panorama'), ('licenses', 'Licenses'), ('disk', 'Disk'), ('pending_changes', 'Pending Changes'),
    ('jobs', 'Jobs'), ('certificates', 'Certificates'),
]
HEALTH_LABELS = dict(HEALTH_CHECKS)
SEVERITY_HELP = "WARN or FAIL, or OFF to leave it out."
HEALTH_CATEGORIES = {
    'System Info': [
        enabled_setting('system_info', 'reads show system info'),
        health_setting('system_info', 'uptime_warn_hours', 'number', 24,
                       "Uptime under this many hours is a WARN - a restart nobody planned? 0 = off.", low=0, high=8760),
        health_setting('system_info', 'uptime_fail_hours', 'number', 0,
                       "Uptime under this many hours is a FAIL. 0 = off.", low=0, high=8760),
        health_setting('system_info', 'device_certificate', 'severity', 'warn',
                       "The device certificate isn't Valid (cloud services need it). " + SEVERITY_HELP),
        health_setting('system_info', 'vm_license', 'severity', 'fail',
                       "A VM-Series firewall has no VM license. " + SEVERITY_HELP),
    ],
    'Chassis LEDs': [
        enabled_setting('chassis_leds', 'reads the chassis LEDs (hardware only)'),
        health_setting('chassis_leds', 'not_green', 'severity', 'fail',
                       "An LED that's red or amber, or the alarm LED on. " + SEVERITY_HELP),
        health_setting('chassis_leds', 'ignore', 'list', ['ha'],
                       "LEDs not checked, comma separated. ha is amber on a passive unit, so it's left out."),
    ],
    'Environmentals': [
        enabled_setting('environment', 'reads show system environmentals (hardware only)'),
        health_setting('environment', 'alarm', 'severity', 'fail',
                       "A temperature, fan or power sensor in alarm. " + SEVERITY_HELP),
        health_setting('environment', 'power_supply_missing', 'severity', 'warn',
                       "A power supply slot is empty - normal on a single-PSU install. " + SEVERITY_HELP),
        health_setting('environment', 'temp_margin_warn', 'number', 5,
                       "A temperature within this many degrees C of its sensor's maximum is a WARN. 0 = off.",
                       low=0, high=100),
    ],
    'MP Resources': [
        enabled_setting('mp_resources', 'reads the management plane CPU, memory and swap'),
        health_setting('mp_resources', 'cpu_warn', 'number', 70,
                       "Management CPU (1-minute average) %, at or over which it's a WARN. 0 = off.", **PERCENT),
        health_setting('mp_resources', 'cpu_fail', 'number', 80, "Management CPU % for a FAIL. 0 = off.", **PERCENT),
        health_setting('mp_resources', 'memory_warn', 'number', 85,
                       "Management memory used % (not counting buffers and cache) for a WARN. 0 = off.", **PERCENT),
        health_setting('mp_resources', 'memory_fail', 'number', 90, "Memory used % for a FAIL. 0 = off.", **PERCENT),
        health_setting('mp_resources', 'swap_warn', 'number', 1, "Swap used % for a WARN. 0 = off.", **PERCENT),
        health_setting('mp_resources', 'swap_fail', 'number', 0, "Swap used % for a FAIL. 0 = off.", **PERCENT),
    ],
    'Dataplane': [
        enabled_setting('dataplane', 'reads show running resource-monitor (the last 5 minutes)'),
        health_setting('dataplane', 'cpu_warn', 'number', 80,
                       "Dataplane CPU % (average of the cores over 5 minutes) for a WARN. 0 = off.", **PERCENT),
        health_setting('dataplane', 'cpu_fail', 'number', 90, "Dataplane CPU % for a FAIL. 0 = off.", **PERCENT),
        health_setting('dataplane', 'packet_buffer_warn', 'number', 50,
                       "Packet buffer use % (highest minute) for a WARN. 0 = off.", **PERCENT),
        health_setting('dataplane', 'packet_buffer_fail', 'number', 80, "Packet buffer % for a FAIL. 0 = off.",
                       **PERCENT),
        health_setting('dataplane', 'packet_descriptor_warn', 'number', 50,
                       "Packet descriptor use % (highest minute, on-chip included) for a WARN. 0 = off.", **PERCENT),
        health_setting('dataplane', 'packet_descriptor_fail', 'number', 80,
                       "Packet descriptor % for a FAIL. 0 = off.", **PERCENT),
    ],
    'Sessions': [
        enabled_setting('sessions', 'reads show session info'),
        health_setting('sessions', 'used_warn', 'number', 80,
                       "Active sessions as % of the maximum, for a WARN. 0 = off.", **PERCENT),
        health_setting('sessions', 'used_fail', 'number', 90, "Session table % for a FAIL. 0 = off.", **PERCENT),
    ],
    'HA': [
        enabled_setting('ha', 'reads show high-availability all, and shows the HA pairs'),
        health_setting('ha', 'state', 'severity', 'fail',
                       "This unit isn't active or passive (suspended, non-functional...), or both units are "
                       "active. " + SEVERITY_HELP),
        health_setting('ha', 'peer_down', 'severity', 'fail', "The peer isn't connected. " + SEVERITY_HELP),
        health_setting('ha', 'ha1_down', 'severity', 'fail', "The HA1 (control) link is down. " + SEVERITY_HELP),
        health_setting('ha', 'ha2_down', 'severity', 'warn', "The HA2 (data) link is down. " + SEVERITY_HELP),
        health_setting('ha', 'backup_link_down', 'severity', 'warn',
                       "A configured HA1 or HA2 backup link is down. " + SEVERITY_HELP),
        health_setting('ha', 'config_sync', 'severity', 'warn',
                       "The running config isn't synchronized with the peer. " + SEVERITY_HELP),
        health_setting('ha', 'version_mismatch', 'severity', 'warn',
                       "PAN-OS, content or another version doesn't match the peer's. " + SEVERITY_HELP),
    ],
    'Interfaces': [
        enabled_setting('interfaces', 'reads show interface all'),
        health_setting('interfaces', 'down', 'severity', 'warn',
                       "An interface with a zone, IP or virtual router configured whose port is down. "
                       "Tunnel, loopback, VLAN, HA and management interfaces aren't checked. " + SEVERITY_HELP),
        health_setting('interfaces', 'ignore', 'list', [],
                       "Interfaces not checked, comma separated (e.g. ethernet1/8). A port leaves out its "
                       "subinterfaces too."),
    ],
    'System Log': [
        enabled_setting('system_log', 'searches the System log for high and critical entries'),
        health_setting('system_log', 'hours', 'number', 24, "How far back to search, in hours.", low=1, high=720),
        health_setting('system_log', 'high_warn', 'number', 1,
                       "This many high entries or more is a WARN. 0 = off.", low=0),
        health_setting('system_log', 'high_fail', 'number', 0, "High entries for a FAIL. 0 = off.", low=0),
        health_setting('system_log', 'critical_warn', 'number', 0, "Critical entries for a WARN. 0 = off.", low=0),
        health_setting('system_log', 'critical_fail', 'number', 1,
                       "This many critical entries or more is a FAIL. 0 = off.", low=0),
        health_setting('system_log', 'exclude_eventids', 'list', [],
                       "Event IDs not counted (known noise), comma separated, e.g. general, auth-fail."),
    ],
    'Log Forwarding': [
        enabled_setting('log_forwarding', 'reads show logging-status'),
        health_setting('log_forwarding', 'not_forwarding', 'severity', 'warn',
                       "Logs aren't being forwarded to Panorama, a Log Collector or the logging service. "
                       + SEVERITY_HELP),
    ],
    'Panorama': [
        enabled_setting('panorama', 'reads show panorama-status'),
        health_setting('panorama', 'disconnected', 'severity', 'fail',
                       "A configured Panorama isn't connected. " + SEVERITY_HELP),
    ],
    'Licenses': [
        enabled_setting('licenses', 'reads request license info (installed licenses; nothing is fetched)'),
        health_setting('licenses', 'expiry_warn_days', 'number', 30,
                       "A license with this many days left or fewer is a WARN. 0 = off.", low=0, high=3650),
        health_setting('licenses', 'expiry_fail_days', 'number', 0,
                       "Days left for a FAIL. An expired license is always a FAIL. 0 = only expired.",
                       low=0, high=3650),
        health_setting('licenses', 'ignore', 'list', [],
                       "Licenses not checked, by feature name, comma separated."),
    ],
    'Disk': [
        enabled_setting('disk', 'reads show system disk-space'),
        health_setting('disk', 'used_warn', 'number', 85, "A partition this % full or more is a WARN. 0 = off.",
                       **PERCENT),
        health_setting('disk', 'used_fail', 'number', 95, "Partition % full for a FAIL. 0 = off.", **PERCENT),
        health_setting('disk', 'panrepo_free_fail_gb', 'number', 3,
                       "/opt/panrepo with less than this many GB free is a FAIL (room for a PAN-OS image). 0 = off.",
                       low=0),
        health_setting('disk', 'ignore', 'list', ['/opt/panlogs'],
                       "Partitions not checked, comma separated. /opt/panlogs runs full by design (the oldest "
                       "logs are purged)."),
    ],
    'Pending Changes': [
        enabled_setting('pending_changes', 'runs check pending-changes'),
        health_setting('pending_changes', 'uncommitted', 'severity', 'warn',
                       "The candidate config has changes that aren't committed. " + SEVERITY_HELP),
    ],
    'Jobs': [
        enabled_setting('jobs', 'reads show jobs all'),
        health_setting('jobs', 'hours', 'number', 24, "How far back a failed job counts, in hours.", low=1, high=720),
        health_setting('jobs', 'failed', 'severity', 'warn', "A job failed in that time. " + SEVERITY_HELP),
        health_setting('jobs', 'running_warn_minutes', 'number', 60,
                       "A job still running after this many minutes is a WARN. 0 = off.", low=0),
    ],
    'Certificates': [
        enabled_setting('certificates', 'reads the certificates in the firewall\'s own config (shared and vsys)'),
        health_setting('certificates', 'expiry_warn_days', 'number', 30,
                       "A certificate with this many days left or fewer is a WARN. 0 = off.", low=0, high=3650),
        health_setting('certificates', 'expiry_fail_days', 'number', 0,
                       "Days left for a FAIL. An expired certificate is always a FAIL. 0 = only expired.",
                       low=0, high=3650),
        health_setting('certificates', 'ignore', 'list', [],
                       "Certificates not checked, by name, comma separated."),
    ],
}
HEALTH_SETTINGS = {s.key: s for group in HEALTH_CATEGORIES.values() for s in group}


def load_health_checks():
    """health_checks.yaml as {key: value}, every value checked (a missing or bad one is the default,
    with a warning). Created from the skeleton the first time. Read each time it's used, so a change
    made to the file by hand applies to the next health check."""
    raw = {}
    try:
        if not HEALTH_PATH.exists():
            print(f"Health check thresholds not found - creating {HEALTH_PATH} from the skeleton.")
            HEALTH_PATH.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(HEALTH_SKELETON, HEALTH_PATH)
        with open(HEALTH_PATH, 'r', encoding='utf-8') as f:
            raw = yaml.safe_load(f) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        print(f"WARNING: can't read {HEALTH_PATH} ({getattr(e, 'strerror', None) or e}) - using the default thresholds.")
    if not isinstance(raw, dict):
        print(f"WARNING: {HEALTH_PATH.name} isn't a list of key: value settings - using the default thresholds.")
        raw = {}
    return {s.key: s.read(raw, HEALTH_PATH.name) for s in HEALTH_SETTINGS.values()}
