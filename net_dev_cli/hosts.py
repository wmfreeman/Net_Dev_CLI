"""One host entry: an IPv4 address or a hostname, optionally followed by :port."""

import ipaddress
import re

DEFAULT_PORT = 443

# One entry: host, optionally followed by :port
ENTRY_PATTERN = re.compile(r'^(?P<name>[^:\s]+)(?::(?P<port>\d{1,5}))?$')
# Only digits and dots - has to be a valid IPv4 address, never a DNS name
IPV4_PATTERN = re.compile(r'^[\d.]+$')
# RFC 1123 hostname: dot-separated labels of letters, digits and inner hyphens
HOSTNAME_PATTERN = re.compile(
    r'^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$'
)


def parse_field(text):
    """One field of a target row: {'kind': 'ip' or 'name', 'value', 'port'} or {'error'}."""
    match = ENTRY_PATTERN.match(text)
    if not match:
        return {'error': f"'{text}' is not a hostname or IP address"}
    value = match['name'].rstrip('.')
    port = int(match['port']) if match['port'] else None
    if port is not None and not 1 <= port <= 65535:
        return {'error': f"'{text}': port must be 1-65535"}
    if IPV4_PATTERN.match(value):
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return {'error': f"'{text}' is not a valid IPv4 address"}
        return {'kind': 'ip', 'value': value, 'port': port}
    if not HOSTNAME_PATTERN.match(value):
        return {'error': f"'{text}' is not a valid hostname"}
    return {'kind': 'name', 'value': value, 'port': port}


def same_hostname(a, b):
    """Whether two hostnames name the same firewall: equal ignoring case, or one is the other's short
    name (fw01 and fw01.example.com)."""
    if not a or not b:
        return False
    a, b = a.lower().rstrip('.'), b.lower().rstrip('.')
    return a == b or a.split('.')[0] == b or b.split('.')[0] == a
