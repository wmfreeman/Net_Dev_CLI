"""The risk gate: the fixed rules no allow list entry opens up, and the allow list
(config/macro_allowlist.yaml)."""

import re
import shutil
import xml.etree.ElementTree as ET

import yaml

from net_dev_cli.paths import BASE_DIR, BUNDLE_DIR
from net_dev_cli.paloalto.macros.parse import (
    MACRO_BLOCKED, MACRO_OK, MACRO_REFUSED, clean_element, command_cli, command_words, command_xml,
)

ALLOWLIST_PATH = BASE_DIR / 'config' / 'macro_allowlist.yaml'
ALLOWLIST_SKELETON = BUNDLE_DIR / 'config' / 'skeleton_macro_allowlist.yaml'

# The risk gate's fixed rules - no allow list entry opens these up
MACRO_ROOTS = ('show', 'test')
MACRO_TAG = re.compile(r'^[a-z0-9][a-z0-9._-]*$')
# A value (a filter key, an interface, an address, a name) may only hold these characters
MACRO_VALUE = re.compile(r'^[A-Za-z0-9 ._\-/:@,+=*\[\]]+$')
MACRO_VALUE_CHARS = "letters, digits, spaces and . _ - / : @ , + = * [ ]"
# test commands that only look something up. Others act (test vpn brings a tunnel up, test arp sends
# ARP, test authentication logs in), so they can't go in a macro whatever the allow list says.
MACRO_READ_ONLY_TESTS = (('security-policy-match',), ('nat-policy-match',), ('pbf-policy-match',),
                         ('decryption-policy-match',), ('qos-policy-match',), ('routing', 'fib-lookup'), ('url',),
                         ('url-info-host',), ('dns-proxy', 'query'))
MACRO_REFUSED_WORDS = {'follow': "it never ends"}
MACRO_MAX_ELEMENTS = 40
MACRO_MAX_VALUE = 256


def hard_rule_problem(element):
    """Why a command breaks one of the rules no allow list can change, or None: only show and test
    commands, plain keywords and values (no attributes, no characters that could end or chain a
    command), no never-ending commands, and a sensible size."""
    if element.tag not in MACRO_ROOTS:
        return f"it's a '{element.tag}' command - only show and test commands can go in a macro"
    if element.tag == 'test' and not read_only_test(command_words(element)):
        return "it's a test command that acts rather than looks something up"
    count = 0
    for item in element.iter():
        count += 1
        if item.attrib:
            return "its XML has attributes"
        if not MACRO_TAG.match(item.tag):
            return f"'{item.tag}' isn't a CLI keyword"
        if item.tag in MACRO_REFUSED_WORDS:
            return f"it uses '{item.tag}' ({MACRO_REFUSED_WORDS[item.tag]})"
        text = (item.text or '').strip()
        if text and len(item):
            return "its XML mixes a value with keywords"
        if item is not element and (item.tail or '').strip():
            return "its XML has text outside the keywords"
        if text and not MACRO_VALUE.match(text):
            return f"the value '{text[:40]}' has a character that isn't allowed (only {MACRO_VALUE_CHARS})"
        if len(text) > MACRO_MAX_VALUE:
            return f"a value is longer than {MACRO_MAX_VALUE} characters"
    if count > MACRO_MAX_ELEMENTS:
        return f"it has more than {MACRO_MAX_ELEMENTS} keywords and values"
    return None


def check_macro_command(command, allow):
    """(status, reason) for one macro command ({'cli', 'xml'}), checked again each time it's saved or
    run: REFUSED if it breaks a fixed rule, its XML isn't exactly in the plain form the tool writes
    (so nothing ElementTree would drop or expand - a DOCTYPE, an entity, a comment - can reach the
    firewall unchecked), or its CLI and XML don't match; BLOCKED if no allow list entry covers it;
    OK to run."""
    xml = command.get('xml') or ''
    if '<!' in xml or '<?' in xml or '&' in xml:
        return MACRO_REFUSED, "its XML has a declaration, comment or entity"
    try:
        element = ET.fromstring(xml)
    except ET.ParseError:
        return MACRO_REFUSED, "its XML can't be read"
    problem = hard_rule_problem(element)
    if problem:
        return MACRO_REFUSED, problem
    if command_xml(clean_element(element)) != xml:
        return MACRO_REFUSED, "its XML isn't in the plain form a recording writes"
    if command_cli(element) != command.get('cli'):
        return MACRO_REFUSED, "its CLI and XML don't match"
    words = command_words(element)
    if not any(words[:len(entry)] == entry for entry in allow):
        return MACRO_BLOCKED, "not in the allow list"
    return MACRO_OK, ''


def read_only_test(words):
    """Whether test command words (['test', 'routing', 'fib-lookup', ...]) are one of the read-only ones."""
    rest = tuple(words[1:])
    return any(rest[:len(prefix)] == prefix for prefix in MACRO_READ_ONLY_TESTS)


def allow_entry_problem(command):
    """Why a text can't be an allow list entry, or None."""
    words = command.split()
    if not words:
        return "it's empty"
    if words[0] not in MACRO_ROOTS:
        return "it has to start with show or test"
    if len(words) < 2:
        return f"'{words[0]}' alone would allow every {words[0]} command - name at least one more word"
    if words[0] == 'test' and not read_only_test(words):
        return ("only read-only test commands: "
                + ', '.join('test ' + ' '.join(prefix) for prefix in MACRO_READ_ONLY_TESTS))
    for word in words:
        if not MACRO_VALUE.match(word):
            return f"'{word}' has a character that isn't allowed (only {MACRO_VALUE_CHARS})"
    return None


def allowlist_items():
    """The allow list file's entries as written: [{'command', 'note'}]. Created from the skeleton the
    first time. OSError, yaml.YAMLError or ValueError if it can't be read."""
    if not ALLOWLIST_PATH.exists():
        print(f"Macro allow list not found - creating {ALLOWLIST_PATH} from the skeleton.")
        ALLOWLIST_PATH.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ALLOWLIST_SKELETON, ALLOWLIST_PATH)
    raw = yaml.safe_load(ALLOWLIST_PATH.read_text(encoding='utf-8')) or {}
    if not isinstance(raw, dict):
        raise ValueError("it isn't key: value settings - it needs an 'allowed:' list")
    entries = raw.get('allowed')
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise ValueError("'allowed' isn't a list")
    items = []
    for entry in entries:
        if isinstance(entry, dict):
            items.append({'command': ' '.join(str(entry.get('command') or '').split()),
                          'note': str(entry.get('note') or '')})
        else:
            items.append({'command': ' '.join(str(entry or '').split()), 'note': ''})
    return items


def load_allowlist(quiet=False):
    """The allow list as word lists, e.g. ['show', 'system', 'state']: a macro command runs only if its
    words start with one of them. Read each time it's used. An entry that can't be one is skipped with
    a warning; a file that can't be read allows nothing."""
    try:
        items = allowlist_items()
    except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as e:
        if not quiet:
            print(f"WARNING: can't read {ALLOWLIST_PATH} ({getattr(e, 'strerror', None) or e}) - no macro "
                  f"command will run until it's fixed.")
        return []
    allow = []
    for item in items:
        problem = allow_entry_problem(item['command'])
        if problem:
            if not quiet:
                print(f"WARNING: allow list entry '{item['command']}' skipped - {problem}.")
            continue
        allow.append(item['command'].split())
    return allow
