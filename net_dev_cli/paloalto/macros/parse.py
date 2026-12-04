"""Reading a recording - each command typed, PAN-OS's parser trace and the XML it sent - and turning
replies into rows."""

import re
import xml.etree.ElementTree as ET

MACRO_OK, MACRO_EMPTY, MACRO_BLOCKED, MACRO_REFUSED = 'OK', 'EMPTY', 'BLOCKED', 'REFUSED'

ANSI_ESCAPE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]')
RECORDED_REQUEST = re.compile(r'<request\b.*?</request>', re.DOTALL)
RECORDED_RESPONSE = re.compile(r'<response\b.*?</response>', re.DOTALL)
RECORDED_TRACE = re.compile(r'\((?:container-tag|leaf-tag):[^\n]*\)')
PROMPT_LINE = re.compile(r'^(\S+@\S+?)([>#]) ?(.*)$')
CLI_REFUSED = re.compile(r'Invalid syntax|Unknown command|Server error|Validation Error', re.IGNORECASE)
TRACE_TAGS = {'container-tag', 'leaf-tag', 'value', 'pop-tag'}
KEY_VALUE_LINE = re.compile(r'^\s*([^:\s][^:]{0,79}?)\s*:(?:\s+(.*))?$')




def source_text(raw):
    """Captured session bytes as text for the parser: terminal escape sequences removed and line ends
    made plain. Nothing is joined or re-wrapped - the capture is what the firewall sent, not the screen."""
    text = ANSI_ESCAPE.sub('', raw.decode('utf-8', 'replace'))
    return text.replace('\r\n', '\n').replace('\r', '\n')


def looks_wrapped(request):
    """Whether a recorded XML request shows the screen's wrapping: a line break or padding spaces in it.
    PAN-OS writes a request on one line with single spaces, so a capture of what it sent never does."""
    return '\n' in request or '  ' in request


def apply_backspaces(line):
    """A typed line as it ended up: each backspace removes the character before it."""
    out = []
    for ch in line:
        if ch in '\x08\x7f':
            if out:
                out.pop()
        elif ch >= ' ' or ch == '\t':
            out.append(ch)
    return ''.join(out)


def prompt_line(line):
    """(mode '>' or '#', what was typed) for a CLI prompt line, or None."""
    match = PROMPT_LINE.match(apply_backspaces(line).strip())
    return (match[2], match[3].strip()) if match else None


def prompt_owner(line):
    """Whose prompt a CLI prompt line is - 'admin@fw01', the user and the hostname - or None. The HA
    state PAN-OS shows after the hostname ('(active)', '(passive)'...) is left out: a failover changes it."""
    match = PROMPT_LINE.match(apply_backspaces(line).strip())
    return re.sub(r'\([^()]*\)$', '', match[1]) if match else None


def session_owner(text):
    """Whose session a capture or raw log is: the owner of its first prompt line - the firewall's own
    prompt, which comes before any command's output can - or None if it has none."""
    return next((owner for owner in map(prompt_owner, text.split('\n')) if owner), None)


def typed_command(before):
    """(typed, mode, parser line, prompt owner) for the XML request that follows before, or four Nones.

    A typed command shows as: the prompt line with the command, its parser line, the eol-matched line
    and blank lines, then the request. Only that, read backwards from the request, counts - a request
    that merely appears in a command's output (a log message, a description) doesn't."""
    lines = before.split('\n')
    i = len(lines) - 1

    def skip_blank(i):
        while i >= 0 and not lines[i].strip():
            i -= 1
        return i
    i = skip_blank(i)
    if i >= 0 and lines[i].strip().startswith('((eol-matched'):
        i = skip_blank(i - 1)
    if i < 0 or not RECORDED_TRACE.fullmatch(lines[i].strip()):
        return None, None, None, None
    trace = lines[i].strip()
    i = skip_blank(i - 1)
    prompt = prompt_line(lines[i]) if i >= 0 else None
    if not prompt or not prompt[1]:
        return None, None, None, None
    return prompt[1], prompt[0], trace, prompt_owner(lines[i])


def recorded_commands(text):
    """The commands in a capture: ([{'typed', 'mode', 'trace', 'request', 'response', 'owner',
    'session'}], [(typed, CLI message)]). Each is found by the XML request debug cli printed for it; the
    parser line before it and the reply after it belong to it. owner is whose prompt it was typed at, and
    session whose session this is (session_owner) - evaluate_recorded refuses a command whose prompt
    isn't the session's. The second list holds the lines the CLI refused (Invalid syntax, Unknown
    command...) at the session's own prompt, which sent nothing."""
    found = []
    session = session_owner(text)
    matches = list(RECORDED_REQUEST.finditer(text))
    position = 0
    for i, match in enumerate(matches):
        before = text[position:match.start()]
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        response = RECORDED_RESPONSE.search(text, match.end(), end)
        typed, mode, trace, owner = typed_command(before)
        found.append({'typed': typed, 'mode': mode, 'trace': trace, 'request': match.group(0),
                      'response': response.group(0) if response else None, 'owner': owner, 'session': session})
        position = response.end() if response else match.end()
    lines = text.split('\n')
    refused = []
    for i, line in enumerate(lines):
        prompt = prompt_line(line)
        if prompt and prompt[1] and prompt_owner(line) == session:
            message = next((later.strip() for later in lines[i + 1:i + 4] if CLI_REFUSED.search(later)), None)
            if message:
                refused.append((prompt[1], message))
    return found, refused


def trace_xml(root, trace):
    """The command XML that a debug cli parser line describes, under root (show, test...).
    container-tag opens an element, leaf-tag adds one whose text is the value that follows, pop-tag
    closes the open element. ValueError for anything else - nothing is guessed."""
    inner = trace.strip()
    if not (inner.startswith('(') and inner.endswith(')')):
        raise ValueError("not a parser line")
    parts = []
    for token in inner[1:-1].split():
        if re.fullmatch(r'[a-z][a-z-]*:', token):
            parts.append([token[:-1], []])
        elif parts:
            parts[-1][1].append(token)
        else:
            raise ValueError(f"unexpected '{token}'")
    top = ET.Element(root)
    stack, leaf = [top], None
    for tag, args in parts:
        if tag not in TRACE_TAGS:
            raise ValueError(f"'{tag}:' isn't understood")
        if tag in ('container-tag', 'leaf-tag'):
            if len(args) != 1:
                raise ValueError(f"{tag} with {len(args)} names")
            element = ET.SubElement(stack[-1], args[0])
            if tag == 'container-tag':
                stack.append(element)
                leaf = None
            else:
                leaf = element
        elif tag == 'value':
            if leaf is None:
                raise ValueError("a value without its keyword")
            value = ' '.join(args)
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            leaf.text = value
            leaf = None
        else:
            if args or len(stack) == 1:
                raise ValueError("pop-tag with nothing open")
            stack.pop()
            leaf = None
    if len(stack) != 1:
        raise ValueError("an element is left open")
    return top


def element_shape(element):
    """An element's keywords, values and children, whitespace aside - for comparing two forms of a command."""
    return (element.tag, (element.text or '').strip(), tuple(element_shape(child) for child in element))


def clean_element(element):
    """A copy with only keywords and values (no attributes, no whitespace)."""
    copy = ET.Element(element.tag)
    text = (element.text or '').strip()
    if text:
        copy.text = text
    for child in element:
        copy.append(clean_element(child))
    return copy


def command_xml(element):
    """'<show><system><info/></system></show>'. Macro elements have no attributes, so ' />' only ever
    closes an empty element."""
    return ET.tostring(element, encoding='unicode').replace(' />', '/>')


def command_words(element):
    """The CLI words of a command, in order: keywords, and each value as one word."""
    words = [element.tag]
    text = (element.text or '').strip()
    if text:
        words.append(text)
    for child in element:
        words += command_words(child)
    return words


def command_cli(element):
    """The CLI line of a command, from its XML: 'show system state filter cfg.mgmtsrvr.http2-status'."""
    return ' '.join(f'"{word}"' if re.search(r'\s', word) else word for word in command_words(element))


def flatten_xml(element, path=''):
    """(path, value) for every value in an XML reply: 'system/sw-version', 'hw/entry[ethernet1/1]/state'."""
    from collections import Counter
    counts, seen = Counter(child.tag for child in element), Counter()
    for child in element:
        seen[child.tag] += 1
        name = child.tag
        if child.get('name') is not None:
            name += f"[{child.get('name')}]"
        elif counts[child.tag] > 1:
            name += f"[{seen[child.tag]}]"
        key = f"{path}/{name}" if path else name
        if len(child):
            yield from flatten_xml(child, key)
        else:
            yield key, ' '.join((child.text or '').split())


def reply_rows(result):
    """[(status, key, value)] for one reply: XML values by path, 'key: value' text lines as a key and a
    value, other text as one '(text)' value; EMPTY when there's nothing (a key the firewall doesn't have)."""
    if result is None:
        return [(MACRO_EMPTY, '', '')]
    if len(result):
        return [(MACRO_OK, key, value) for key, value in flatten_xml(result)] or [(MACRO_EMPTY, '', '')]
    text = ''.join(result.itertext()).strip()
    if not text:
        return [(MACRO_EMPTY, '', '')]
    rows, other = [], []
    for line in text.splitlines():
        match = KEY_VALUE_LINE.match(line)
        if match:
            rows.append((MACRO_OK, match[1].strip(), (match[2] or '').strip()))
        elif line.strip():
            other.append(line.rstrip())
    if other:
        rows.append((MACRO_OK, '(text)', '\n'.join(other)))
    return rows
