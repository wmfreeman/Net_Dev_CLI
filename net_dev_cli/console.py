"""Prompts and menus: questions, selections, tables, and key-at-a-time line editing."""

import contextlib
import os
import re
import sys

from net_dev_cli import runlog
from net_dev_cli.state import ACTIVITY
from net_dev_cli.runlog import _Tee, log_only


# One part of a selection: a number, or a range like 2-4
SELECTION_PATTERN = re.compile(r'^\s*(\d+)\s*(?:-\s*(\d+)\s*)?$')


def ask(text):
    """input(), with the question and the answer also written to the run log.

    The question goes through print, so the log gets it whether or not the console is
    interactive; the typed answer is echoed by the console, so it's added to the log only.
    """
    print(text, end='', flush=True)
    answer = input()
    if runlog.LOG:
        runlog.LOG.record(answer + '\n')
    # An answer typed after the idle timeout disconnected the session goes back to the Main Menu
    ACTIVITY.check()
    ACTIVITY.touch()
    return answer


def prompt(label, default=''):
    value = ask(f"{label} [{default}]: ").strip()
    return value or default


def parse_selection(text, choices, blocked):
    """Turn '3', '1,4,6', '2-5' or a mix like '1,3-5' into a sorted list of numbers.

    choices holds the numbers that can be picked; blocked maps listed numbers that can't
    be picked to the reason why. Raises ValueError saying what's wrong with the answer.
    """
    chosen = set()
    for part in text.split(','):
        match = SELECTION_PATTERN.match(part)
        if not match:
            raise ValueError(f"'{part.strip()}' isn't a number or a range like 2-4")
        start, end = int(match[1]), int(match[2] or match[1])
        if start > end:
            raise ValueError(f"Range {start}-{end} runs backwards")
        for number in range(start, end + 1):
            if number in blocked:
                raise ValueError(f"#{number} can't be selected: {blocked[number]}")
            if number not in choices:
                raise ValueError(f"#{number} isn't in the list")
        chosen.update(range(start, end + 1))
    return sorted(chosen)


def pick(label, choices, blocked=None, blank_means_all=True, explicit=False, single=False):
    """Ask for one or more numbers from choices ({number: item}) until the answer is valid.

    Blank picks everything, or nothing when blank_means_all is False. 'all' picks everything,
    unless explicit is set (each item has to be named, e.g. for deletes). single allows one
    number only. Explicit and single picks default to nothing.
    """
    blocked = blocked or {}
    blank_means_all = blank_means_all and not (explicit or single)
    default = 'all' if blank_means_all else 'none'
    hint = 'number' if single else 'number, list (1,3) or range (2-4)'
    while True:
        text = ask(f"{label} - {hint} [{default}]: ").strip().lower()
        if not text:
            return list(choices.values()) if blank_means_all else []
        if text == 'all':
            if explicit or single:
                print("  Pick one by number - 'all' isn't allowed here." if single
                      else "  Name each one by number - 'all' isn't allowed here.")
                continue
            return list(choices.values())
        try:
            numbers = parse_selection(text, choices, blocked)
            if single and len(numbers) > 1:
                raise ValueError("Pick one only")
            return [choices[n] for n in numbers]
        except ValueError as e:
            print(f"  {e}")


def confirm(question):
    return ask(f"{question} [y/N]: ").strip().lower() in ('y', 'yes')


def stage(title):
    print(f"\n=== {title} ===")


def menu(title, options, zero='Back'):
    """Show a numbered menu and return the chosen number as a string ('0' for back/exit).

    options is a list of labels, or None to leave a number out while keeping the others in place.
    """
    stage(title)
    valid = {'0'}
    for number, label in enumerate(options, 1):
        if label:
            print(f"{number} - {label}")
            valid.add(str(number))
    print(f"0 - {zero}")
    while True:
        choice = ask("Choice: ").strip()
        if choice in valid:
            return choice
        print(f"  Enter one of {', '.join(sorted(valid, key=int))}.")


def print_table(rows, details=None):
    """Print dicts as aligned columns, leaving out columns that are '-' on every row.

    details, if given, holds one dict per row, printed on a second line under it in the
    same columns (e.g. release dates under versions).
    """
    columns = [c for c in rows[0] if any(row.get(c, '-') != '-' for row in rows)]
    lines = [[row.get(c, '') for c in columns] for row in rows]
    if details:
        lines = [line for pair in zip(lines, ([d.get(c, '') for c in columns] for d in details))
                 for line in pair]
    widths = [max(len(c), *(len(line[i]) for line in lines)) for i, c in enumerate(columns)]
    print('  '.join(c.ljust(w) for c, w in zip(columns, widths)).rstrip())
    print('  '.join('-' * w for w in widths))
    for line in lines:
        if any(line):
            print('  '.join(value.ljust(w) for value, w in zip(line, widths)).rstrip())


# What read_key_line returns, besides the text, for Esc and Delete
ESC, DEL = 'esc', 'del'
# What edit_value returns when Esc is pressed
CANCEL = object()


@contextlib.contextmanager
def console_keys():
    """The keys typed on the console, one at a time, for read_key_line: characters (Enter is '\\r' or
    '\\n', Backspace '\\x08', Esc '\\x1b', Ctrl+C '\\x03'), DEL for the Delete key, and '' for other
    special keys (arrows...). None if the console can't be read a key at a time.

    Windows reads them with msvcrt. Elsewhere (macOS, Linux) the terminal is put in cbreak mode - no echo,
    a key at a time, Ctrl+C still interrupts - and set back afterwards; Delete arrives as the escape
    sequence ESC [ 3 ~, told apart from Esc pressed alone by whether more follows straight away."""
    try:
        import msvcrt
    except ImportError:
        msvcrt = None
    if msvcrt:
        def windows_keys():
            while True:
                ch = msvcrt.getwch()
                if ch in '\x00\xe0':
                    # A special key: Delete is 'S'; arrows and the rest are ignored
                    yield DEL if msvcrt.getwch() == 'S' else ''
                else:
                    yield ch
        yield windows_keys()
        return
    try:
        import select
        import termios
        import tty
    except ImportError:
        yield None
        return
    try:
        fd = sys.stdin.fileno()
        saved = termios.tcgetattr(fd)
        # TCSANOW: keys typed ahead of the prompt are kept
        tty.setcbreak(fd, termios.TCSANOW)
    except (OSError, ValueError, termios.error):
        yield None
        return
    import codecs
    decoder = codecs.getincrementaldecoder(sys.stdin.encoding or 'utf-8')(errors='replace')

    def char():
        while True:
            data = os.read(fd, 1)
            if not data:
                raise EOFError
            text = decoder.decode(data)
            if text:
                return text

    def posix_keys():
        while True:
            ch = char()
            if ch != '\x1b':
                # Backspace sends DEL (\x7f) on most terminals
                yield '\x08' if ch == '\x7f' else ch
            elif not select.select([fd], [], [], 0.05)[0]:
                yield ch   # Esc on its own
            else:
                # An escape sequence: ESC [ 3 ~ is Delete; the rest (arrows, Home, F keys...) are ignored
                kind, sequence = char(), ''
                if kind == '[':
                    while not '@' <= (last := char()) <= '~':
                        sequence += last
                    sequence += last
                elif kind == 'O':
                    char()
                yield DEL if (kind, sequence) == ('[', '3~') else ''
    try:
        yield posix_keys()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def read_key_line(text):
    """Ask for a line on the console a key at a time, so Esc and Delete can be told apart from text.
    Returns (typed text, None) on Enter, (None, ESC) on Esc, or (None, DEL) on Delete. The prompt and
    what's typed are shown, and logged, as with ask(). Without a console (input piped in), or one that
    can't be read a key at a time, it reads an ordinary line instead."""
    if not sys.stdin.isatty():
        return ask(text), None
    # Echoed to the screen only; the finished line goes to the log once, at the end
    screen = sys.stdout.stream if isinstance(sys.stdout, _Tee) else sys.stdout

    def show(s):
        screen.write(s)
        screen.flush()

    chars, key, ending = [], None, ''
    with console_keys() as keys:
        if keys is None:
            return ask(text), None
        show(text)
        for ch in keys:
            if not ch:
                continue   # a special key that isn't used
            if ch in ('\r', '\n'):
                break
            if ch == '\x03':
                show('\n')
                raise KeyboardInterrupt
            if ch == '\x1b':
                key, ending = ESC, '  (Esc - cancelled)'
                break
            if ch == DEL:
                key, ending = DEL, '  (Del - default)'
                break
            if ch == '\x08':
                if chars:
                    chars.pop()
                    show('\b \b')
                continue
            if ch.isprintable():
                chars.append(ch)
                show(ch)
    show(ending + '\n')
    line = ''.join(chars)
    log_only(f"{text}{line}{ending}")
    ACTIVITY.check()
    ACTIVITY.touch()
    return (None, key) if key else (line, None)


EDIT_HINT = "Type a new value and press Enter to save it. Enter alone keeps the [value], Esc cancels, Del reverts to the default."


def edit_value(label, current, default, parse=None, show=str, required=False):
    """Ask for a value with the [current] one shown: Enter keeps it, Delete gives default, Esc gives
    CANCEL, and anything typed goes through parse (which raises ValueError to ask again). A required
    value can't be left blank."""
    while True:
        text, key = read_key_line(f"{label} [{show(current)}]: ")
        if key == ESC:
            return CANCEL
        if key == DEL:
            value = default
        elif not text.strip():
            value = current
        else:
            try:
                value = parse(text.strip()) if parse else text.strip()
            except ValueError as e:
                print(f"  {e}")
                continue
        if required and value in (None, ''):
            print(f"  {label} is required.")
            continue
        return value
