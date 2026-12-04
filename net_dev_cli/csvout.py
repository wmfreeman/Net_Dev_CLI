"""Output CSVs, written for Excel: a new part file after csv_max_rows rows, values too long for a cell
carried on in the rows below, and values that would run as formulas guarded."""

import re

from net_dev_cli.state import CONNECTION


# Output CSVs (results, macro replies, health checks, log searches) are written for a spreadsheet, and
# Excel holds at most 1,048,576 rows on a sheet (the header included) and 32,767 characters in a cell. A
# file carries on in <name>-part2.csv, -part3... after csv_max_rows rows (a hyphen, so a part still
# matches LOG_NAME and log retention prunes it), and a value too long for a cell in the rows below it.
EXCEL_MAX_ROWS = 1048576
EXCEL_CELL_CHARS = 32767
CSV_MAX_ROWS = 1000000
PLAIN_NUMBER = re.compile(r'^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$')


def csv_cell(value):
    """A value as an output CSV holds it. Text a spreadsheet would run as a formula - it starts with =, +,
    -, @, a tab or a carriage return, and device names, log fields and replies can - gets a leading
    apostrophe, so it shows as text. A plain number, or a lone - (the tool's 'nothing'), is left alone."""
    text = '' if value is None else str(value)
    if text[:1] in ('=', '@', '\t', '\r') or (text[:1] in ('+', '-') and text not in ('+', '-')
                                               and not PLAIN_NUMBER.match(text)):
        return "'" + text
    return text


def csv_split_long(row):
    """[row], or - when a value is longer than a spreadsheet cell holds - the rows it carries on in: the
    other values repeated, and each piece of a long value marked [part n/m]."""
    size = EXCEL_CELL_CHARS - 20   # room for the marker
    pieces = {key: [value[i:i + size] for i in range(0, len(value), size)]
              for key, value in row.items() if len(value) > EXCEL_CELL_CHARS}
    if not pieces:
        return [row]
    rows = []
    for number in range(max(len(chunks) for chunks in pieces.values())):
        part = dict(row)
        for key, chunks in pieces.items():
            part[key] = f"[part {number + 1}/{len(chunks)}] {chunks[number]}" if number < len(chunks) else ''
        rows.append(part)
    return rows


def csv_max_rows():
    """csv_max_rows from config.yml (this run's), within what a spreadsheet opens."""
    value = (CONNECTION.config or {}).get('csv_max_rows', CSV_MAX_ROWS)
    return value if isinstance(value, int) and 1 <= value < EXCEL_MAX_ROWS else CSV_MAX_ROWS


def write_csv(path, columns, rows, max_rows=None):
    """Write rows (dicts) to path as a CSV for a spreadsheet, and return the files written. Each value goes
    through csv_cell, a value too long for a cell carries on in the rows below (csv_split_long), and after
    max_rows rows (csv_max_rows) the file carries on in <name>-part2.csv, -part3..., each with the header.
    OSError if a file can't be written."""
    import csv
    limit = max_rows or csv_max_rows()
    paths, f, writer, count = [], None, None, 0

    def next_file():
        nonlocal f, writer, count
        if f:
            f.close()
        part = path if not paths else path.with_name(f"{path.stem}-part{len(paths) + 1}{path.suffix}")
        f = open(part, 'w', newline='', encoding='utf-8')
        writer = csv.DictWriter(f, columns, restval='', extrasaction='ignore')
        writer.writeheader()
        paths.append(part)
        count = 0
    try:
        next_file()
        for row in rows:
            for piece in csv_split_long({column: csv_cell(row.get(column, '')) for column in columns}):
                if count >= limit:
                    next_file()
                writer.writerow(piece)
                count += 1
    finally:
        if f:
            f.close()
    return paths


def saved_text(paths):
    """Where a CSV went: its path, or every part's when it carried on in more than one file."""
    if len(paths) == 1:
        return str(paths[0])
    return f"{len(paths)} files ({csv_max_rows():,} rows each, csv_max_rows):\n" + '\n'.join(f"  {p}" for p in paths)
