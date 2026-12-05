import json
import sys
from typing import Callable, List, NamedTuple, Optional, TextIO

from .encoding import keccak256
from .loader import parse_document
from .model import MAX_FILE_BYTES, Finding, InputError
from .rules import check_document

USAGE = "expected [--json] [--allow-universal] FILE.json..."
EMPTY_KECCAK = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
Reader = Callable[[str], str]


class Options(NamedTuple):
    as_json: bool
    allow_universal: bool
    files: List[str]


class Row(NamedTuple):
    file: str
    finding: Finding


def read_file(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        raise InputError("cannot read the file")
    if len(raw) > MAX_FILE_BYTES:
        raise InputError("the file is over %d bytes" % MAX_FILE_BYTES)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("the file is not UTF-8 text")


def parse_args(argv: List[str]) -> Options:
    as_json, allow_universal = False, False
    files: List[str] = []
    for arg in argv:
        if arg == "--json" and not as_json:
            as_json = True
        elif arg == "--allow-universal" and not allow_universal:
            allow_universal = True
        elif arg.startswith("--"):
            raise InputError(USAGE)
        else:
            files.append(arg)
    if not files:
        raise InputError(USAGE)
    return Options(as_json, allow_universal, files)


def render_text(rows: List[Row]) -> str:
    lines = []
    for r in rows:
        index = "-" if r.finding.index is None else str(r.finding.index)
        lines.append("%s %s %s %s: %s [%s]" % (r.file, index, r.finding.check, r.finding.severity, r.finding.message, r.finding.rule))
    return chr(10).join(lines) + chr(10)


def render_json(rows: List[Row]) -> str:
    items = [{"file": r.file, "tuple": r.finding.index, "check": r.finding.check, "severity": r.finding.severity, "message": r.finding.message, "rule": r.finding.rule} for r in rows]
    return json.dumps(items, indent=2) + chr(10)


def main(argv: List[str], out: Optional[TextIO] = None, err: Optional[TextIO] = None, reader: Reader = read_file) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    current = ""
    try:
        options = parse_args(argv)
        if keccak256(b"").hex() != EMPTY_KECCAK:
            raise InputError("the Keccak-256 self-test failed")
        rows: List[Row] = []
        for path in options.files:
            current = path
            rows.extend(Row(path, f) for f in check_document(parse_document(reader(path)), options.allow_universal))
    except InputError as problem:
        prefix = "" if current == "" else current + ": "
        err.write("error: %s%s%s" % (prefix, problem, chr(10)))
        return 2
    out.write(render_json(rows) if options.as_json else render_text(rows))
    return 1 if any(r.finding.severity == "error" for r in rows) else 0


def main_cli() -> int:
    return main(sys.argv[1:])
