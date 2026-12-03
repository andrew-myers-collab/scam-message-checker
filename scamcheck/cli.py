"""Command line for scamcheck. The message text is never logged or kept."""
import argparse
import json
import sys
import textwrap
from pathlib import Path

from .engine import ADVICE, LIMIT, NOTE, analyze
from .rules import BY_ID, RULES

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
WIDTH = 72


class InputError(Exception):
    pass


def read_input(path, stdin):
    """Read up to LIMIT bytes of UTF-8 text from a file or standard input."""
    if path in (None, "-"):
        data = stdin.buffer.read(LIMIT + 1)
    else:
        try:
            with open(path, "rb") as f:
                data = f.read(LIMIT + 1)
        except OSError:
            raise InputError(f"Cannot read file: {path}") from None
    if len(data) > LIMIT:
        raise InputError("Input is larger than 100 KB.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("Input is not valid UTF-8 text.") from None


def _wrap(text, indent, first=None):
    return textwrap.fill(text, WIDTH, initial_indent=first or indent, subsequent_indent=indent)


BAND_WORDS = {
    "many": "MANY warning signs found",
    "some": "SOME warning signs found",
    "none": "No warning signs found",
}


def format_text(report, snippets=True):
    out = ["MESSAGE CHECK", f"Result: {BAND_WORDS[report.band]} (score {report.score})", ""]
    for f in report.findings:
        out.append(_wrap(f"{f.title} (weight {f.weight})", "      ", f"[{f.rule}] "))
        out.append(_wrap(f.why, "      "))
        if snippets:
            out.append(_wrap(f'Found: "{f.snippet}"', "      "))
        out.append("")
    inner = WIDTH - 4
    out.append("+" + "-" * (WIDTH - 2) + "+")
    out.append("| " + "WHAT TO DO NOW".ljust(inner) + " |")
    for i, item in enumerate(ADVICE, 1):
        lines = textwrap.wrap(item, inner - 3)
        for j, line in enumerate(lines):
            prefix = f"{i}. " if j == 0 else "   "
            out.append("| " + (prefix + line).ljust(inner) + " |")
    out.append("+" + "-" * (WIDTH - 2) + "+")
    out.append("")
    out.append(_wrap(NOTE, ""))
    return "\n".join(out) + "\n"


def render(report, fmt, snippets=True):
    if fmt == "json":
        return json.dumps(report.to_dict(snippets), indent=2) + "\n"
    return format_text(report, snippets)


def cmd_check(args, stdin, stdout):
    report = analyze(read_input(args.file, stdin))
    text = render(report, args.format, not args.no_snippets)
    if args.out:
        try:
            Path(args.out).write_text(text, encoding="utf-8")
        except OSError:
            raise InputError(f"Cannot write file: {args.out}") from None
        stdout.write(f"Report written to {args.out}\n")
    else:
        stdout.write(text)
    return 1 if report.findings else 0


def cmd_rules(args, stdin, stdout):
    if args.format == "json":
        data = [{"rule": r.id, "weight": r.weight, "title": r.title, "why": r.why} for r in RULES]
        stdout.write(json.dumps(data, indent=2) + "\n")
        return 0
    for r in RULES:
        stdout.write(_wrap(f"{r.title} (weight {r.weight})", "        ", f"{r.id}  ") + "\n")
        stdout.write(_wrap(r.why, "        ") + "\n\n")
    return 0


def cmd_explain(args, stdin, stdout):
    rule = BY_ID.get(args.rule_id.upper())
    if rule is None:
        raise InputError(f"Unknown rule: {args.rule_id}. Run 'rules' to see the list.")
    stdout.write(f"{rule.id} - {rule.title} (weight {rule.weight})\n\n")
    stdout.write(textwrap.fill(rule.why, WIDTH) + "\n\n")
    stdout.write(textwrap.fill(rule.more, WIDTH) + "\n")
    return 0


def _sample_files():
    """Return sample files in the order of expected.json, then any others."""
    files = {p.name: p for p in SAMPLES.glob("*.txt")}
    order = []
    try:
        order = list(json.loads((SAMPLES / "expected.json").read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    names = [n for n in order if n in files] + sorted(n for n in files if n not in order)
    return [files[n] for n in names]


def cmd_demo(args, stdin, stdout):
    files = _sample_files()
    if not files:
        raise InputError("No samples found.")
    width = max(len(p.name) for p in files) + 3
    first = None
    for p in files:
        report = analyze(p.read_text(encoding="utf-8-sig"))
        ids = " ".join(f.rule for f in report.findings)
        line = f"{p.name:<{width}}{report.band.upper()}   score {report.score}"
        stdout.write((line + "   " + ids if ids else line) + "\n")
        if first is None:
            first = (p, report)
    stdout.write(f"\n{len(files)} samples checked. No warning signs does not mean a message is safe.\n")
    stdout.write(f"\nFull report for {first[0].name}:\n\n")
    stdout.write(format_text(first[1]))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="scamcheck",
        description="List warning signs in one message. Runs on this computer only.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="check one message from a file or standard input")
    p.add_argument("file", nargs="?", default="-", help="file to read, or - for standard input")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--no-snippets", action="store_true", help="hide quoted message text")
    p.add_argument("--out", metavar="FILE", help="write the report to FILE")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("rules", help="list all rules")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_rules)

    p = sub.add_parser("explain", help="explain one rule in more detail")
    p.add_argument("rule_id")
    p.set_defaults(func=cmd_explain)

    p = sub.add_parser("demo", help="check the synthetic sample messages")
    p.set_defaults(func=cmd_demo)
    return parser


def main(argv=None, stdin=None, stdout=None, stderr=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 2
    try:
        return args.func(args, stdin, stdout)
    except InputError as e:
        stderr.write(f"scamcheck: {e}\n")
        return 2
