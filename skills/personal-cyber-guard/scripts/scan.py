#!/usr/bin/env python3
"""Find secrets and personal data before you share something.

  python scan.py PATH [PATH ...]      check files or folders (use - for standard input)
  python scan.py --redact FILE        print a masked copy; the file itself is not changed
  python scan.py --keys .env          print the names in a settings file, never the values
  python scan.py --untrusted PATH     before installing: also hidden text, orders to an AI, code that runs by itself
  python scan.py --init-profile       create a profile for your own name, address, phone number ...

Runs offline. Shows where a finding is and what type it is, never the value.
Exit code: 0 nothing found, 1 something found, 2 some content could not be checked.
"""
import argparse
import json
import os
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detectors  # noqa: E402
import files  # noqa: E402
import risks  # noqa: E402

TEMPLATE = {
    "_help": "Your own terms. This file stays on this computer: never commit, upload or paste it. "
             "level: never (always blocked), ask (you are asked first), public (ignored). "
             "match: text (ignores case, accents and separators) or digits (phone and ID numbers).",
    "entries": [
        {"type": "MY_NAME", "level": "ask", "match": "text", "values": []},
        {"type": "MY_HOME_ADDRESS", "level": "never", "match": "text", "values": []},
        {"type": "MY_PHONE", "level": "ask", "match": "digits", "values": []},
        {"type": "MY_ID_NUMBER", "level": "never", "match": "digits", "values": []},
    ],
    "allow": [],
    "trusted_tools": [],
    "disable": [],
}


def init_profile():
    path = detectors.profile_path()
    if os.path.exists(path):
        print(f"A profile already exists and was not changed: {path}")
        return 1
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
        json.dump(TEMPLATE, handle, ensure_ascii=False, indent=2)
    print(f"Created {path}\nOpen it in a text editor and add your values yourself. Do not type them into the chat.")
    return 0


def print_keys(path):
    text, _, _ = files.read(path)
    if text is None:
        print("ERROR: file could not be read")
        return 2
    for name in re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.-]{0,100})[ \t]*=", text):
        print(name)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="*", metavar="PATH")
    parser.add_argument("--profile", help="JSON file with your own terms (default: the one from --init-profile)")
    parser.add_argument("--no-notes", action="store_true", help="hide low-priority findings (level=note)")
    parser.add_argument("--untrusted", action="store_true", help="also report hidden text, orders to an AI and risky code or settings")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--redact", action="store_true", help="print a masked copy of one text file")
    mode.add_argument("--keys", action="store_true", help="print only the names in a settings file")
    mode.add_argument("--init-profile", action="store_true", help="create an empty profile")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")

    if args.init_profile:
        return init_profile()
    if not args.paths or (args.redact or args.keys) and len(args.paths) != 1:
        parser.error("give one file" if args.redact or args.keys else "give at least one file or folder")
    if args.keys:
        return print_keys(args.paths[0])
    try:
        profile = detectors.load_profile(args.profile)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"ERROR: profile could not be used ({type(error).__name__}). Nothing was scanned.")
        return 2

    if args.redact:
        text = files.decode(sys.stdin.buffer.read()) if args.paths[0] == "-" else files.read(args.paths[0])[0]
        if text is None or args.paths[0].lower().endswith((".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".pdf")):
            print("ERROR: only text files can be masked", file=sys.stderr)
            return 2
        masked, counts = detectors.redact(text, (detectors.BLOCK, detectors.ASK), profile.terms, profile.allow)
        sys.stdout.write(masked)
        print("masked: " + (", ".join(f"{n} {kind}" for kind, n in sorted(counts.items())) or "nothing"), file=sys.stderr)
        return 0

    found = unchecked = scanned = 0

    def report(place, kind, level):
        nonlocal found
        if level != detectors.NOTE or not args.no_notes:
            print(f"{place}  {kind}  level={level}")
            found += 1

    for path in args.paths:
        for full, name, skipped in [("standard input", "", False)] if path == "-" else files.walk(path):
            if skipped:
                print(f"note: folder not scanned: {full}")
                continue
            for _, kind, level in detectors.scan_text(name, profile):
                report(f"{full}: file name", kind, level)
            if path == "-":
                text = files.decode(sys.stdin.buffer.read())
                warnings, complete = [], text is not None
            else:
                text, warnings, complete = files.read(full)
            for kind in warnings:
                report(full, kind, detectors.ASK)
            if not complete:
                what = "pictures or other parts inside were not read" if text is not None else "binary, too large or unreadable"
                print(f"{full}: NOT CHECKED ({what}) - look at it yourself")
                unchecked += 1
            if args.untrusted and path != "-" and os.path.isfile(full) and os.path.getsize(full) <= files.MAX_BYTES:
                with open(full, "rb") as handle:
                    for kind in risks.active_content(handle.read()):
                        report(full, kind, detectors.ASK)
            if text is None:
                continue
            scanned += 1
            for number, kind, level in detectors.scan_text(text, profile):
                report(f"{full}:{number}", kind, level)
            for kind in detectors.hidden_text(text) if args.untrusted else ():
                report(full, kind, detectors.ASK)
            for number, kind in risks.find(text, full) if args.untrusted else ():
                report(f"{full}:{number}" if number else full, kind, detectors.ASK)

    print(f"{scanned} scanned, {found} findings, {unchecked} not checked, "
          f"{len(profile.terms)} of your own terms used")
    return 1 if found else 2 if unchecked or not scanned else 0


if __name__ == "__main__":
    sys.exit(main())
