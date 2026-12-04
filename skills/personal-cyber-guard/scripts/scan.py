#!/usr/bin/env python3
"""Find secrets and personal data in text before it is shared.

Usage:
  python scan.py PATH [PATH ...] [--profile my-terms.json]
  some-command | python scan.py -

Runs offline and never prints a matched value, only where it is and what type it is.
Exit code: 0 nothing found, 1 something found, 2 some content could not be checked.

A profile lists your own terms to look for:
  {"entries": [{"type": "MY_NAME", "level": "ask", "match": "text", "values": ["Jane Example"]}]}
  match: "text" (ignores case, accents and separators) or "digits" (phone and ID numbers)
  level: any label, printed next to the finding; entries with level "public" are ignored
"""
import argparse
import base64
import html
import json
import os
import re
import sys
import unicodedata
from urllib.parse import unquote

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
MAX_BYTES = 10_000_000
IBAN_LENGTHS = {"AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20, "ES": 24,
                "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IT": 27, "LT": 20, "LU": 20,
                "LV": 21, "ME": 22, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24, "RS": 22, "SE": 24,
                "SI": 19, "SK": 24, "TR": 26}


def luhn(text):
    digits = [int(c) for c in text if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = sum(digits[-1::-2]) + sum(sum(divmod(2 * d, 10)) for d in digits[-2::-2])
    return total % 10 == 0


def iban(text):
    compact = text.replace(" ", "").upper()
    compact = compact[:IBAN_LENGTHS.get(compact[:2], 0)]
    if len(compact) != IBAN_LENGTHS.get(compact[:2]):
        return False
    return int("".join(str(int(c, 36)) for c in compact[4:] + compact[:4])) % 97 == 1


def turkish_id(text):
    d = [int(c) for c in text]
    return (sum(d[0:9:2]) * 7 - sum(d[1:8:2])) % 10 == d[9] and sum(d[:10]) % 10 == d[10]


def real_email(text):
    domain = text.rsplit("@", 1)[1].lower()
    return not re.search(r"(^|\.)(example\.(com|org|net)|example|test|invalid|users\.noreply\.github\.com)$", domain)


def real_secret(text):
    value = text.lower()
    if value[0] in "$<{[%" or "(" in value:
        return False
    return not re.search(r"redacted|example|changeme|placeholder|your[_-]|environ|process\.env|xxxx|\*\*\*\*", value)


# type, pattern, check on the matched text (group 1 if the pattern has one)
DETECTORS = [
    ("PRIVATE_KEY", r"-----BEGIN [A-Z ]*PRIVATE KEY", None),
    ("API_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_\w{30,}|\bgithub_pat_\w{30,}|\bsk-[\w-]{20,}"
                r"|\b[sr]k_live_\w{16,}|\bxox[abeprs]-[\w-]{10,}|\bAIza[\w-]{35}", None),
    ("ACCESS_TOKEN", r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}", None),
    ("PASSWORD_IN_URL", r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:([^\s/@]+)@", real_secret),
    ("PASSWORD_OR_SECRET", r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|(?:access|auth|bearer)[_-]?token|parola"
                           r"|[sş]ifre)[\w-]*[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{8,})", real_secret),
    ("IBAN", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}", iban),
    ("PAYMENT_CARD", r"(?<![\d.])[3-6]\d{3}(?:[ -]?\d){9,15}(?!\d)", luhn),
    ("TURKISH_ID", r"(?<!\d)[1-9]\d{10}(?!\d)", turkish_id),
    ("US_SSN", r"(?<![\d-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])", None),
    ("EMAIL", r"[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}\b", real_email),
    ("PHONE", r"\+\d{1,3}(?:[ ().-]*\d){7,12}(?!\d)|(?<!\d)0[ (]*5\d{2}[ )-]*\d{3}[ -]?\d{2}[ -]?\d{2}(?!\d)", None),
]
DETECTORS = [(kind, re.compile(pattern), check) for kind, pattern, check in DETECTORS]


def normalise(text):
    text = unicodedata.normalize("NFKD", text.replace("ı", "i"))
    return "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf")).casefold()


def decoded(line):
    """Undo the encodings that hide text by accident: HTML, URL, JSON, base64 and "name [at] site [dot] com"."""
    text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), unquote(html.unescape(line)))
    text = re.sub(r"\s*[\[(]\s*(at|dot)\s*[\])]\s*", lambda m: "@" if m.group(1).lower() == "at" else ".", text, flags=re.I)
    for token in re.findall(r"[A-Za-z0-9+/]{8,}", line):
        try:
            text += " " + base64.b64decode(token + "=" * (-len(token) % 4)).decode("utf-8")
        except ValueError:
            pass
    return text


def load_profile(path):
    with open(path, encoding="utf-8-sig") as handle:
        entries = json.load(handle)["entries"]
    terms = []
    for entry in entries:
        if entry["level"] == "public":
            continue
        for value in entry["values"]:
            if entry["match"] == "digits":
                term = re.sub(r"\D", "", value)
            elif entry["match"] == "text":
                words = r"[\W_]*".join(re.escape(word) for word in normalise(value).split())
                # Longer terms may carry a suffix (Turkish "Ayşegülün"); short ones would match inside other words.
                end = "" if len(normalise(value)) >= 5 else "(?![a-z])"
                term = re.compile(rf"(?<![a-z0-9]){words}{end}") if words else None
            else:
                raise ValueError(f"unknown match type: {entry['match']}")
            if not term:
                raise ValueError(f"empty value in entry {entry['type']}")
            terms.append((entry["type"], entry["level"], term))
    return terms


def find_terms(text, terms):
    found = set()
    if terms:
        for version in {text, re.sub(r"<[^>]*>", "", text)}:
            plain, digits = normalise(version), re.sub(r"\D", "", version)
            for kind, level, term in terms:
                if term in digits if isinstance(term, str) else term.search(plain):
                    found.add((kind, level))
    return found


def scan_line(line, terms):
    found = set()
    for version in {line, decoded(line)}:
        for kind, pattern, check in DETECTORS:
            if any(check is None or check(m.group(m.lastindex or 0)) for m in pattern.finditer(version)):
                found.add((kind, "-"))
        found |= find_terms(version, terms)
    return sorted(found)


def scan_text(text, terms):
    """Yield (line number, type, level), including terms that are broken across two lines."""
    previous, seen = "", set()
    for number, line in enumerate(text.splitlines(), 1):
        here = set(scan_line(line, terms))
        wrapped = find_terms(previous[-100:].rstrip() + line[:100].lstrip(), terms) - seen - here
        for kind, level in sorted(here | wrapped):
            yield number, kind, level
        previous, seen = line, here


def decode(data):
    """Return the text, or None for binary files."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1254", "replace")


def files_in(path):
    """Yield (full path, name to check). Folders above the given path are not part of what is shared."""
    if not os.path.isdir(path):
        yield path, os.path.basename(path)
        return
    for folder, dirs, names in os.walk(path):
        for skipped in sorted(SKIP_DIRS & set(dirs)):
            print(f"note: folder not scanned: {os.path.join(folder, skipped)}")
        dirs[:] = sorted(set(dirs) - SKIP_DIRS)
        for name in sorted(names):
            full = os.path.join(folder, name)
            yield full, os.path.relpath(full, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="+", help="files or folders, or - for standard input")
    parser.add_argument("--profile", help="JSON file with your own terms")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    try:
        terms = load_profile(args.profile) if args.profile else []
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"ERROR: profile could not be used ({type(error).__name__}). Nothing was scanned.")
        return 2

    found = unchecked = scanned = 0
    for path in args.paths:
        for full, name in [("standard input", "")] if path == "-" else files_in(path):
            for kind, level in scan_line(name, terms):
                print(f"{full}: file name  {kind}  level={level}")
                found += 1
            try:
                if path == "-":
                    data = sys.stdin.buffer.read()
                elif os.path.getsize(full) > MAX_BYTES:
                    data = None
                else:
                    with open(full, "rb") as handle:
                        data = handle.read()
            except OSError:
                data = None
            text = None if data is None else decode(data)
            if text is None:
                print(f"{full}: NOT CHECKED (binary, too large or unreadable) - look at it yourself")
                unchecked += 1
                continue
            scanned += 1
            for number, kind, level in scan_text(text, terms):
                print(f"{full}:{number}  {kind}  level={level}")
                found += 1

    print(f"{scanned} scanned, {found} findings, {unchecked} not checked")
    return 1 if found else 2 if unchecked or not scanned else 0


if __name__ == "__main__":
    sys.exit(main())
