#!/usr/bin/env python3
"""Git pre-push check: stops a push to a place that is not private if it contains secrets or personal data.

  python pre_push.py --install      add the check to the current repository

Checks new commits only: added lines, file names, commit messages, authors and tags. Prints types, never values.
A push also stops when something cannot be checked.
"""
import hashlib
import os
import re
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detectors  # noqa: E402
import files  # noqa: E402

GITHUB = re.compile(r"(?:https://(?:[^/@]+@)?|ssh://git@|git@)github\.com[:/]([^/]+/[^/]+?)(?:\.git)?/?")


def say(text):
    print(f"[personal-cyber-guard] {text}", file=sys.stderr)


def git(*args):
    return subprocess.run(["git", "-c", "core.quotepath=false", *args], check=True, stdout=subprocess.PIPE).stdout


def is_private(url):
    """True only if GitHub confirms it. Anything unknown counts as public."""
    match = GITHUB.fullmatch(url)
    if not match:
        return False
    try:
        result = subprocess.run(["gh", "repo", "view", match.group(1), "--json", "visibility", "--jq", ".visibility"],
                                capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and result.stdout.strip() in ("PRIVATE", "INTERNAL")


def new_commits(remote, lines):
    """Return (tips, git log range, annotated tags) for commits the target does not have yet."""
    tips, known, tags = [], [f"--remotes={remote}"], []
    for line in lines:
        _, local, _, there = line.split()
        if not local.strip("0"):
            continue  # deleting a branch sends no content
        tips.append(local)
        if git("cat-file", "-t", local).strip() == b"tag":
            tags.append(local)
        if there.strip("0") and subprocess.run(["git", "cat-file", "-e", there], stderr=subprocess.DEVNULL).returncode == 0:
            known.append(there)
    return tips, [*tips, "--not", *known], tags


def added(log_range):
    """Yield (place, added text), or (place, None) for a file that cannot be read as text."""
    commit, place, lines, signs = "", "", [], 0
    output = git("log", "-p", "--cc", "--format=%x01%h", "--no-color", "--no-ext-diff", "--no-textconv",
                 "--src-prefix=a/", "--dst-prefix=b/", *log_range, "--")
    for raw in output.split(b"\n"):
        if raw.startswith((b"\x01", b"diff --")):
            if lines:
                yield place, "\n".join(lines)
            lines, signs = [], 0
            if raw.startswith(b"\x01"):
                commit = raw[1:].decode()
            else:
                name = raw.decode("utf-8", "replace").split(" ", 2)[2]
                place = f"{commit} {name.rsplit(' b/', 1)[-1]}"
                lines.append(name)  # file names are published too
        elif raw.startswith(b"@@"):
            signs = len(raw) - len(raw.lstrip(b"@")) - 1
        elif signs and b"+" in raw[:signs]:
            lines.append(files.decode(raw[signs:]) or "")
        elif not signs and raw.startswith(b"Binary files ") and not raw.endswith(b"and /dev/null differ"):
            yield place, None
    if lines:
        yield place, "\n".join(lines)


def check(remote, url, ref_lines):
    if is_private(url):
        return 0
    profile = detectors.load_profile()
    tips, log_range, tags = new_commits(remote, ref_lines)
    if not tips:
        return 0
    people = git("log", "--format=%an <%ae>%n%cn <%ce>%n%B", *log_range, "--").decode("utf-8", "replace")
    parts = [("commit author or message", people)]
    parts += [("tag message", git("cat-file", "tag", tag).decode("utf-8", "replace")) for tag in tags]
    findings = set()
    for place, text in [*parts, *added(log_range)]:
        if text is None:
            findings.add((place, "NOT CHECKED (picture, PDF ...)", "look at it"))
        else:
            findings |= {(place, kind, level) for _, kind, level in detectors.scan_text(text, profile)
                         if level != detectors.NOTE}
    if not findings:
        say("Checked, nothing found.")
        return 0
    code = hashlib.sha256("\n".join([url, *sorted(tips), *sorted(map(str, findings))]).encode()).hexdigest()[:10]
    if os.environ.get("CYBER_GUARD_APPROVE") == code:
        say(f"{len(findings)} findings approved by the user.")
        return 0
    say(f"PUSH STOPPED: the target is not known to be private, and there are {len(findings)} findings.")
    for place, kind, level in sorted(findings)[:40]:
        say(f"  {place}  {kind}  ({level})")
    if len(findings) > 40:
        say(f"  ... and {len(findings) - 40} more")
    say("Remove them from the commit history too. Only if the user has seen this list and agrees:")
    say(f"  bash: CYBER_GUARD_APPROVE={code} git push    PowerShell: $env:CYBER_GUARD_APPROVE='{code}'; git push")
    return 1


def install():
    path = git("rev-parse", "--git-path", "hooks/pre-push").decode().strip()
    if os.path.exists(path):
        say(f"There already is a pre-push hook, so nothing was changed: {path}")
        return 1
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    python, script = (p.replace("\\", "/").replace("'", "'\\''") for p in (sys.executable, os.path.abspath(__file__)))
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(f"#!/bin/sh\nexec '{python}' -I '{script}' \"$@\"\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    say(f"Installed: {path}")
    return 0


def main():
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    if sys.argv[1:] == ["--install"]:
        return install()
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    return check(sys.argv[1], sys.argv[2], [line for line in sys.stdin.read().splitlines() if line.strip()])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:  # no check, no push
        say(f"PUSH STOPPED: the check could not run ({type(error).__name__}).")
        sys.exit(1)
