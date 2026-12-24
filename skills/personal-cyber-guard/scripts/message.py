#!/usr/bin/env python3
"""Check the links and the sender of a suspicious message without opening anything.

  python message.py MESSAGE.eml       a saved email
  python message.py TEXT.txt          any text with links (use - for standard input)

Runs offline and visits nothing. Shows which site each link really belongs to, and warning signs.
No warning does not mean the message is safe. Exit code: 0 no warning signs, 1 warning signs, 2 could not be read.
"""
import argparse
import email
import email.policy
import ipaddress
import os
import re
import sys
import unicodedata
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import files  # noqa: E402

SHORT = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at",
         "t.ly", "buff.ly", "tiny.cc", "s.id", "qrco.de", "lnkd.in"}
# Places where anyone can put up a page or a file in a minute.
ANYONE = {"pages.dev", "workers.dev", "web.app", "firebaseapp.com", "github.io", "netlify.app", "vercel.app", "weebly.com",
          "wixsite.com", "blogspot.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "glitch.me", "r2.dev",
          "sites.google.com", "forms.gle", "duckdns.org"}
PROGRAM = re.compile(r"(?i)\.(?:exe|scr|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|msix|jar|lnk|iso|img|vhdx?|reg|url|"
                     r"docm|dotm|xlsm|xlam|xll|pptm|apk|dmg|pkg|command|desktop)$")
WEB_PAGE = re.compile(r"(?i)\.(?:html?|svg)$")
ARCHIVE = re.compile(r"(?i)\.(?:zip|rar|7z|gz|cab|ace)$")
URL = re.compile(r"(?i)\b(?:https?|hxxps?)://[^\s<>\"'`]+|\bwww\.[^\s<>\"'`]+")
COMMAND = re.compile(r"(?i)\b(?:win(?:dows)?(?:\s+key)?)\s*\+\s*[rx]\b|\bcurl\b[^\n]{0,200}\|\s*(?:ba|z)?sh\b")


def owner(host):
    """The part of an address that is registered: login.bank.com.tr -> bank.com.tr."""
    labels = host.split(".")
    for size in (3, 2):
        if ".".join(labels[-size:]) in ANYONE:
            return ".".join(labels[-size - 1:])
    second = len(labels) > 2 and len(labels[-1]) == 2 and re.fullmatch(
        r"com?|net|org|gov|edu|ac|gen|web|info|biz|bel|pol|k12|av|dr|ltd|plc|or|ne|go", labels[-2])
    return ".".join(labels[-3 if second else -2:])


def alphabets(label):
    return {unicodedata.name(c, "?").split()[0] for c in label if c.isalpha()}


def shown(host):
    """Written so that nobody can click it by accident."""
    return re.sub(r"[^\w.:-]", "?", host).replace(".", "[.]")


def is_number(host):
    try:
        ipaddress.ip_address(int(host, 0) if re.fullmatch(r"0x[0-9a-f]+|[1-9]\d*", host) else host)
        return True
    except ValueError:
        return False


def check_link(url):
    """Return (host, warnings)."""
    url = re.sub(r"(?i)^hxxp", "http", url.replace("[.]", "."))
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        host = ""
    if not host:
        return "", ["the address is broken or disguised"]
    signs = []
    if is_number(host):
        signs.append("a bare number instead of a name")
    if "@" in parts.netloc:
        signs.append("the name before the @ is a decoy; the real site comes after it")
    try:
        readable = ".".join(x[4:].encode().decode("punycode") if x.startswith("xn--") else x for x in host.split("."))
    except (UnicodeError, ValueError):
        readable = host
    if any(len(alphabets(label)) > 1 for label in readable.split(".")):
        signs.append("mixes letters from different alphabets to look like another name")
    elif not readable.isascii():
        signs.append("contains letters that can look like others; compare it with the official address")
    if host in SHORT or owner(host) in SHORT:
        signs.append("a short link that hides where it goes")
    elif any(host == site or host.endswith("." + site) for site in ANYONE):
        signs.append("a page on a free service where anyone can publish")
    if not is_number(host) and host.count(".") - owner(host).count(".") >= 3:
        signs.append("many names in front of the real one")
    if PROGRAM.search(unquote(parts.path)):
        signs.append("downloads a program or script")
    return host, signs


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.links, self.text, self.target, self.label, self.form = [], [], None, [], False
        self.feed(html)
        self.close()
        self.handle_endtag("a")

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            self.handle_endtag("a")
            self.target, self.label = attrs.get("href") or "", []
        self.form |= tag == "form" or tag == "input" and (attrs.get("type") or "").lower() == "password"

    def handle_endtag(self, tag):
        if tag == "a" and self.target is not None:
            self.links.append((self.target.strip(), "".join(self.label).strip()))
            self.target = None

    def handle_data(self, data):
        self.text.append(data)
        if self.target is not None:
            self.label.append(data)


def check_mail(message):
    """Return (sender domain, warnings, links as (url, label), visible text)."""
    signs, links, text = [], [], []

    def domain(field):
        address = parseaddr(str(message.get(field) or ""))[1]
        return address.rpartition("@")[2].lower().rstrip(".") if "@" in address else ""

    name, sender, answers = parseaddr(str(message.get("From") or ""))[0], domain("From"), domain("Reply-To")
    claimed = re.search(r"@([\w-]+(?:\.[\w-]+)+)|\b(?:www\.)?([\w-]+\.(?:com|net|org|gov)(?:\.\w\w)?)\b", name)
    if claimed and sender and owner((claimed.group(1) or claimed.group(2)).lower()) != owner(sender):
        signs.append("the sender's name shows a different address from the real one")
    if answers and sender and owner(answers) != owner(sender):
        signs.append(f"answers would go somewhere else: {shown(owner(answers))}")
    # Only the first of these headers was added by the user's own mail provider; a sender can add others below it.
    results = str((message.get_all("Authentication-Results") or [""])[0])
    failed = sorted({x.lower() for x in re.findall(r"(?i)\b(spf|dkim|dmarc)\s*=\s*(?:fail|softfail|permerror)\b", results)})
    if failed:
        signs.append("the mail provider could not confirm the sender (" + ", ".join(failed) + ")")
    for part in message.walk():
        filename = (part.get_filename() or "").strip()
        if PROGRAM.search(filename) and re.search(r"(?i)\.(?:pdf|docx?|xlsx?|jpe?g|png|txt)\s*\.\w+$", filename):
            signs.append("an attachment pretends to be a document but is a program or script")
        elif PROGRAM.search(filename):
            signs.append("an attachment that can run code")
        elif WEB_PAGE.search(filename):
            signs.append("a web page as an attachment; it can imitate a sign-in page")
        elif ARCHIVE.search(filename):
            signs.append("an archive as an attachment; its content was not checked")
        if part.is_multipart() or part.get_content_maintype() != "text":
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if part.get_content_subtype() == "html":
            page = Page(content)
            links += page.links
            text.append("".join(page.text))
            if page.form:
                signs.append("a form that asks for input inside the message")
        else:
            text.append(content)
    return sender, signs, links, "\n".join(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", metavar="FILE")
    path = parser.parse_args().path
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        if path == "-":
            data = sys.stdin.buffer.read()
        elif os.path.getsize(path) > 3 * files.MAX_BYTES:
            raise OSError
        else:
            with open(path, "rb") as handle:
                data = handle.read()
    except OSError:
        print("ERROR: file could not be read")
        return 2
    signs, links, sender = [], [], ""
    head = re.split(rb"\r?\n\r?\n", data, maxsplit=1)[0]
    if re.search(rb"(?im)^from:", head) and re.search(rb"(?im)^(?:received|message-id|mime-version|date|subject):", head):
        sender, signs, links, text = check_mail(email.message_from_bytes(data, policy=email.policy.default))
    else:
        text = files.decode(data)
        if text is None:
            print("ERROR: not a text or .eml file. Save an Outlook .msg file as .eml or text first.")
            return 2
        if re.search(r"(?i)<a\s[^>]*href", text):
            page = Page(text)
            links, text = page.links, "".join(page.text)
    if COMMAND.search(text):
        signs.append("asks to run a command on the computer")
    links += [(url.rstrip(".,;:!?)]}*_"), "") for url in URL.findall(text)]

    if sender:
        print(f"sender: {shown(sender)}")
    for sign in dict.fromkeys(signs):
        print(f"warning: {sign}")
    seen, bad = set(), bool(signs)
    for url, label in links:
        if not url or re.match(r"(?i)(?:mailto|tel|cid):|#", url):
            continue
        if re.match(r"(?i)(?:javascript|data|file):", url):
            host, found = "", ["a link that runs code or opens a local file"]
        else:
            host, found = check_link(url)
        claimed = re.fullmatch(r"(?i)(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/?#]\S*)?", label)
        if claimed and host and owner(claimed.group(1).lower()) != owner(host):
            found.append(f"the text shows {shown(claimed.group(1).lower())} but it goes elsewhere")
        if (host, tuple(found)) in seen:
            continue
        seen.add((host, tuple(found)))
        bad |= bool(found)
        real = host if not host or is_number(host) else owner(host)
        print(f"link: {shown(host) or '(none)'}  belongs to: {shown(real) or '(none)'}")
        for sign in found:
            print(f"  warning: {sign}")
    print("Warning signs found." if bad else
          "No warning signs found. That is not proof: check with the person or company through a channel you already trust.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
