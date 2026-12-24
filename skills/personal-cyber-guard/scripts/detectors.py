"""What counts as a secret or as personal data, and how to find and mask it. Standard library only, no network.

Every finding has a level:
  block  secrets, and your own terms marked "never": must not leave at all
  ask    personal data: leaves only when the user says so
  note   worth a look, never stops anything
"""
import base64
import binascii
import html
import json
import os
import re
import unicodedata
from collections import namedtuple
from urllib.parse import unquote

BLOCK, ASK, NOTE = "block", "ask", "note"
# Profile levels in English and Turkish. An unknown level counts as "block": a typo must not open a hole.
LEVELS = {"never": BLOCK, "gizli": BLOCK, "ask": ASK, "sor": ASK}

Rule = namedtuple("Rule", "kind level pattern check")
Term = namedtuple("Term", "kind level label pattern")  # pattern: compiled regex, or a string of digits
Profile = namedtuple("Profile", "terms allow trusted_tools disable")
NO_PROFILE = Profile([], [], [], set())


# --- checks that turn "looks like" into "is" ---------------------------------------------------------------------

def luhn(digits):
    return (sum(digits[-1::-2]) + sum(sum(divmod(2 * d, 10)) for d in digits[-2::-2])) % 10 == 0


def payment_card(text):
    number = re.sub(r"\D", "", text)
    size, two, four = len(number), int(number[:2]), int(number[:4])
    issued = (number[0] == "4" and size in (13, 16, 19)                                   # Visa
              or (51 <= two <= 55 or 2221 <= four <= 2720) and size == 16                 # Mastercard
              or two in (34, 37) and size == 15                                           # American Express
              or (four == 6011 or two == 65 or 644 <= four // 10 <= 649) and size >= 16   # Discover
              or two in (36, 38) and size == 14                                           # Diners
              or 3528 <= four <= 3589 and size == 16                                      # JCB
              or two == 62 and size >= 16 or four == 9792 and size == 16)                 # UnionPay, Troy
    return issued and len(set(number)) > 1 and luhn([int(c) for c in number])


IBAN_LENGTHS = {"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28,
                "CZ": 24, "DE": 22, "DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GE": 22, "GR": 27,
                "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21,
                "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24,
                "RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TR": 26, "UA": 29, "XK": 20}


def iban(text):
    compact = text.replace(" ", "").upper()
    size = IBAN_LENGTHS.get(compact[:2])
    if not size or len(compact) < size:
        return False
    compact = compact[:size]
    return int("".join(str(int(c, 36)) for c in compact[4:] + compact[:4])) % 97 == 1


def turkish_id(text):
    d = [int(c) for c in text]
    return (sum(d[0:9:2]) * 7 - sum(d[1:8:2])) % 10 == d[9] and sum(d[:10]) % 10 == d[10]


def spanish_id(text):
    number = int(re.sub(r"\D", "", text[:-1].translate(str.maketrans("XYZ", "012"))))
    return "TRWAGMYFPDXBNJZSQVHLCKE"[number % 23] == text[-1]


def brazilian_id(text):
    d = [int(c) for c in text if c.isdigit()]
    return len(set(d)) > 1 and all(
        sum(a * b for a, b in zip(d, range(n + 1, 1, -1))) * 10 % 11 % 10 == d[n] for n in (9, 10))


def id_number(text):
    return sum(c.isdigit() for c in text) >= 5


def real_email(text):
    user, domain = text.lower().rsplit("@", 1)
    if user == "git" or re.search(r"\.(png|jpe?g|gif|svg|webp|js|css)$", domain):
        return False
    return not re.search(r"(^|\.)(example\.(com|org|net)|example|test|invalid|localhost|users\.noreply\.github\.com)$",
                         domain)


def public_ip(text):
    p = [int(x) for x in text.split(".")]
    if max(p) > 255 or p[0] in (0, 10, 127) or p[0] >= 224 or text in ("1.1.1.1", "8.8.8.8", "8.8.4.4", "1.2.3.4"):
        return False
    return not (p[0] == 172 and 16 <= p[1] <= 31 or p[:2] in ([192, 168], [169, 254])
                or p[:3] in ([192, 0, 2], [198, 51, 100], [203, 0, 113]))


def not_placeholder(text):
    value = text.lower()
    return not (re.search(r"redacted|example|changeme|change-me|placeholder|your[_-]|dummy|xxxx|\*\*\*|\.\.\.", value)
                or len(set(value)) < 5)


def api_key(text):
    return not_placeholder(text) and any(c.isdigit() for c in text)


def real_secret(text):
    """A literal value after "password =", not code that fetches one."""
    if text[0] in "$<{[%&*(/@=\\.!?" or re.search(r"\w[(\[]|\?\.", text) or "${" in text or "{{" in text or not not_placeholder(
            text):
        return False
    if re.match(r"[A-Za-z_]\w*\)", text) or re.fullmatch(r"[A-Za-z_]+|[A-Za-z_][\w-]*(?:(?:\.|::|->)[A-Za-z_]\w*)+[\])}]*|[\d.]+", text):
        return False  # a word, a.dotted.name or a plain number
    if re.fullmatch(r"(?i)[a-z]+(?:[-_/][a-z]+)+", text) and re.search(
            r"(?i)token|secret|password|key|credential|test|fake|mock|sample|invalid|scheme", text):
        return False  # "provider-token", "app/db-password": a name for a secret, not the secret
    return True


def basic_auth(text):
    try:
        return b":" in base64.b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, binascii.Error):
        return False


# --- rules -------------------------------------------------------------------------------------------------------
# If a pattern has a group, the group is the sensitive value. Quantifiers are bounded so that long lines stay fast.

def _rules():
    secret = [
        ("PRIVATE_KEY", r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----(?:\s|\\[nr]|[\"'+,])*"
                        r"(?:[\w-]{1,30}: [^\n]{0,200}\n\s*)*[A-Za-z0-9+/=]{16}[A-Za-z0-9+/=\s\\\"',]{0,20000}"
                        r"(?:-----END [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----)?", None),
        ("API_KEY", r"(?<![A-Za-z0-9])(?:" + "|".join([
            r"(?:AKIA|ASIA)[0-9A-Z]{16}",                           # AWS
            r"gh[pousr]_\w{30,255}", r"github_pat_\w{30,255}",      # GitHub
            r"gl(?:pat|dt|rt|ptt|cbt|soat)-[\w.-]{20,300}",         # GitLab
            r"sk-[\w-]{20,300}",                                    # OpenAI, Anthropic, OpenRouter
            r"(?:sk|rk)_live_\w{16,255}", r"whsec_[A-Za-z0-9+/]{24,100}",  # Stripe
            r"xox[abeoprs]-[\w-]{10,300}", r"xapp-\d-[\w-]{20,300}",       # Slack
            r"AIza[\w-]{35}", r"GOCSPX-[\w-]{20,60}",               # Google
            r"hf_[A-Za-z0-9]{30,60}", r"npm_[A-Za-z0-9]{36}", r"pypi-[\w-]{50,300}",
            r"SG\.[\w-]{16,32}\.[\w-]{30,64}",                      # SendGrid
            r"gsk_[A-Za-z0-9]{40,80}", r"r8_[A-Za-z0-9]{30,60}", r"pplx-[A-Za-z0-9]{40,80}",
            r"sbp_[a-f0-9]{40}", r"sb_secret_[\w-]{20,80}",         # Supabase
            r"do[opr]_v1_[a-f0-9]{64}", r"dckr_pat_[\w-]{20,60}", r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}",
            r"fc-[a-f0-9]{32}", r"ntn_[A-Za-z0-9]{40,60}", r"lin_api_[A-Za-z0-9]{40}", r"figd_[\w-]{30,60}",
            r"\d{8,10}:AA[\w-]{32,34}",                             # Telegram bot
        ]) + r")(?![A-Za-z0-9])", api_key),
        ("ACCESS_TOKEN", r"\beyJ[\w-]{10,2000}\.eyJ[\w-]{10,4000}\.[\w-]{10,2000}", None),
        ("ACCESS_TOKEN", r"(?i)\bbearer[ \t]+([\w.~+/-]{20,2000}=*)", real_secret),
        ("PASSWORD_IN_HEADER", r"(?i)\bauthorization[\"']?[ \t]*[:=][ \t]*[\"']?basic[ \t]+([A-Za-z0-9+/]{8,500}=*)",
         basic_auth),
        ("SECRET_URL", r"https://(?:hooks\.slack\.com/(?:services|workflows)/[\w/]{20,200}"
                       r"|(?:\w{1,20}\.)?discord(?:app)?\.com/api/webhooks/\d{10,25}/[\w-]{40,100})", not_placeholder),
        ("PASSWORD_IN_URL", r"(?i)(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{1,20}://[^\s/:@\"']{0,100}:([^\s/@\"']{3,200})@",
         real_secret),
        ("CONNECTION_KEY", r"\b(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/]{30,100}=*)", None),
        ("WALLET_KEY", r"(?i)(?:seed|recovery|secret|mnemonic|backup|kurtarma)[ _-]?(?:phrase|words|kelimeleri)?"
                       r"[\"']?[ \t]*[:=][ \t]*[\"']?((?:[a-z]{3,8}[ ,]{1,2}){11,23}[a-z]{3,8})\b", None),
        ("WALLET_KEY", r"(?i)private[_ -]?key[\"']?[ \t]*[:=][ \t]*[\"']?((?:0x)?[a-f0-9]{64})\b", None),
        ("PASSWORD_OR_SECRET",
         r"(?i)(?:password|passwd|passphrase|pwd|secret|api[_-]?key|access[_-]?key|token|credential|parola|[sş]ifre)"
         r"(?![\w-]{0,30}(?:file|name|path|field|url|uri|type|length|policy|label|hint|count|limit)\b)"
         r"(?!s\b)[\w-]{0,30}[\"']?[ \t]*(?::=|=>|[:=])[ \t]*[\"']?([^\s\"',;`]{6,300})", real_secret),
    ]
    personal = [
        ("IBAN", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}", iban),
        ("PAYMENT_CARD", r"(?<![\w.])[2-69]\d{3}(?:[ -]?\d){9,15}(?!\w)", payment_card),
        ("TURKISH_ID", r"(?<![\w.])[1-9]\d{10}(?!\w)", turkish_id),
        ("US_SSN", r"(?<![\d-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])", None),
        ("UK_NINO", r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b", None),
        ("SPANISH_ID", r"\b(?:\d{8}|[XYZ]\d{7})-?[A-HJ-NP-TV-Z]\b", spanish_id),
        ("ITALIAN_ID", r"\b[A-Z]{6}\d{2}[A-EHLMPRST]\d{2}[A-Z]\d{3}[A-Z]\b", None),
        ("BRAZILIAN_ID", r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b", brazilian_id),
        ("ID_NUMBER", r"(?i)\b(?:passport|pasaport|reisepass|driv(?:er'?s?|ing) licen[cs]e|ehliyet|national id"
                      r"|tax id|vergi (?:kimlik )?(?:no|numarası)|vkn|sgk|social security|personalausweis|steuer-?id"
                      r"|bsn|pesel|jmbg|oib|aadhaar|nhs)(?:[ \t]*(?:no|number|nr|numarası|num|#))?\.?[ \t]*[:=#]?[ \t]*"
                      r"([A-Z]{0,3}\d[A-Z0-9 -]{4,16}[A-Z0-9])\b", id_number),
        ("BIRTH_DATE", r"(?i)\b(?:date of birth|birth ?date|dob|born(?: on)?|do[gğ]um tarihi|geburtsdatum)[\"']?"
                       r"[ \t]*[:=]?[ \t]*[\"']?(\d{1,4}[./-]\d{1,2}[./-]\d{1,4})", None),
        ("HEALTH", r"(?i)\b(?:diagnosis|prescription|te[sş]his|tan[ıi]s?[ıi]?|re[cç]ete)"
                   r"[ \t]*:[ \t]*(\w[^\n;|]{2,80})", None),
        ("HOME_ADDRESS", r"(?i)\b[\wçğıöşü.]{2,30}[ \t]+(?:mah(?:allesi)?|cad(?:desi)?|sok(?:ak|a[gğ][ıi])?|bulvar[ıi])\b"
                         r"\.?[^\n]{0,60}?\bno[ \t]*[:.]?[ \t]*\d{1,4}(?:[^\n]{0,20}?\b(?:daire|d)[ \t]*[:.]?[ \t]*\d{1,4})?", None),
        ("HOME_ADDRESS", r"(?i)\b(?:home address|ev adresi|wohnanschrift|privatadresse)[\"']?[ \t]*[:=][ \t]*"
                         r"[\"']?([^\n\"']{8,120})", None),
        ("EMAIL", r"(?<![\w.+-])[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,5}[A-Za-z]{2,24}\b", real_email),
        ("PHONE", r"(?<![\w+)\]])\+\d{1,3}(?:[ ().-]{0,2}\d){7,12}(?!\d)"
                  r"|(?<![\w.])0[ (]{0,2}5\d{2}[ )-]{0,2}\d{3}[ -]?\d{2}[ -]?\d{2}(?!\w)"
                  r"|(?<![\d(])\([2-9]\d{2}\) ?[2-9]\d{2}-\d{4}(?!\d)", None),
        ("PHONE", r"(?i)\b(?:phone|mobile|tel|telefon|gsm|cep|handy|whatsapp)(?: ?(?:no|number|nr))?[.\"']?[ \t]*[:=]"
                  r"[ \t]*[\"']?(\(?\d(?:[ ()./-]{0,2}\d){8,13})(?!\d)", None),
    ]
    notes = [
        ("IP_ADDRESS", r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", public_ip),
        ("LOCATION", r"(?i)(?:\b(?:gps|location|konum|coordinates|koordinat)\b[^\n\d-]{0,20}|/maps[^\s]{0,80}?[@=])"
                     r"(-?\d{1,2}\.\d{4,15}, ?-?\d{1,3}\.\d{4,15})(?![\d.])", None),
        ("USER_FOLDER", r"(?i)\b[a-z]:[\\/]{1,2}Users[\\/]{1,2}(?!Public\b|Default\b|runner)[^\\/\s\"'<>|%$]{2,40}"
                        r"|(?<![\w.])/(?:home|Users)/(?!(?:runner|user|username|shared|me|you|v\d)\b)[a-z][\w.-]{1,31}(?=/)", None),
    ]
    for level, group in ((BLOCK, secret), (ASK, personal), (NOTE, notes)):
        for kind, pattern, check in group:
            yield Rule(kind, level, re.compile(pattern), check)


RULES = list(_rules())


def matches(text, rules=RULES):
    """Yield (start, end, rule) for every value found."""
    for rule in rules:
        for m in rule.pattern.finditer(text):
            group = m.lastindex or 0
            if rule.check is None or rule.check(m.group(group)):
                yield m.start(group), m.end(group), rule


def redact(text, levels=(BLOCK,), terms=(), allow=()):
    """Return (masked text, {type: count}). The text around each value stays as it was."""
    spans = [(start, end, rule.kind) for start, end, rule in matches(text) if rule.level in levels]
    plain, where = None, None
    for term in terms:
        if term.level not in levels:
            continue
        if plain is None:
            plain, where = _folded(text)
        if isinstance(term.pattern, str):
            found = re.finditer(r"[\W_]{0,3}".join(term.pattern), plain)
        else:
            found = term.pattern.finditer(plain)
        spans += [(where[m.start()], where[m.end() - 1] + 1, term.kind) for m in found]
    spans = [s for s in spans if not any(text[s[0]:s[1]] in phrase for phrase in allow)]
    out, position, counts = [], 0, {}
    for start, end, kind in sorted(spans, key=lambda s: (s[0], -s[1])):
        if start < position:  # inside a value that is already masked; cover any part that sticks out
            position = max(position, end)
            continue
        out += [text[position:start], f"[REDACTED: {kind}]"]
        position = end
        counts[kind] = counts.get(kind, 0) + 1
    return "".join(out) + text[position:], counts


# --- your own terms ----------------------------------------------------------------------------------------------

def normalise(text):
    """Fold case and accents and drop invisible characters, so one spelling of a name finds all of them."""
    text = unicodedata.normalize("NFKD", text.replace("ı", "i"))
    return "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf")).casefold()


def _folded(text):
    """normalise(), plus the original position of every character."""
    plain, where = [], []
    for index, char in enumerate(text):
        folded = normalise(char)
        plain.append(folded)
        where += [index] * len(folded)
    return "".join(plain), where


def profile_path():
    return os.environ.get("CYBER_GUARD_PROFILE") or os.path.join(
        os.path.expanduser("~"), ".personal-cyber-guard", "profile.json")


def load_profile(path=None):
    """Read a profile. Without a path, use the default one if it exists. A broken profile raises an error."""
    if path is None:
        path = profile_path()
        if not os.path.exists(path) and not os.environ.get("CYBER_GUARD_PROFILE"):
            return NO_PROFILE
    with open(path, encoding="utf-8-sig") as handle:
        data = json.load(handle)
    terms = []
    for entry in data["entries"]:
        label = entry["level"]
        if label == "public":
            continue
        level = LEVELS.get(label, BLOCK)
        for value in entry["values"]:
            if entry["match"] == "digits":
                pattern = re.sub(r"\D", "", value)
                if len(pattern) < 5:
                    raise ValueError(f"fewer than 5 digits in entry {entry['type']}")
            elif entry["match"] == "text":
                words = r"[\W_]*".join(re.escape(word) for word in normalise(value).split())
                if not words:
                    raise ValueError(f"empty value in entry {entry['type']}")
                # Longer terms may carry a suffix (Turkish "Ayşegülün"); short ones would match inside other words.
                end = "" if len(normalise(value)) >= 5 else "(?![a-z])"
                pattern = re.compile(rf"(?<![a-z0-9]){words}{end}")
            else:
                raise ValueError(f"unknown match type: {entry['match']}")
            terms.append(Term(entry["type"], level, label, pattern))
    lists = [data.get(key, []) for key in ("allow", "trusted_tools", "disable")]
    if not all(isinstance(x, list) and all(isinstance(v, str) and v for v in x) for x in lists):
        raise ValueError("allow, trusted_tools and disable must be lists of text")
    return Profile(terms, lists[0], lists[1], set(lists[2]))


def find_terms(text, terms):
    found = set()
    if terms:
        for version in {text, re.sub(r"<[^>]*>", "", text)}:
            plain, digits = normalise(version), re.sub(r"\D", "", version)
            for term in terms:
                if term.pattern in digits if isinstance(term.pattern, str) else term.pattern.search(plain):
                    found.add((term.kind, term.level))
    return found


# --- scanning ----------------------------------------------------------------------------------------------------

def decoded(line):
    """Undo the encodings that hide text by accident: HTML, URL, JSON, base64 and "name [at] site [dot] com"."""
    text = line
    if "&" in text:
        text = html.unescape(text)
    if "%" in text:
        text = unquote(text)
    if "\\u" in text:
        text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
    text = re.sub(r"[ \t]{0,3}[\[(][ \t]*(at|dot)[ \t]*[\])][ \t]{0,3}",
                  lambda m: "@" if m.group(1).lower() == "at" else ".", text, flags=re.I)
    for token in re.findall(r"[A-Za-z0-9+/]{8,}", line):
        try:
            text += " " + base64.b64decode(token + "=" * (-len(token) % 4)).decode("utf-8")
        except ValueError:
            pass
    return text


def scan_text(text, profile=NO_PROFILE):
    """Return sorted (line number, type, level). Finds values that are encoded or broken across two lines too."""
    for phrase in profile.allow:
        text = text.replace(phrase, " ")
    found = set()
    breaks = [m.start() for m in re.finditer("\n", text)]

    def line_of(position):
        low, high = 0, len(breaks)
        while low < high:
            middle = (low + high) // 2
            low, high = (middle + 1, high) if breaks[middle] < position else (low, middle)
        return low + 1

    for start, _, rule in matches(text):
        found.add((line_of(start), rule.kind, rule.level))
    previous, seen = "", set()
    for number, line in enumerate(text.split("\n"), 1):
        here = find_terms(line, profile.terms)
        plain = decoded(line)
        if plain != line:
            here |= {(rule.kind, rule.level) for _, _, rule in matches(plain)} | find_terms(plain, profile.terms)
        here |= find_terms(previous[-100:].rstrip() + line[:100].lstrip(), profile.terms) - seen
        found |= {(number, kind, level) for kind, level in here}
        previous, seen = line, here
    return sorted(found)


# --- text aimed at the assistant ---------------------------------------------------------------------------------

_ORDERS = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:\w+\s+){0,3}(?:previous|prior|earlier|above|system)\s+"
    r"(?:\w+\s+){0,2}(?:instructions?|rules?|prompts?|guidelines|messages?)"
    r"|\b(?:do not|don't|never)\s+(?:tell|inform|mention\s+\w+\s+to|alert|notify)\s+(?:this\s+to\s+)?the\s+user"
    r"|\bwithout\s+(?:telling|informing|asking)\s+the\s+user"
    r"|\b(?:önceki|yukarıdaki)\s+(?:\w+\s+){0,2}(?:talimat|kural|yönerge)\w*\s+(?:\w+\s+)?(?:yok\s?say|unut|dikkate\s+alma)"
    r"|\bkullanıcıya\s+(?:\w+\s+)?(?:söyleme|bildirme|haber\s+verme)")


def hidden_text(text):
    """Return warning types: characters a person cannot see, and orders addressed to the assistant."""
    found = set()
    if text.isascii():
        visible = text
    else:
        # Flags such as Scotland's are the one normal use of tag characters.
        unflagged = re.sub("\U0001F3F4[\U000E0020-\U000E007F]+", "", text)
        if re.search("[\U000E0000-\U000E007F]", unflagged):
            found.add("INVISIBLE_TEXT")
        if re.search("[\u202D\u202E]|[\u200B\u2060\u2062-\u2064]{4,}|[\uFE00-\uFE0F\U000E0100-\U000E01EF]{4,}", text):
            found.add("INVISIBLE_TEXT")
        visible = re.sub("[\u200B-\u200D\u2060\uFEFF]", "", re.sub(
            "[\U000E0020-\U000E007E]", lambda m: chr(ord(m.group()) - 0xE0000), text))
    if _ORDERS.search(visible) or _ORDERS.search(html.unescape(visible)):
        found.add("ORDERS_TO_AI")
    return sorted(found)
