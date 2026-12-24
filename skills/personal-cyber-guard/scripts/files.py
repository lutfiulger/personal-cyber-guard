"""Turn files into text that can be scanned. Standard library only."""
import io
import os
import re
import struct
import zipfile
import zlib
from html import unescape

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
MAX_BYTES = 10_000_000
MAX_UNPACKED = 50_000_000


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


def office_text(data):
    """Text, comments and author fields of Word, Excel, PowerPoint and OpenDocument files, or None.

    Returns (text, complete, warnings). complete is False when pictures or other parts were not read."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            parts = archive.infolist()
            names = {part.filename for part in parts}
            if not names & {"[Content_Types].xml", "META-INF/manifest.xml"}:
                return None
            if sum(part.file_size for part in parts) > MAX_UNPACKED:
                return None
            text, complete, warnings = [], True, set()
            for part in parts:
                if part.filename.endswith((".xml", ".rels")):
                    xml = archive.read(part).decode("utf-8", "replace")
                    # What the author thinks is gone or private, but every recipient can open.
                    if re.search(r"<w:(?:del|moveFrom) |<text:tracked-changes\b", xml):
                        warnings.add("TRACKED_CHANGES")
                    if re.search(r"<(?:w:comment|p:cm|comment|threadedComment|office:annotation) ", xml):
                        warnings.add("COMMENTS")
                    if re.search(r'<sheet [^>]*\bstate="(?:veryH|h)idden"|<w:vanish/>', xml):
                        warnings.add("HIDDEN_CONTENT")
                    # A paragraph, cell or field ends a line; formatting inside a word does not.
                    xml = re.sub(r"</(?:w:p|a:p|text:p|text:h|si|c|row|[\w]+:\w+)>|<(?:w:br|w:tab)\b[^>]*>",
                                 lambda m: "" if m.group() in ("</w:t>", "</w:r>", "</a:t>", "</a:r>", "</w:rPr>",
                                                              "</a:rPr>", "</text:span>") else "\n", xml)
                    text.append(unescape(re.sub(r"<[^>]*>", "", xml)))
                elif not part.is_dir() and part.filename != "mimetype":
                    complete = False
            return "\n".join(text), complete, sorted(warnings)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
        return None


def pdf_text(data):
    """What can be read from a PDF without a PDF library, and warnings. Never the whole content."""
    pieces, left, start = [], MAX_UNPACKED, 0
    while left > 0:
        match = re.compile(rb"stream\r?\n").search(data, start)
        end = data.find(b"endstream", match.end()) if match else -1
        if end < 0:
            break
        raw, start = data[match.end():end], end + 9
        try:
            raw = zlib.decompressobj().decompress(raw, left)
        except zlib.error:
            pass
        left -= len(raw)
        if b"BT" in raw and (b"Tj" in raw or b"TJ" in raw):
            # Strings, large gaps between letters, and moves to another place on the page.
            for item in re.finditer(rb"\(((?:\\.|[^\\()])*)\)|(?<=[)\]\s])(-\d{3,})(?=[\s(.\]])|\b(ET|T[dDm*])(?=\s)",
                                    raw, re.S):
                pieces.append(item.group(1) if item.group(1) is not None else b"\n" if item.group(3) == b"ET" else b" ")
            pieces.append(b"\n")
    for value in re.findall(rb"/(?:Author|Title|Subject|Keywords|Contents|URI|V)\s*\(((?:\\.|[^\\()])*)\)", data, re.S):
        if value.startswith(b"\xfe\xff"):
            value = value.decode("utf-16", "replace").encode("utf-8")
        pieces += [b"\n", value]
    text = re.sub(rb"\\([()\\])", rb"\1", b"".join(pieces)).decode("utf-8", "replace")
    # A PDF made for the web has two end marks from the start. Any further one means an older version is kept inside.
    versions = data.count(b"%%EOF") - (b"/Linearized" in data[:2048])
    return text, ["OLDER_VERSION_INSIDE"] if versions > 1 else []


def photo_location(data):
    """True if a JPEG says where it was taken."""
    start = data.find(b"Exif\0\0", 0, 200_000) if data.startswith(b"\xff\xd8") else -1
    if start < 0:
        return False
    tiff = data[start + 6:]
    try:
        order = {b"II": "<", b"MM": ">"}[tiff[:2]]
        table, = struct.unpack_from(order + "I", tiff, 4)
        count, = struct.unpack_from(order + "H", tiff, table)
        return any(struct.unpack_from(order + "H", tiff, table + 2 + 12 * i)[0] == 0x8825 for i in range(count))
    except (KeyError, struct.error):
        return False


def read(path):
    """Return (text or None, warnings, complete)."""
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None, [], False
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None, [], False
    if data.startswith(b"PK"):
        office = office_text(data)
        return (office[0], office[2], office[1]) if office else (None, [], False)
    if b"%PDF-" in data[:1024]:
        text, warnings = pdf_text(data)
        return text, warnings, False
    text = decode(data)
    return text, ["PHOTO_LOCATION"] if text is None and photo_location(data) else [], text is not None


def walk(path):
    """Yield (full path, name to check, skipped). Folders above the given path are not part of what is shared."""
    if not os.path.isdir(path):
        yield path, os.path.basename(path), False
        return
    for folder, dirs, names in os.walk(path):
        for skipped in sorted(SKIP_DIRS & set(dirs)):
            yield os.path.join(folder, skipped), skipped, True
        dirs[:] = sorted(set(dirs) - SKIP_DIRS)
        for name in sorted(names):
            full = os.path.join(folder, name)
            yield full, os.path.relpath(full, path), False
