"""Turn files into text that can be scanned. Standard library only."""
import io
import os
import re
import struct
import zipfile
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

    complete is False when the file also holds pictures or other parts that were not read."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            parts = archive.infolist()
            names = {part.filename for part in parts}
            if not names & {"[Content_Types].xml", "META-INF/manifest.xml"}:
                return None
            if sum(part.file_size for part in parts) > MAX_UNPACKED:
                return None
            text, complete = [], True
            for part in parts:
                if part.filename.endswith((".xml", ".rels")):
                    xml = archive.read(part).decode("utf-8", "replace")
                    # A paragraph, cell or field ends a line; formatting inside a word does not.
                    xml = re.sub(r"</(?:w:p|a:p|text:p|text:h|si|c|row|[\w]+:\w+)>|<(?:w:br|w:tab)\b[^>]*>",
                                 lambda m: "" if m.group() in ("</w:t>", "</w:r>", "</a:t>", "</a:r>", "</w:rPr>",
                                                              "</a:rPr>", "</text:span>") else "\n", xml)
                    text.append(unescape(re.sub(r"<[^>]*>", "", xml)))
                elif not part.is_dir() and part.filename != "mimetype":
                    complete = False
            return "\n".join(text), complete
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
        return None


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
        return (office[0], [], office[1]) if office else (None, [], False)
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
