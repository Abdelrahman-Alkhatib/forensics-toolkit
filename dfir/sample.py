"""Writes a small FAT16 disk image that holds a fictional case.

Every person, file and address is invented. The "program" inside is a header with no code and cannot run.
"""
from __future__ import annotations

import io
import random
import struct
import zipfile
import zlib
from datetime import datetime
from pathlib import Path

from .picture import JPEG

SECTOR, PER, RESERVED, FATS, ROOTS, TOTAL, FAT_SIZE = 512, 4, 4, 2, 512, 24576, 32
CLUSTER = SECTOR * PER


def stamp(text: str) -> tuple[int, int]:
    d = datetime.fromisoformat(text)
    return (d.year - 1980) << 9 | d.month << 5 | d.day, d.hour << 11 | d.minute << 5 | d.second // 2


class Disk:
    def __init__(self, label="CLINIC USB"):
        self.fat = [0xFFF8, 0xFFFF] + [0] * 6200
        self.space: dict[int, bytes] = {}
        self.next = 2
        self.label = label
        self.root = Folder(self, 0)

    def store(self, data: bytes, slack: bytes = b"") -> int:
        if not data:
            return 0
        first, count = self.next, -(-len(data) // CLUSTER)
        for n in range(count):
            part = data[n * CLUSTER:(n + 1) * CLUSTER]
            self.space[first + n] = (part + slack + bytes(CLUSTER))[:CLUSTER]
            self.fat[first + n] = first + n + 1 if n < count - 1 else 0xFFFF
        self.next += count
        return first

    def release(self, first: int, count: int):
        for c in range(first, first + count):
            self.fat[c] = 0

    def build(self) -> bytes:
        self.root.close()
        boot = b"\xeb\x3c\x90MSDOS5.0" + struct.pack("<HBHBHHBHHHII", SECTOR, PER, RESERVED, FATS, ROOTS, TOTAL, 0xF8, FAT_SIZE, 63, 255, 0, 0)
        boot += struct.pack("<BBBI", 0x80, 0, 0x29, 0x2612A7C4) + self.label.ljust(11).encode() + b"FAT16   "
        head = boot.ljust(510, b"\0") + b"\x55\xaa" + bytes(SECTOR * (RESERVED - 1))
        table = struct.pack(f"<{len(self.fat)}H", *self.fat)[:FAT_SIZE * SECTOR].ljust(FAT_SIZE * SECTOR, b"\0")
        label = struct.pack("<11sB10sHHHI", self.label.ljust(11).encode(), 0x08, bytes(10), *reversed(stamp("2026-11-02 09:00")), 0, 0)
        root = (label + self.root.data).ljust(ROOTS * 32, b"\0")
        body = bytearray(TOTAL * SECTOR - len(head) - FATS * len(table) - len(root))
        for c, data in self.space.items():
            body[(c - 2) * CLUSTER:(c - 1) * CLUSTER] = data
        return head + table * FATS + root + bytes(body)


class Folder:
    def __init__(self, disk: Disk, parent: int, name="", when="2026-11-02 09:00"):
        self.disk, self.parent, self.when, self.used = disk, parent, when, 0
        self.data = b""
        self.cluster = 0
        if name:
            self.cluster = disk.store(bytes(CLUSTER))
            self.data = self.row(b".          ", 0x10, self.cluster, 0, when) + self.row(b"..         ", 0x10, parent, 0, when)

    @staticmethod
    def row(short: bytes, kind: int, cluster: int, size: int, changed: str, made: str | None = None) -> bytes:
        (cd, ct), (md, mt) = stamp(made or changed), stamp(changed)
        return struct.pack("<11sBBBHHHHHHHI", short, kind, 0, 0, ct, cd, md, 0, mt, md, cluster, size)

    def names(self, name: str) -> tuple[bytes, bytes]:
        """A short name plus the long name rows that Windows adds before it."""
        self.used += 1
        stem, _, tail = name.rpartition(".") if "." in name[1:] else (name, "", "")
        short = ("".join(c for c in stem.upper() if c.isalnum())[:6] + f"~{self.used}")[:8].ljust(8).encode() + tail.upper()[:3].ljust(3).encode()
        total = 0
        for b in short:
            total = ((total & 1) << 7 | total >> 1) + b & 0xFF
        text = name.encode("utf-16-le")
        if len(text) % 26:
            text += b"\0\0"
        text += b"\xff" * (-len(text) % 26)
        rows, count = [], len(text) // 26
        for n in range(count):
            p = text[n * 26:n * 26 + 26]
            rows.insert(0, bytes([n + 1 | (0x40 if n == count - 1 else 0)]) + p[:10] + b"\x0f\0" + bytes([total]) + p[10:22] + b"\0\0" + p[22:])
        return short, b"".join(rows)

    def add(self, name: str, data: bytes, changed: str, made: str | None = None, hidden=False, slack=b"", deleted=False) -> int:
        first = self.disk.store(data, slack)
        short, rows = self.names(name)
        rows += self.row(short, 0x20 | (2 if hidden else 0), first, len(data), changed, made)
        if deleted:
            rows = b"".join(b"\xe5" + rows[i + 1:i + 32] for i in range(0, len(rows), 32))
            self.disk.release(first, -(-len(data) // CLUSTER))
        self.data += rows
        return first

    def folder(self, name: str, when: str) -> "Folder":
        child = Folder(self.disk, self.cluster, name, when)
        short, rows = self.names(name)
        self.data += rows + self.row(short, 0x10, child.cluster, 0, when)
        self.children = [*getattr(self, "children", []), child]
        return child

    def close(self):
        for child in getattr(self, "children", []):
            child.close()
        if self.cluster:
            if len(self.data) > CLUSTER:
                raise ValueError("This folder needs more than one cluster.")
            self.disk.space[self.cluster] = self.data.ljust(CLUSTER, b"\0")


def zipped(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, (2026, 11, 18, 21, 40, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return out.getvalue()


def document(author: str, changed_by: str, text: str, made: str, changed: str, macros=False) -> bytes:
    core = f'<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"><dc:creator>{author}</dc:creator><cp:lastModifiedBy>{changed_by}</cp:lastModifiedBy><dcterms:created>{made}</dcterms:created><dcterms:modified>{changed}</dcterms:modified></cp:coreProperties>'
    files = {"[Content_Types].xml": b"<Types/>", "docProps/core.xml": core.encode(), "word/document.xml": f"<w:document>{text}</w:document>".encode()}
    if macros:
        files["word/vbaProject.bin"] = b"Inert placeholder. This is not a macro and cannot run."
    return zipped(files)


def exif(jpeg: bytes) -> bytes:
    """Adds a camera name, a time and an invented position in open sea."""
    def ascii_(text):
        return text.encode() + b"\0"
    base, extra = 8, b""
    texts = [(0x010F, ascii_("Example Camera Co")), (0x0110, ascii_("EC-100")), (0x0132, ascii_("2026:11:14 17:22:05"))]
    size = 2 + 12 * 5 + 4
    rows = b""
    for tag, value in texts:
        rows += struct.pack("<HHII", tag, 2, len(value), base + size + len(extra)) if len(value) > 4 else struct.pack("<HHI", tag, 2, len(value)) + value.ljust(4, b"\0")
        extra += value
    sub = base + size + len(extra)
    taken = ascii_("2026:11:14 17:22:05")
    extra += struct.pack("<HHHIII", 1, 0x9003, 2, len(taken), sub + 18, 0) + taken
    gps = base + size + len(extra)
    values = gps + 2 + 12 * 4 + 4
    extra += struct.pack("<H", 4) + struct.pack("<HHI", 1, 2, 2) + b"N\0\0\0" + struct.pack("<HHII", 2, 5, 3, values) + struct.pack("<HHI", 3, 2, 2) + b"E\0\0\0" + struct.pack("<HHII", 4, 5, 3, values + 24) + struct.pack("<I", 0)
    extra += struct.pack("<12I", 25, 1, 0, 1, 1200, 100, 52, 1, 30, 1, 0, 1)
    rows += struct.pack("<HHII", 0x8769, 4, 1, sub) + struct.pack("<HHII", 0x8825, 4, 1, gps)
    block = b"Exif\0\0II*\0" + struct.pack("<I", 8) + struct.pack("<H", 5) + rows + struct.pack("<I", 0) + extra
    return jpeg[:2] + b"\xff\xe1" + struct.pack(">H", len(block) + 2) + block + jpeg[2:]


def png(width=96, height=64) -> bytes:
    def chunk(name, body):
        return struct.pack(">I", len(body)) + name + body + struct.pack(">I", zlib.crc32(name + body))
    rows = b"".join(b"\0" + bytes(v for x in range(width) for v in ((x * 2) & 255, (y * 3) & 255, 150)) for y in range(height))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + chunk(b"tEXt", b"Comment\0Screen of the records system") + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def program(r) -> bytes:
    """A Windows program header around random bytes. It has no entry point and no code."""
    text = b"http://203.0.113.80/update powershell -nop -enc SQBuAGUAcgB0AFMAYQBtAHAAbABl HKCU\\Software\\Example\\Run"
    head = b"MZ" + bytes(58) + struct.pack("<I", 128) + bytes(64) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 2, 1794900000, 0, 0, 0, 0x22)
    for n, name in enumerate((b".text", b".packed")):
        head += name.ljust(8, b"\0") + struct.pack("<IIII", 4096, 4096 * (n + 1), 4096, 1024 + n * 4096) + bytes(16)
    return head.ljust(1024, b"\0") + (text + b"\0") * 30 + bytes(4096 - 30 * (len(text) + 1)) + r.randbytes(4096)


def patients(r, rows=140) -> bytes:
    return ("record,name,department,balance\n" + "".join(f"P-{1000 + n},Fictional Person {n},{r.choice(['Dental', 'Eyes', 'General'])},{r.randint(0, 900)}\n" for n in range(rows))).encode()


# Hashes of files an investigator already knows about.
def known(files: dict[str, bytes]) -> dict[str, str]:
    import hashlib
    return {hashlib.sha256(d).hexdigest(): n for n, d in files.items()}


def build() -> tuple[bytes, dict[str, bytes], dict[str, str]]:
    """Returns the image, what each file should contain, and a list of known bad hashes."""
    r, d, truth = random.Random(26), Disk(), {}
    root = d.root
    records, bad = patients(r), program(r)

    def put(folder, path, name, data, *args, **more):
        truth[path + "/" + name] = data
        return folder.add(name, data, *args, **more)

    reports = root.folder("Reports", "2026-11-02 09:12")
    photos = root.folder("Photos", "2026-11-14 17:30")
    put(reports, "/Reports", "Staff rota November.docx", document("Office Manager", "Office Manager", "Rota", "2026-11-02T08:50:00Z", "2026-11-02T09:10:00Z"), "2026-11-02 09:12")
    put(reports, "/Reports", "Meeting notes.txt", b"Monday meeting. Check the printer. Order new badges.\n", "2026-11-09 10:05", slack=b" earlier draft: copy the export before Friday, use the holiday name ")
    put(reports, "/Reports", "Budget request.docm", document("m.reed", "m.reed", "Enable content to view", "2026-11-17T18:02:00Z", "2026-11-17T18:40:00Z", macros=True), "2026-11-17 18:41")
    put(photos, "/Photos", "IMG_0412.JPG", exif(JPEG), "2026-11-14 17:22")
    put(photos, "/Photos", "holiday.jpg", zipped({"export/patients.csv": records, "export/readme.txt": b"second half on Friday"}), "2026-11-18 21:41", made="2026-11-18 21:41")
    put(root, "", "patients_export.csv", records, "2026-11-18 21:36", deleted=True)
    put(root, "", "Invoice 2211.pdf.exe", bad, "2026-11-17 18:39")
    put(root, "", "vault.dat", r.randbytes(9000), "2026-11-18 21:55", hidden=True)
    first = put(root, "", "transfer plan.txt", ("Step list for the transfer. " * 200).encode(), "2026-11-18 21:20", deleted=True)
    # A later file landed on the first cluster of the deleted plan, so only its tail survives.
    keep, d.next = d.next, first
    put(root, "", "shopping.txt", b"milk, bread, batteries\n", "2026-11-19 08:03")
    d.next = keep
    # This picture has no folder entry left at all. Only its content remains in free space.
    picture = png()
    start = d.store(picture)
    d.release(start, -(-len(picture) // CLUSTER))
    truth["(carved) picture"] = picture
    report = b"%PDF-1.4\n1 0 obj<</Author(Records Office)/Creator(Example Writer)>>endobj\ntrailer<</Info 1 0 R>>\n%%EOF"
    put(reports, "/Reports", "Opening hours.pdf", report, "2026-11-04 11:30")
    return d.build(), truth, known({"Training sample: disguised program": bad})


def write(folder: Path) -> Path:
    import json
    image, _, hashes = build()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "clinic-usb.img").write_bytes(image)
    (folder / "known_bad.json").write_text(json.dumps(hashes, indent=1), encoding="utf-8")
    return folder / "clinic-usb.img"
