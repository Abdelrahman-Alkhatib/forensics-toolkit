"""Works out what a file really is, and reads the details hidden inside it."""
from __future__ import annotations

import io
import math
import re
import struct
import zipfile
import zlib
from collections import Counter
from xml.etree import ElementTree

SIGNATURES = [(b"\xff\xd8\xff", "JPEG image", {"jpg", "jpeg"}), (b"\x89PNG\r\n\x1a\n", "PNG image", {"png"}), (b"GIF87a", "GIF image", {"gif"}), (b"GIF89a", "GIF image", {"gif"}),
              (b"%PDF-", "PDF document", {"pdf"}), (b"MZ", "Windows program", {"exe", "dll", "scr", "sys"}), (b"\x7fELF", "Linux program", {"elf", "so", "bin", ""}),
              (b"PK\x03\x04", "ZIP archive", {"zip"}), (b"Rar!\x1a\x07", "RAR archive", {"rar"}), (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", {"7z"}), (b"\x1f\x8b", "GZIP archive", {"gz", "tgz"}),
              (b"SQLite format 3\0", "SQLite database", {"db", "sqlite", "sqlite3"}), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Older Office document", {"doc", "xls", "ppt", "msi"}), (b"L\0\0\0\x01\x14\x02\0", "Windows shortcut", {"lnk"})]
OFFICE = {"word/": ("Word document", {"docx", "docm"}), "xl/": ("Excel workbook", {"xlsx", "xlsm"}), "ppt/": ("PowerPoint file", {"pptx", "pptm"})}
TEXT = {"txt", "csv", "log", "md", "json", "xml", "html", "js", "py", "ps1", "bat", "ini", "cfg", "vbs", "eml"}
MAX_UNPACK = 20 * 1024 * 1024


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    return -sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values())


def kind(data: bytes) -> tuple[str, set[str]]:
    for magic, name, endings in SIGNATURES:
        if data.startswith(magic):
            if name == "ZIP archive":
                try:
                    names = zipfile.ZipFile(io.BytesIO(data)).namelist()
                except (zipfile.BadZipFile, ValueError, NotImplementedError):
                    return "Damaged ZIP archive", endings
                for prefix, office in OFFICE.items():
                    if any(n.startswith(prefix) for n in names):
                        return office
            return name, endings
    if not data:
        return "Empty file", set()
    sample = data[:4096]
    if b"\0" not in sample and sum(b > 31 or b in (9, 10, 13) for b in sample) > len(sample) * 0.95:
        return "Text", TEXT
    return "Unknown data", set()


def details(data: bytes, name: str) -> tuple[dict, list[tuple[str, str]]]:
    """Returns readable facts and (severity, finding) pairs."""
    label, endings = kind(data)
    ending = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    facts, findings = {"Real type": label}, []
    if endings and label != "Text" and ending not in endings:
        findings.append(("high" if "program" in label else "medium", f"The name ends in .{ending or 'nothing'}, but the content is a {label}."))
    if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|js|vbs|bat)$", name, re.I):
        findings.append(("high", "The name has two endings, a common way to disguise a program."))
    for check in (jpeg, png, office, pdf, program):
        try:
            more, found = check(data, label)
        except (struct.error, IndexError, ValueError, KeyError, zipfile.BadZipFile, ElementTree.ParseError, zlib.error, NotImplementedError, RuntimeError) as error:
            more, found = {}, [("low", f"Part of the file could not be read ({type(error).__name__}).")] if check.__name__ in label.lower() else []
        facts |= more
        findings += found
    if label == "Unknown data" and len(data) > 1024 and entropy(data) > 7.8:
        findings.append(("medium", "The content looks random, which points to encryption or compression."))
    return facts, findings


def jpeg(data, label):
    if label != "JPEG image":
        return {}, []
    at = 2
    while at + 4 < len(data) and data[at] == 0xFF:
        mark, size = data[at + 1], struct.unpack(">H", data[at + 2:at + 4])[0]
        if mark == 0xDA:
            break
        if mark == 0xE1 and data[at + 4:at + 10] == b"Exif\0\0":
            return exif(data[at + 10:at + 2 + size])
        at += 2 + size
    return {}, []


SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
TAGS = {0x010F: "Camera maker", 0x0110: "Camera model", 0x0131: "Software", 0x0132: "Changed", 0x9003: "Photo taken", 0x013B: "Artist"}


def exif(block):
    order = {b"II": "<", b"MM": ">"}[block[:2]]

    def table(at) -> dict[int, object]:
        out = {}
        for n in range(min(struct.unpack(order + "H", block[at:at + 2])[0], 200)):
            tag, form, count = struct.unpack(order + "HHI", block[at + 2 + n * 12:at + 10 + n * 12])
            size = SIZES.get(form, 0) * count
            if not size or size > len(block):
                continue
            start = at + 10 + n * 12
            if size > 4:
                start = struct.unpack(order + "I", block[start:start + 4])[0]
            raw = block[start:start + size]
            if len(raw) < size:
                continue
            if form == 2:
                out[tag] = raw.split(b"\0")[0].decode("latin-1")
            elif form in (3, 4):
                values = struct.unpack(f"{order}{count}{'H' if form == 3 else 'I'}", raw)
                out[tag] = values[0] if count == 1 else values
            elif form == 5:
                parts = struct.unpack(f"{order}{count * 2}I", raw)
                out[tag] = [a / b if b else 0.0 for a, b in zip(parts[::2], parts[1::2])]
        return out

    main = table(struct.unpack(order + "I", block[4:8])[0])
    extra = table(main[0x8769]) if 0x8769 in main else {}
    facts = {name: (main | extra)[tag] for tag, name in TAGS.items() if tag in (main | extra)}
    findings = []
    if 0x8825 in main:
        gps = table(main[0x8825])
        if 2 in gps and 4 in gps:
            def degrees(parts, side):
                value = parts[0] + parts[1] / 60 + parts[2] / 3600
                return -value if side in ("S", "W") else value
            facts["Location"] = f"{degrees(gps[2], gps.get(1)):.5f}, {degrees(gps[4], gps.get(3)):.5f}"
            findings.append(("low", "The photo records where it was taken."))
    return facts, findings


def png(data, label):
    if label != "PNG image":
        return {}, []
    facts, at = {}, 8
    while at + 12 <= len(data):
        size, name = struct.unpack(">I4s", data[at:at + 8])
        body = data[at + 8:at + 8 + size]
        if name == b"IHDR":
            facts["Size in pixels"] = "{} x {}".format(*struct.unpack(">II", body[:8]))
        elif name == b"tEXt":
            key, _, value = body.partition(b"\0")
            facts[key.decode("latin-1")] = value.decode("latin-1")[:300]
        at += 12 + size
        if name == b"IEND":
            break
    findings = [("medium", f"{len(data) - at} extra bytes follow the end of the picture.")] if at < len(data) else []
    return facts, findings


def office(data, label):
    if label not in ("Word document", "Excel workbook", "PowerPoint file"):
        return {}, []
    box, facts, findings = zipfile.ZipFile(io.BytesIO(data)), {}, []
    if sum(i.file_size for i in box.infolist()) > MAX_UNPACK * 10:
        return facts, [("medium", "The document would unpack to an unusual size, so it was not opened.")]
    if "docProps/core.xml" in box.namelist() and box.getinfo("docProps/core.xml").file_size < MAX_UNPACK:
        text = box.read("docProps/core.xml")
        if b"<!DOCTYPE" not in text:
            names = {"creator": "Author", "lastModifiedBy": "Last changed by", "created": "Created", "modified": "Changed", "title": "Title"}
            for node in ElementTree.fromstring(text):
                if (tag := node.tag.split("}")[-1]) in names and node.text:
                    facts[names[tag]] = node.text
    if any(n.lower().endswith("vbaproject.bin") for n in box.namelist()):
        findings.append(("high", "The document contains macros, which are programs that can run when it opens."))
    return facts, findings


def pdf(data, label):
    if label != "PDF document":
        return {}, []
    facts, findings = {}, []
    for key, name in ((b"Author", "Author"), (b"Creator", "Made with"), (b"CreationDate", "Created")):
        if m := re.search(rb"/" + key + rb"\s*\(((?:[^()\\]|\\.){0,200})\)", data):
            facts[name] = m[1].decode("latin-1")
    if re.search(rb"/(JavaScript|JS)\b", data):
        findings.append(("high", "The PDF contains JavaScript."))
    if re.search(rb"/(OpenAction|AA)\b", data) and re.search(rb"/Launch\b", data):
        findings.append(("high", "The PDF tries to start a program when it opens."))
    return facts, findings


def program(data, label):
    if label != "Windows program":
        return {}, []
    at = struct.unpack("<I", data[60:64])[0]
    if data[at:at + 4] != b"PE\0\0":
        return {}, [("low", "The program header is incomplete.")]
    machine, sections, stamp = struct.unpack("<HHI", data[at + 4:at + 12])
    optional = struct.unpack("<H", data[at + 20:at + 22])[0]
    facts = {"Processor": {0x14C: "32-bit x86", 0x8664: "64-bit x86", 0xAA64: "64-bit ARM"}.get(machine, hex(machine)), "Compile time in header": stamp}
    findings, listed = [], []
    for n in range(min(sections, 96)):
        row = data[at + 24 + optional + n * 40:at + 64 + optional + n * 40]
        size, start = struct.unpack("<II", row[16:24])
        level, name = entropy(data[start:start + size]), row[:8].rstrip(b"\0").decode("latin-1")
        listed.append(f"{name} {level:.1f}")
        if level > 7.2 and size > 512:
            findings.append(("medium", f"Section {name} looks packed or encrypted."))
    return facts | {"Sections and randomness": ", ".join(listed)}, findings


def strings(data: bytes, shortest: int = 6, limit: int = 4000) -> list[str]:
    plain = [m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{%d,}" % shortest, data)[:limit]]
    wide = [m.decode("utf-16-le") for m in re.findall(rb"(?:[\x20-\x7e]\0){%d,}" % shortest, data)[:limit]]
    return plain + wide


PATTERNS = {"Web address": re.compile(r"https?://[^\s\"'<>)]{4,200}"), "Email address": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "IP address": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
            "Registry key": re.compile(r"\b(?:HKLM|HKCU|HKEY_[A-Z_]+)\\[^\s\"]{3,200}"), "Encoded command": re.compile(r"powershell[^\n]{0,80}-e(?:nc|ncodedcommand)\s+\S{12,}", re.I)}


def indicators(data: bytes) -> dict[str, list[str]]:
    text = "\n".join(strings(data))
    found = {name: sorted(set(p.findall(text)))[:40] for name, p in PATTERNS.items()}
    return {k: v for k, v in found.items() if v}
