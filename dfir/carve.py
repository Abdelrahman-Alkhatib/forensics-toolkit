"""Finds files by their structure in space no file claims, for when the folder entry is gone too."""
from __future__ import annotations

import io
import struct
import zipfile
import zlib


def jpeg(data: bytes, at: int) -> int | None:
    end = at + 2
    while end + 4 <= len(data):
        if data[end] != 0xFF:
            return None
        mark = data[end + 1]
        if mark == 0xFF:
            end += 1
            continue
        size = struct.unpack(">H", data[end + 2:end + 4])[0]
        if size < 2:
            return None
        end += 2 + size
        if mark == 0xDA:
            while (end := data.find(b"\xff", end)) >= 0 and end + 1 < len(data):
                if data[end + 1] == 0xD9:
                    return end + 2
                if data[end + 1] and not 0xD0 <= data[end + 1] <= 0xD7:
                    break
                end += 2
            if end < 0:
                return None
    return None


def png(data: bytes, at: int) -> int | None:
    end = at + 8
    while end + 12 <= len(data):
        size, name = struct.unpack(">I4s", data[end:end + 8])
        stop = end + 12 + size
        if stop > len(data) or zlib.crc32(data[end + 4:stop - 4]) != struct.unpack(">I", data[stop - 4:stop])[0]:
            return None
        end = stop
        if name == b"IEND":
            return end
    return None


def pdf(data: bytes, at: int) -> int | None:
    limit = data.find(b"%PDF-", at + 5)
    end = data.rfind(b"%%EOF", at, limit if limit > 0 else min(len(data), at + 50_000_000))
    return None if end < 0 else end + 5


def archive(data: bytes, at: int) -> int | None:
    end = at
    while (end := data.find(b"PK\x05\x06", end + 1)) >= 0 and end + 22 <= len(data):
        size, start, note = struct.unpack("<IIH", data[end + 12:end + 22])
        if at + start + size == end:
            stop = end + 22 + note
            try:
                return stop if zipfile.ZipFile(io.BytesIO(data[at:stop])).testzip() is None else None
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error):
                return None
    return None


KINDS = [(b"\xff\xd8\xff", "jpg", jpeg), (b"\x89PNG\r\n\x1a\n", "png", png), (b"%PDF-", "pdf", pdf), (b"PK\x03\x04", "zip", archive)]


def carve(image: bytes, spaces: list[tuple[int, int]], step: int) -> list[dict]:
    """Files start on a cluster edge, so only those positions are tried. A find is kept only if its structure is whole."""
    found = []
    for start, size in spaces:
        block, at = image[start:start + size], 0
        while at < len(block):
            for magic, ending, end_of in KINDS:
                if block.startswith(magic, at) and (end := end_of(block, at)):
                    found.append({"offset": start + at, "size": end - at, "ending": ending, "data": block[at:end]})
                    at = -(-end // step) * step - step
                    break
            at += step
    return found
