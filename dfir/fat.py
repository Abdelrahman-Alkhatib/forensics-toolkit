"""Reads FAT12, FAT16 and FAT32 file systems, including files that were deleted.

Deleting a file on FAT replaces the first letter of its name and releases its clusters. The size, the times and the
first cluster stay in the folder until something overwrites them, and that is what recovery works from.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime

SECTOR = 512
KINDS = {0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E}


class ImageError(ValueError):
    pass


@dataclass
class Entry:
    path: str
    size: int
    cluster: int
    folder: bool
    deleted: bool
    created: float | None
    modified: float | None
    accessed: float | None
    clusters: list[int] = field(default_factory=list)
    state: str = "present"
    hidden: bool = False


def partitions(image: bytes) -> list[int]:
    """Byte offsets of FAT volumes. An image can hold a partition table or start directly with a volume."""
    if len(image) < SECTOR or image[510:512] != b"\x55\xaa":
        raise ImageError("The image has no valid boot sector.")
    if image[0] in (0xEB, 0xE9) and image[11:13] in (b"\x00\x02", b"\x00\x04", b"\x00\x08", b"\x00\x10"):
        return [0]
    found = []
    for n in range(4):
        row = image[446 + n * 16:462 + n * 16]
        if row[4] in KINDS:
            found.append(struct.unpack("<I", row[8:12])[0] * SECTOR)
    if not found:
        raise ImageError("No FAT volume was found. Other file systems are not supported.")
    return found


def when(date: int, time: int = 0, tenths: int = 0) -> float | None:
    """FAT stores local time without saying which zone, so the values are kept as written."""
    try:
        moment = datetime(1980 + (date >> 9), (date >> 5) & 15, date & 31, time >> 11, (time >> 5) & 63, min(59, (time & 31) * 2 + tenths // 100))
    except ValueError:
        return None
    return (moment - datetime(1970, 1, 1)).total_seconds()


class Volume:
    def __init__(self, image: bytes, offset: int = 0):
        self.image, self.offset = image, offset
        boot = image[offset:offset + SECTOR]
        try:
            (self.sector, self.per_cluster, reserved, fats, roots, small, _, fat16) = struct.unpack("<HBHBHHBH", boot[11:24])
            large, fat32 = struct.unpack("<II", boot[32:40])
        except struct.error as error:
            raise ImageError("The boot sector is cut off.") from error
        if self.sector not in (512, 1024, 2048, 4096) or not self.per_cluster or not fats or not (fat16 or fat32):
            raise ImageError("The boot sector does not describe a FAT volume.")
        fat_size, total = fat16 or fat32, small or large
        root_sectors = (roots * 32 + self.sector - 1) // self.sector
        self.fat_at = offset + reserved * self.sector
        self.root_at = self.fat_at + fats * fat_size * self.sector
        self.data_at = self.root_at + root_sectors * self.sector
        self.cluster_size = self.per_cluster * self.sector
        self.count = (total - reserved - fats * fat_size - root_sectors) // self.per_cluster
        self.bits = 12 if self.count < 4085 else 16 if self.count < 65525 else 32
        self.root_size = roots * 32
        self.root_cluster = struct.unpack("<I", boot[44:48])[0] if self.bits == 32 else 0
        self.serial = struct.unpack("<I", boot[67:71] if self.bits == 32 else boot[39:43])[0]
        fat = image[self.fat_at:self.fat_at + fat_size * self.sector]
        self.table = self.read_table(fat)

    def read_table(self, fat: bytes) -> list[int]:
        size = min(self.count + 2, len(fat) * 8 // self.bits)
        if self.bits == 16:
            return list(struct.unpack(f"<{size}H", fat[:size * 2]))
        if self.bits == 32:
            return [x & 0x0FFFFFFF for x in struct.unpack(f"<{size}I", fat[:size * 4])]
        out = []
        for n in range(size):
            pair = int.from_bytes(fat[n * 3 // 2:n * 3 // 2 + 2], "little")
            out.append(pair >> 4 if n % 2 else pair & 0xFFF)
        return out

    def valid(self, cluster: int) -> bool:
        return 2 <= cluster < len(self.table)

    def chain(self, first: int) -> list[int]:
        found, seen, end = [], set(), {12: 0xFF7, 16: 0xFFF7, 32: 0x0FFFFFF7}[self.bits]
        while self.valid(first) and first not in seen:
            seen.add(first)
            found.append(first)
            first = self.table[first]
            if first >= end or first == 0:
                break
        return found

    def cluster_at(self, cluster: int) -> int:
        return self.data_at + (cluster - 2) * self.cluster_size

    def read(self, clusters: list[int], size: int | None = None) -> bytes:
        data = b"".join(self.image[self.cluster_at(c):self.cluster_at(c) + self.cluster_size] for c in clusters)
        return data if size is None else data[:size]

    def content(self, entry: Entry) -> bytes:
        return self.read(entry.clusters, entry.size)

    def walk(self) -> list[Entry]:
        root = self.read(self.chain(self.root_cluster)) if self.bits == 32 else self.image[self.root_at:self.root_at + self.root_size]
        found: list[Entry] = []
        self.folder(root, "", found, {self.root_cluster}, False)
        in_use: dict[int, str] = {}
        for e in found:
            if not e.deleted:
                in_use.update(dict.fromkeys(e.clusters, e.path))
        for e in found:
            if e.deleted and not e.folder:
                self.judge(e, in_use)
        return found

    def judge(self, e: Entry, in_use: dict[int, str]):
        """How much of a deleted file can be trusted. Its chain is gone, so its clusters are assumed to follow each other."""
        taken = [c for c in e.clusters if c in in_use or self.table[c] != 0]
        if not e.size:
            e.state = "deleted, empty"
        elif not e.clusters or len(e.clusters) * self.cluster_size < e.size:
            e.state = "deleted, lost"
        elif not taken:
            e.state = "deleted, recoverable"
        else:
            e.state = "deleted, lost" if len(taken) == len(e.clusters) else "deleted, partly overwritten"

    def folder(self, data: bytes, path: str, found: list[Entry], seen: set[int], in_deleted: bool):
        long: list[bytes] = []
        for at in range(0, len(data) - 31, 32):
            row = data[at:at + 32]
            if row[0] == 0:
                break
            if row[11] == 0x0F:
                part = row[1:11] + row[14:26] + row[28:32]
                if row[0] & 0x40 and row[0] != 0xE5:
                    long = []
                long.insert(0, part)
                continue
            deleted = row[0] == 0xE5
            names, long = long, []
            if row[11] & 0x08 or row[:2] == b". " or row[:2] == b"..":
                continue
            name = self.long_name(names) or self.short_name(row, deleted)
            tenths, made_t, made_d, read_d, high, mod_t, mod_d, low, size = struct.unpack("<BHHHHHHHI", row[13:32])
            first = (high << 16 | low) if self.bits == 32 else low
            is_folder = bool(row[11] & 0x10)
            gone = deleted or in_deleted
            if gone and not is_folder:
                need = -(-size // self.cluster_size)
                clusters = [c for c in range(first, first + need) if self.valid(c)] if self.valid(first) else []
            else:
                clusters = [first] if gone and self.valid(first) else self.chain(first)
            entry = Entry(f"{path}/{name}", size, first, is_folder, gone, when(made_d, made_t, tenths), when(mod_d, mod_t), when(read_d), clusters, "deleted" if gone else "present", bool(row[11] & 0x02))
            found.append(entry)
            if is_folder and first not in seen and clusters:
                seen.add(first)
                inside = self.read(clusters)
                if not gone or inside[:2] == b". ":
                    self.folder(inside, entry.path, found, seen, gone)

    @staticmethod
    def long_name(parts: list[bytes]) -> str:
        text = b"".join(parts).decode("utf-16-le", "replace")
        return text.split("\0")[0].replace("\uffff", "") if parts else ""

    @staticmethod
    def short_name(row: bytes, deleted: bool) -> str:
        stem, tail = row[:8].decode("cp437").rstrip(), row[8:11].decode("cp437").rstrip()
        if deleted:
            stem = "_" + stem[1:]
        stem, tail = stem.lower() if row[12] & 0x08 else stem, tail.lower() if row[12] & 0x10 else tail
        return stem + ("." + tail if tail else "")

    def free_space(self) -> list[tuple[int, int]]:
        """Runs of clusters that no present file uses, as (byte offset, length)."""
        runs: list[list[int]] = []
        for c in range(2, min(len(self.table), self.count + 2)):
            if self.table[c] == 0:
                if runs and runs[-1][0] + runs[-1][1] == c:
                    runs[-1][1] += 1
                else:
                    runs.append([c, 1])
        return [(self.cluster_at(c), n * self.cluster_size) for c, n in runs]

    def slack(self, e: Entry) -> bytes:
        """What is left between the end of a file and the end of its last cluster."""
        if e.deleted or e.folder or not e.clusters or not e.size % self.cluster_size:
            return b""
        return self.read(e.clusters[-1:])[e.size % self.cluster_size:]
