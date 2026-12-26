"""Examines one disk image and keeps everything found in it together."""
from __future__ import annotations

import hashlib
import io
import zipfile
from collections import defaultdict
from pathlib import Path

from . import carve, fat, identify
from .custody import Custody

LEVELS = ["high", "medium", "low"]
MEMBER_LIMIT = 50 * 1024 * 1024


def hashes(data: bytes) -> dict[str, str]:
    return {n: hashlib.new(n, data).hexdigest() for n in ("md5", "sha1", "sha256")}


class Case:
    def __init__(self, path: Path, known: dict[str, str] | None = None, log: Path | None = None):
        self.path, self.known, self.custody = path, known or {}, Custody(log)
        self.items: list[dict] = []
        self.content: dict[int, bytes] = {}
        image = path.read_bytes()
        self.before = hashlib.sha256(image).hexdigest()
        self.size = len(image)
        self.custody.add("Image opened", f"{path.name}, {self.size} bytes, SHA-256 {self.before}")
        self.volumes = [fat.Volume(image, at) for at in fat.partitions(image)]
        for number, volume in enumerate(self.volumes):
            self.examine(image, volume, number)
        self.link()
        self.after = hashlib.sha256(path.read_bytes()).hexdigest()
        self.custody.add("Examination finished", f"{len(self.items)} items listed. The image hash is {'unchanged' if self.before == self.after else 'DIFFERENT'}.")

    def examine(self, image: bytes, volume: fat.Volume, number: int):
        spaces = volume.free_space()
        for e in volume.walk():
            if not e.folder:
                self.add(e.path, volume.content(e), e.state, e.hidden, volume.slack(e), created=e.created, modified=e.modified, accessed=e.accessed, claimed=e.size)
        recovered = {x["sha256"] for x in self.items if x["state"] == "deleted, recoverable"}
        for found in carve.carve(image, spaces, volume.cluster_size):
            if hashlib.sha256(found["data"]).hexdigest() not in recovered:
                self.add(f"/(free space)/{found['offset']:08x}.{found['ending']}", found["data"], "carved", False, b"", claimed=found["size"])

    def add(self, path, data, state, hidden, slack, created=None, modified=None, accessed=None, claimed=0):
        facts, findings = identify.details(data, path.rsplit("/", 1)[-1])
        item = {"id": len(self.items) + 1, "path": path, "size": claimed, "state": state, "hidden": hidden, "created": created, "modified": modified, "accessed": accessed,
                "type": facts.pop("Real type"), "facts": facts, "findings": [], "entropy": round(identify.entropy(data), 2), **hashes(data)}
        if state == "deleted, partly overwritten":
            # The bytes are a mixture of two files, so a judgement about their type would be about neither.
            findings, item["type"], item["facts"] = [("medium", "Part of this deleted file was replaced by a newer one. Only some of the text is original.")], "Mixed content", {}
        elif state == "deleted, recoverable":
            findings.append(("medium", "This file was deleted, and its space has not been used again."))
        elif state == "deleted, lost":
            findings = [("low", "This file was deleted and its content is gone.")]
        elif state == "carved":
            findings.append(("medium", "This file has no name or folder entry left. It was found by its structure in free space."))
        if item["sha256"] in self.known:
            findings.append(("high", f"The hash is on the list of known files: {self.known[item['sha256']]}."))
        if hidden:
            findings.append(("low", "The file is marked hidden."))
        text = slack.strip(b"\0")
        if len(text) > 8:
            item["slack"] = "\n".join(identify.strings(text))[:2000]
            if item["slack"]:
                findings.append(("medium", "Text from an earlier file is left in the unused end of the last cluster."))
        if created and modified and created > modified + 2:
            findings.append(("low", "It was created here after it was last changed, so it was copied from somewhere else."))
        item["indicators"] = identify.indicators(data)
        item["members"] = self.unpack(data) if item["type"] == "ZIP archive" else []
        item["findings"] = [{"level": level, "text": t} for level, t in sorted(findings, key=lambda f: LEVELS.index(f[0]))]
        self.items.append(item)
        self.content[item["id"]] = data

    @staticmethod
    def unpack(data: bytes) -> list[dict]:
        out, box = [], zipfile.ZipFile(io.BytesIO(data))
        for info in box.infolist()[:500]:
            row = {"name": info.filename, "size": info.file_size, "locked": bool(info.flag_bits & 1)}
            if not row["locked"] and info.file_size <= MEMBER_LIMIT:
                with box.open(info) as source:
                    row["sha256"] = hashlib.sha256(source.read(MEMBER_LIMIT)).hexdigest()
            out.append(row)
        return out

    def link(self):
        """The same content in two places is often the most useful thing in a case."""
        where = defaultdict(list)
        for item in self.items:
            if item["size"]:
                where[item["sha256"]].append((item, None))
            for m in item["members"]:
                if m.get("sha256") and m["size"]:
                    where[m["sha256"]].append((item, m["name"]))
        for places in where.values():
            for item, inner in places:
                for other, other_inner in places:
                    if other is not item:
                        text = f"{'Its member ' + inner if inner else 'It'} has exactly the same content as {other['path']}{', member ' + other_inner if other_inner else ''}."
                        item["findings"].insert(0, {"level": "high" if "deleted" in item["state"] + other["state"] else "medium", "text": text})

    def timeline(self) -> list[dict]:
        rows = []
        for item in self.items:
            for name, label in (("created", "Created on this disk"), ("modified", "Last changed")):
                if item[name]:
                    rows.append({"time": item[name], "what": label, "path": item["path"], "id": item["id"], "state": item["state"], "source": "File system"})
            for name in ("Photo taken", "Created", "Changed"):
                if value := item["facts"].get(name):
                    if moment := self.moment(str(value)):
                        rows.append({"time": moment, "what": {"Photo taken": "Photo taken", "Created": "Document created", "Changed": "Document changed"}[name], "path": item["path"], "id": item["id"], "state": item["state"], "source": "Inside the file"})
        return sorted(rows, key=lambda r: (r["time"], r["path"]))

    @staticmethod
    def moment(text: str) -> float | None:
        from datetime import datetime
        for shape in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
            try:
                return (datetime.strptime(text, shape) - datetime(1970, 1, 1)).total_seconds()
            except ValueError:
                continue
        return None

    def summary(self) -> dict:
        v = self.volumes[0]
        count = defaultdict(int)
        for item in self.items:
            count[item["state"]] += 1
        findings = [{**f, "path": i["path"], "id": i["id"]} for i in self.items for f in i["findings"]]
        findings.sort(key=lambda f: LEVELS.index(f["level"]))
        return {"image": self.path.name, "size": self.size, "sha256": self.before, "unchanged": self.before == self.after, "file_system": f"FAT{v.bits}", "cluster": v.cluster_size, "serial": f"{v.serial >> 16:04X}-{v.serial & 0xFFFF:04X}",
                "volumes": len(self.volumes), "items": len(self.items), "states": count, "findings": findings}
