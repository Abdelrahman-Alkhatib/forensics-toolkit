"""A record of every action, where each entry includes the hash of the one before it.

Changing or removing an old entry breaks every hash after it. This shows tampering. It does not prevent it: someone who
can rewrite the whole file could build a new chain, so the last hash should also be written down somewhere else.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


class Custody:
    def __init__(self, path: Path | None = None):
        self.path, self.entries = path, []
        if path and path.exists():
            self.entries = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]

    @staticmethod
    def seal(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def add(self, action: str, detail: str, who: str = "Examiner") -> dict:
        entry = {"number": len(self.entries) + 1, "time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "who": who, "action": action, "detail": detail,
                 "previous": self.entries[-1]["hash"] if self.entries else "0" * 64}
        entry["hash"] = self.seal(entry)
        self.entries.append(entry)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as out:
                out.write(json.dumps(entry) + "\n")
        return entry

    def check(self) -> int | None:
        """The number of the first entry that does not fit, or None when the chain is whole."""
        previous = "0" * 64
        for n, entry in enumerate(self.entries, 1):
            if entry.get("number") != n or entry.get("previous") != previous or self.seal(entry) != entry.get("hash"):
                return n
            previous = entry["hash"]
        return None
