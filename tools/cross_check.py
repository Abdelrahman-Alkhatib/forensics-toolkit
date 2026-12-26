"""Compares Casefile with The Sleuth Kit, ExifTool and fsck.fat on the sample image.

On Ubuntu: apt install sleuthkit libimage-exiftool-perl dosfstools. The application itself does not need them.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from dfir import sample  # noqa: E402
from dfir.case import Case  # noqa: E402


def run(*args) -> bytes:
    return subprocess.run(args, capture_output=True, check=True).stdout


def main() -> int:
    image = sample.write(ROOT / "data")
    case, rows = Case(image), []

    def note(check, ours, theirs):
        rows.append({"check": check, "agree": ours == theirs, "result": f"{len(ours)} of {len(theirs)} match" if ours == theirs else f"{ours} / {theirs}"})

    subprocess.run(["fsck.fat", "-n", str(image)], check=True, capture_output=True)
    listed = re.findall(r"^r/r (\* )?(\d+):\t(.+?)(?: \(Volume Label Entry\))?$", run("fls", "-r", "-p", str(image)).decode(), re.M)
    theirs = {"/" + name: (bool(gone), number) for gone, number, name in listed if name.strip() != "CLINIC USB"}
    ours = {i["path"]: i for i in case.items if i["state"] != "carved"}
    note("File names, against The Sleuth Kit", sorted(ours), sorted(theirs))
    note("Deleted files", sorted(p for p, i in ours.items() if "deleted" in i["state"]), sorted(p for p, (gone, _) in theirs.items() if gone))
    whole = {p for p, i in ours.items() if i["state"] in ("present", "deleted, recoverable")}
    note("SHA-256 of extracted files", {p: ours[p]["sha256"] for p in whole}, {p: hashlib.sha256(run("icat", *(["-r"] if theirs[p][0] else []), str(image), theirs[p][1])).hexdigest() for p in whole})
    photo = next(i for i in case.items if i["path"].endswith("IMG_0412.JPG"))
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "p.jpg"
        path.write_bytes(case.content[photo["id"]])
        tool = json.loads(run("exiftool", "-j", "-n", str(path)))[0]
    note("Photo details, against ExifTool", {k: photo["facts"][k] for k in ("Camera model", "Photo taken", "Location")}, {"Camera model": tool["Model"], "Photo taken": tool["DateTimeOriginal"], "Location": f"{tool['GPSLatitude']:.5f}, {tool['GPSLongitude']:.5f}"})
    (ROOT / "docs" / "cross_check.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    for row in rows:
        print("ok " if row["agree"] else "NO ", row["check"], row["result"])
    return 0 if all(r["agree"] for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
