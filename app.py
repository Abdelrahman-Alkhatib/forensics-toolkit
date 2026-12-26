"""Casefile command line.

  python app.py                       build the sample case if needed and open the interface
  python app.py report IMAGE          examine your own FAT image and write report.html
  python app.py demo                  write the recorded copy used by the portfolio
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dfir import report, sample
from dfir.case import Case
from dfir.custody import Custody
from dfir.fat import ImageError
from webapp import ApiError, serve

ROOT = Path(__file__).resolve().parent
DATA, PORT = ROOT / "data", 8103


class Desk:
    def __init__(self, image: Path, known: dict[str, str]):
        self.case = Case(image, known, DATA / "custody" / f"{image.stem}.jsonl")

    def summary(self, _=None) -> dict:
        check = ROOT / "docs" / "cross_check.json"
        return self.case.summary() | {"checked": json.loads(check.read_text(encoding="utf-8")) if check.exists() and self.case.path.name == "clinic-usb.img" else None}

    def files(self, _=None) -> list[dict]:
        return [{k: i[k] for k in ("id", "path", "size", "state", "type", "modified", "hidden")} | {"level": i["findings"][0]["level"] if i["findings"] else None, "count": len(i["findings"])} for i in self.case.items]

    def file(self, args: dict) -> dict:
        found = [i for i in self.case.items if str(i["id"]) == str(args.get("id"))]
        if not found:
            raise ApiError("That file does not exist.", 404)
        data = self.case.content[found[0]["id"]]
        picture = found[0]["type"] in ("JPEG image", "PNG image") and len(data) < 3_000_000
        import base64
        return found[0] | {"hex": data[:512].hex(), "text": data[:1500].decode("utf-8", "replace") if found[0]["type"] in ("Text", "Mixed content") else None,
                           "picture": f"data:image/{'png' if 'PNG' in found[0]['type'] else 'jpeg'};base64,{base64.b64encode(data).decode()}" if picture else None}

    def timeline(self, _=None) -> list[dict]:
        return self.case.timeline()

    def custody(self, _=None) -> dict:
        return {"entries": self.case.custody.entries, "broken": self.case.custody.check()}

    def tamper(self, _=None) -> dict:
        """Changes a copy of the record in memory, to show what a later edit looks like."""
        copy = Custody()
        copy.entries = [dict(e) for e in self.case.custody.entries]
        copy.entries[0]["detail"] = copy.entries[0]["detail"].replace("bytes", "bytes, copied later")
        return {"entries": copy.entries, "broken": copy.check()}

    def export(self, _=None) -> dict:
        path = DATA / "report.html"
        path.write_text(report.html(self.case), encoding="utf-8")
        self.case.custody.add("Report written", path.name)
        return {"path": str(path)}


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("command", nargs="?", default="serve", choices=["serve", "report", "demo"])
    cli.add_argument("image", nargs="?")
    cli.add_argument("--port", type=int, default=PORT)
    cli.add_argument("--no-browser", action="store_true")
    args = cli.parse_args()
    image = Path(args.image) if args.image else DATA / "clinic-usb.img"
    if not args.image and not image.exists():
        print("Building the sample image…")
        sample.write(DATA)
    known = DATA / "known_bad.json"
    try:
        desk = Desk(image, json.loads(known.read_text(encoding="utf-8")) if known.exists() else {})
    except (OSError, ImageError) as error:
        print(error, file=sys.stderr)
        return 2
    if args.command == "report":
        print(f"Wrote {desk.export()['path']}")
        for f in desk.summary()["findings"]:
            print(f"{f['level']:7} {f['path']}: {f['text']}")
        return 0
    get = {"summary": desk.summary, "files": desk.files, "file": desk.file, "timeline": desk.timeline, "custody": desk.custody, "tamper": desk.tamper}
    if args.command == "demo":
        from demo import write_demo
        write_demo(ROOT, get, [(k, {}) for k in get if k != "file"] + [("file", {"id": i["id"]}) for i in desk.case.items])
        return 0
    serve(ROOT / "web", get, {"export": desk.export}, args.port, "Casefile", not args.no_browser)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
