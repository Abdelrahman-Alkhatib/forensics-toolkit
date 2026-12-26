"""Writes the examination as one HTML page that needs nothing else to open."""
from __future__ import annotations

from datetime import datetime, timedelta
from html import escape

from .case import Case

STYLE = """body{font:15px/1.55 system-ui,sans-serif;max-width:62rem;margin:2.5rem auto;padding:0 1rem;color:#141a28}h1,h2{line-height:1.2}h2{margin-top:2.2rem;border-bottom:2px solid #1c5fb0;padding-bottom:.3rem}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #ccd3e0;vertical-align:top;overflow-wrap:anywhere}code{font-size:12px}.high{color:#b3261e;font-weight:600}.medium{color:#8a5a00;font-weight:600}.low{color:#44546f}@media print{body{margin:0}}"""


def moment(value: float | None) -> str:
    return (datetime(1970, 1, 1) + timedelta(seconds=value)).strftime("%d %b %Y, %H:%M:%S") if value is not None else ""


def table(heads: list[str], rows: list[list[str]]) -> str:
    return "<table><tr>" + "".join(f"<th>{escape(h)}</th>" for h in heads) + "</tr>" + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows) + "</table>"


def html(case: Case) -> str:
    s, e = case.summary(), lambda x: escape(str(x))
    broken = case.custody.check()
    parts = [f"<h1>Examination of {e(s['image'])}</h1><p>All names, files and people in the sample case are fictional.</p><h2>Evidence</h2>",
             table(["Item", "Value"], [["Size", f"{s['size']} bytes"], ["File system", f"{s['file_system']}, serial {s['serial']}"], ["SHA-256 before", f"<code>{s['sha256']}</code>"], ["SHA-256 after", f"<code>{case.after}</code>"],
                                       ["Result", "The image did not change during the examination." if s["unchanged"] else "THE IMAGE CHANGED."]]),
             "<h2>Findings</h2>", table(["Level", "File", "Finding"], [[f"<span class='{f['level']}'>{f['level'].title()}</span>", e(f["path"]), e(f["text"])] for f in s["findings"]]),
             "<h2>Files</h2>", table(["File", "State", "Type", "Bytes", "SHA-256"], [[e(i["path"]), e(i["state"]), e(i["type"]), str(i["size"]), f"<code>{i['sha256']}</code>"] for i in case.items]),
             "<h2>Timeline</h2><p>FAT stores local time without a time zone. Times are shown as written on the disk.</p>", table(["Time", "Event", "File", "Source"], [[moment(r["time"]), e(r["what"]), e(r["path"]), e(r["source"])] for r in case.timeline()]),
             f"<h2>Record of actions</h2><p>{'Every entry fits the one before it.' if broken is None else f'Entry {broken} was changed after it was written.'}</p>",
             table(["#", "Time (UTC)", "Action", "Detail", "Hash"], [[str(c["number"]), e(c["time"]), e(c["action"]), e(c["detail"]), f"<code>{c['hash'][:16]}</code>"] for c in case.custody.entries])]
    return f"<!DOCTYPE html><html lang='en'><meta charset='utf-8'><title>Examination of {e(s['image'])}</title><style>{STYLE}</style><body>{''.join(parts)}</body></html>"
