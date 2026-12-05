"""Shared report model and renderers (text, JSON, HTML). Standard library only.

This file is identical in every tool of the toolkit. A tool creates an ``Audit``,
calls ``audit.add(...)`` for every finding, then ``build_report`` and ``emit``.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import sys
import time
from typing import Any, Dict, List, Optional

STATUSES = ("OK", "INFO", "WARN", "FAIL")
_COLORS = {"OK": "32", "WARN": "33", "FAIL": "31", "INFO": "36"}


class Audit:
    """Collects findings. Findings whose id is in ``ignore`` are dropped."""

    def __init__(self, ignore: Optional[List[str]] = None) -> None:
        self.findings: List[Dict[str, str]] = []
        self.ignore = set(i.strip().upper() for i in (ignore or []) if i.strip())
        self.ignored = 0

    def add(self, area: str, status: str, fid: str, title: str, detail: str = "", fix: str = "") -> None:
        if status not in STATUSES:
            raise ValueError("bad status %r" % status)
        if fid.upper() in self.ignore:
            self.ignored += 1
            return
        self.findings.append(
            {"id": fid, "area": area, "status": status, "title": title, "detail": detail, "fix": fix}
        )

    def ok(self, area, fid, title, detail="", fix=""):
        self.add(area, "OK", fid, title, detail, fix)

    def info(self, area, fid, title, detail="", fix=""):
        self.add(area, "INFO", fid, title, detail, fix)

    def warn(self, area, fid, title, detail="", fix=""):
        self.add(area, "WARN", fid, title, detail, fix)

    def fail(self, area, fid, title, detail="", fix=""):
        self.add(area, "FAIL", fid, title, detail, fix)


def short_list(items, limit: int = 5) -> str:
    """'a, b, c and 4 more' for long lists."""
    items = [str(i) for i in items]
    if len(items) <= limit:
        return ", ".join(items)
    return "%s and %d more" % (", ".join(items[:limit]), len(items) - limit)


def build_report(tool: str, version: str, audit: Audit, target: str, started: float) -> Dict[str, Any]:
    counts = {s: 0 for s in STATUSES}
    for f in audit.findings:
        counts[f["status"]] += 1
    return {
        "tool": tool,
        "version": version,
        "target": target,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "seconds": round(time.time() - started, 2),
        "counts": counts,
        "ignored": audit.ignored,
        "findings": audit.findings,
    }


def exit_code(report: Dict[str, Any]) -> int:
    counts = report["counts"]
    if counts["FAIL"]:
        return 2
    if counts["WARN"]:
        return 1
    return 0


def _visible(report: Dict[str, Any], quiet: bool) -> List[Dict[str, str]]:
    if not quiet:
        return list(report["findings"])
    return [f for f in report["findings"] if f["status"] in ("WARN", "FAIL")]


def render_text(report: Dict[str, Any], color: bool = False, quiet: bool = False) -> str:
    def paint(status: str) -> str:
        label = "%-4s" % status
        return "\033[%sm%s\033[0m" % (_COLORS[status], label) if color else label

    lines = ["%s %s  %s  %s" % (report["tool"], report["version"], report["target"], report["generated"]), ""]
    area = None
    for f in _visible(report, quiet):
        if f["area"] != area:
            area = f["area"]
            lines.append(area)
        lines.append("  %s [%s] %s" % (paint(f["status"]), f["id"], f["title"]))
        if f["detail"]:
            lines.append("       %s" % f["detail"])
        if f["fix"]:
            lines.append("       fix: %s" % f["fix"])
    c = report["counts"]
    tail = "%d ok, %d info, %d warnings, %d failures  (%.1fs)" % (c["OK"], c["INFO"], c["WARN"], c["FAIL"], report["seconds"])
    if report["ignored"]:
        tail += "  [%d ignored]" % report["ignored"]
    lines += ["", tail]
    return "\n".join(lines) + "\n"


_CSS = (
    "body{font:15px/1.5 system-ui,sans-serif;background:#0f1419;color:#e6e6e6;margin:0}"
    "main{max-width:880px;margin:0 auto;padding:32px 20px}h1{margin:0 0 4px}"
    "h2{margin:28px 0 8px;font-size:16px;color:#9aa7b4;text-transform:uppercase;letter-spacing:.06em}"
    ".sub{color:#9aa7b4;font-size:13px}.row{padding:8px 12px;margin:6px 0;border-left:4px solid #444;background:#171d24}"
    ".row.OK{border-color:#2ea043}.row.INFO{border-color:#3b9ec9}.row.WARN{border-color:#d29922}.row.FAIL{border-color:#f85149}"
    ".tag{display:inline-block;min-width:44px;font-weight:700;font-size:12px}"
    ".OK .tag{color:#2ea043}.INFO .tag{color:#3b9ec9}.WARN .tag{color:#d29922}.FAIL .tag{color:#f85149}"
    ".id{color:#6e7b88;font-size:12px;margin-right:6px}.d{color:#9aa7b4;font-size:13px;margin-top:2px}"
    ".fix{color:#c9d1d9;font-size:13px;margin-top:2px}"
)


def render_html(report: Dict[str, Any], quiet: bool = False) -> str:
    esc = html.escape
    parts = [
        "<!doctype html><meta charset=utf-8><title>%s report</title><style>%s</style><main>" % (esc(str(report["tool"])), _CSS),
        "<h1>%s report</h1><div class=sub>%s, %s</div>" % (esc(str(report["tool"])), esc(str(report["target"])), esc(str(report["generated"]))),
    ]
    area = None
    for f in _visible(report, quiet):
        if f["area"] != area:
            area = f["area"]
            parts.append("<h2>%s</h2>" % esc(str(area)))
        parts.append(
            "<div class='row %s'><span class=tag>%s</span><span class=id>%s</span>%s"
            % (esc(f["status"]), esc(f["status"]), esc(f["id"]), esc(f["title"]))
        )
        if f["detail"]:
            parts.append("<div class=d>%s</div>" % esc(f["detail"]))
        if f["fix"]:
            parts.append("<div class=fix>Fix: %s</div>" % esc(f["fix"]))
        parts.append("</div>")
    c = report["counts"]
    parts.append(
        "<p class=sub>%d ok, %d info, %d warnings, %d failures</p></main>" % (c["OK"], c["INFO"], c["WARN"], c["FAIL"])
    )
    return "".join(parts)


def add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--html", metavar="FILE", help="also write an HTML report to FILE")
    parser.add_argument("--quiet", action="store_true", help="show only warnings and failures")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    parser.add_argument("--ignore", metavar="IDS", help="comma-separated finding ids to suppress, e.g. SSH-002,FW-001")


def split_list(value: Optional[str]) -> List[str]:
    return [v.strip() for v in value.split(",") if v.strip()] if value else []


def _use_color(stream, mode: str) -> bool:
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    if mode == "always":
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def emit(report: Dict[str, Any], args: argparse.Namespace) -> int:
    """Write the report the way the command line asked and return the exit code."""
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(report, args.quiet))
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(render_text(report, _use_color(sys.stdout, args.color), args.quiet))
    return exit_code(report)
