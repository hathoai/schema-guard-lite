#!/usr/bin/env python3
"""
SchemaGuard Pro — Command-Line Interface (`cli.py`).

Commands:
  audit   <file> [--baseline <file>] [--out-html report.html] [--out-json report.json]
  clean   <file> --out <cleaned.csv|cleaned.xlsx> [--pii mask|hash|drop|none] [--dedupe col1,col2]
  join    <left> <right> --left-key <col> --right-key <col> [--how left|inner] --out <merged.csv>
  serve   [--port 8791]
  verify-license <key>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .engine import (
    clean_and_redact_dataset,
    compare_schemas,
    export_csv_bytes,
    join_datasets,
    load_dataset_file,
    profile_dataset,
    write_xlsx_bytes,
)
from .license_verifier import DualLicenseVerifier
from .report_renderer import render_audit_html


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="schemaguard", description="SchemaGuard Pro — Offline Data Hygiene CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Profile schema, detect PII & optional drift diff")
    p_audit.add_argument("input_file", help="Path to CSV, TSV, JSON, JSONL, or XLSX")
    p_audit.add_argument("--baseline", help="Optional baseline file for schema drift comparison")
    p_audit.add_argument("--out-html", help="Save interactive HTML5 audit report")
    p_audit.add_argument("--out-json", help="Save JSON telemetry report")

    p_clean = sub.add_parser("clean", help="Clean, normalize, deduplicate & redact PII")
    p_clean.add_argument("input_file", help="Path to input file")
    p_clean.add_argument("--out", required=True, help="Output path (.csv or .xlsx)")
    p_clean.add_argument("--pii", default="mask", choices=["mask", "hash", "drop", "none"])
    p_clean.add_argument("--dedupe", default="", help="Comma-separated dedupe key columns")
    p_clean.add_argument("--keep", default="most_complete", choices=["most_complete", "first", "last"])
    p_clean.add_argument("--out-html", help="Optional HTML5 audit + clean report")

    p_join = sub.add_parser("join", help="Normalized case-insensitive multi-file join")
    p_join.add_argument("left_file")
    p_join.add_argument("right_file")
    p_join.add_argument("--left-key", required=True)
    p_join.add_argument("--right-key", required=True)
    p_join.add_argument("--how", default="left", choices=["left", "inner"])
    p_join.add_argument("--out", required=True)

    p_serve = sub.add_parser("serve", help="Launch local drag-and-drop Web UI")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8791)

    p_lic = sub.add_parser("verify-license", help="Verify Gumroad or ONCHAIN receipt key")
    p_lic.add_argument("license_key")
    p_lic.add_argument("--offline", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "serve":
        try:
            from .web_ui import serve
        except ImportError:
            print("[SchemaGuard LITE] Drag-and-Drop Web Studio is included in SchemaGuard Pro ($29 / $26.10 USDC -10%).")
            return 2
        serve(host=args.host, port=args.port)
        return 0

    if args.cmd == "verify-license":
        res = DualLicenseVerifier().verify_key(args.license_key, online=not args.offline)
        print(json.dumps(res, indent=2))
        return 0 if res.get("valid") else 2

    if args.cmd == "audit":
        ds = load_dataset_file(args.input_file)
        prof = profile_dataset(ds)
        drift = compare_schemas(load_dataset_file(args.baseline), ds) if args.baseline else None
        out_obj = {"profile": prof, "drift_report": drift}
        if args.out_json:
            Path(args.out_json).write_text(json.dumps(out_obj, indent=2), encoding="utf-8")
        if args.out_html:
            Path(args.out_html).write_text(render_audit_html(prof, drift_report=drift), encoding="utf-8")
        print(
            f"[SchemaGuard Pro] {prof['filename']} | Rows={prof['row_count']} Cols={prof['column_count']} "
            f"| Health={prof['health_score']}/100 ({prof['health_grade']}) | PII Cells={prof['total_pii_cells']}"
        )
        return 0

    if args.cmd == "clean":
        ds = load_dataset_file(args.input_file)
        prof = profile_dataset(ds)
        keys = [k.strip() for k in args.dedupe.split(",") if k.strip()] or None
        headers, rows, summary = clean_and_redact_dataset(
            ds, dedupe_keys=keys, pii_mode=args.pii, keep_strategy=args.keep
        )
        out_path = Path(args.out)
        if out_path.suffix.lower() == ".xlsx":
            out_path.write_bytes(write_xlsx_bytes(headers, rows))
        else:
            out_path.write_bytes(export_csv_bytes(headers, rows))
        if args.out_html:
            Path(args.out_html).write_text(
                render_audit_html(prof, clean_summary=summary, preview_headers=headers, preview_rows=rows),
                encoding="utf-8",
            )
        print(json.dumps(summary, indent=2))
        return 0

    if args.cmd == "join":
        left = load_dataset_file(args.left_file)
        right = load_dataset_file(args.right_file)
        headers, rows, summary = join_datasets(left, right, args.left_key, args.right_key, how=args.how)
        out_path = Path(args.out)
        if out_path.suffix.lower() == ".xlsx":
            out_path.write_bytes(write_xlsx_bytes(headers, rows))
        else:
            out_path.write_bytes(export_csv_bytes(headers, rows))
        print(json.dumps(summary, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
