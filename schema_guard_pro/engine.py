"""
SchemaGuard Pro — Core Industrial Data Hygiene, Schema Drift, PII Redaction & Join Engine.

Zero external dependencies (100% Python stdlib) for effortless local execution:
  - Auto-detects UTF-8, UTF-8-SIG (BOM), UTF-16LE/BE, CP1252/Latin-1 encodings
  - Auto-sniffs delimiters (comma, semicolon, tab, pipe) + handles ragged rows safely
  - Reads & writes CSV, JSON, JSONL, and native Excel `.xlsx` (OOXML zip/xml)
  - Detects & masks/hashes/drops PII (Emails, Phones, Luhn Credit Cards, SSN, IBAN, IPv4, API Keys)
  - Normalizes currencies (`$1,250.50`, `€1.250,50`, `1,200,000 VND`) and mixed date formats -> ISO-8601
  - Detects schema drift (added/missing/renamed columns, type regressions, null spikes)
  - Deterministic deduplication (exact or composite key) and multi-file normalized joins
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
import statistics
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# --- Regex Rules for Type Inference & PII Detection ---
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}(?!\d)")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
API_TOKEN_RE = re.compile(r"\b(?:sk_live|sk_test|ghp|gho|AKIA)[A-Za-z0-9_-]{12,}\b")
CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]*?){13,19}(?!\d)")

CURRENCY_SYMBOL_RE = re.compile(r"^\s*[$€£¥₫]\s*[-+]?[\d.,]+|\s*[-+]?[\d.,]+\s*(?:USD|EUR|GBP|VND|USDC|USDT)\s*$", re.I)

DATE_FORMATS = [
    "%Y-%m-%d",
    "%Y/%m/%d",
    "%m/%d/%Y",
    "%d/%m/%Y",
    "%d-%m-%Y",
    "%m-%d-%Y",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%b %d, %Y",
    "%d %b %Y",
]


def luhn_valid(digits: str) -> bool:
    """Verify payment card candidate using Luhn checksum to eliminate false positives."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def decode_bytes_safely(raw: bytes) -> Tuple[str, str]:
    """Auto-detect UTF-8-SIG, UTF-16LE/BE, UTF-8, or CP1252/Latin-1 without crashing."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16"), "utf-16"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8-sig"
    # Check for null bytes indicating UTF-16 without BOM
    sample = raw[:2048]
    if b"\x00" in sample:
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                text = raw.decode(enc)
                if "\n" in text or "," in text or "\t" in text:
                    return text, enc
            except UnicodeDecodeError:
                continue
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def sniff_delimiter(text: str) -> str:
    """Reliably infer CSV/TSV delimiter across comma, semicolon, tab, and pipe."""
    lines = [ln for ln in text.splitlines()[:20] if ln.strip()]
    if not lines:
        return ","
    candidates = [",", ";", "\t", "|"]
    best_delim = ","
    best_score = -1.0
    for d in candidates:
        counts = [ln.count(d) for ln in lines]
        if max(counts) == 0:
            continue
        mean_c = sum(counts) / len(counts)
        variance = sum((c - mean_c) ** 2 for c in counts) / len(counts)
        score = mean_c / (1.0 + math.sqrt(variance))
        if score > best_score:
            best_score = score
            best_delim = d
    return best_delim


# =============================================================================
# NATIVE ZERO-DEPENDENCY XLSX READER & WRITER (OOXML)
# =============================================================================

_XLSX_NS = {"main": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def _col_letters_to_index(ref: str) -> int:
    letters = "".join(ch for ch in ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def _index_to_col_letters(idx: int) -> str:
    out = ""
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out = chr(65 + rem) + out
    return out


def read_xlsx_bytes(raw: bytes) -> Tuple[List[str], List[Dict[str, str]]]:
    """Read first worksheet of an `.xlsx` workbook purely with Python stdlib."""
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        shared_strings: List[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            sst_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in sst_root.findall("main:si", _XLSX_NS):
                parts = [t.text or "" for t in si.findall(".//main:t", _XLSX_NS)]
                shared_strings.append("".join(parts))

        sheet_candidates = [
            name for name in zf.namelist() if name.startswith("xl/worksheets/sheet") and name.endswith(".xml")
        ]
        if not sheet_candidates:
            return [], []
        sheet_root = ET.fromstring(zf.read(sorted(sheet_candidates)[0]))
        rows_raw: List[List[str]] = []
        max_cols = 0
        for row_el in sheet_root.findall(".//main:sheetData/main:row", _XLSX_NS):
            row_map: Dict[int, str] = {}
            for c_el in row_el.findall("main:c", _XLSX_NS):
                ref = c_el.attrib.get("r", "A1")
                col_idx = _col_letters_to_index(ref)
                c_type = c_el.attrib.get("t", "")
                val = ""
                if c_type == "inlineStr":
                    val = "".join(t.text or "" for t in c_el.findall(".//main:t", _XLSX_NS))
                else:
                    v_el = c_el.find("main:v", _XLSX_NS)
                    raw_v = v_el.text if v_el is not None and v_el.text is not None else ""
                    if c_type == "s" and raw_v.isdigit():
                        s_idx = int(raw_v)
                        val = shared_strings[s_idx] if s_idx < len(shared_strings) else raw_v
                    else:
                        val = raw_v
                row_map[col_idx] = val
                max_cols = max(max_cols, col_idx + 1)
            if row_map:
                rows_raw.append([row_map.get(i, "") for i in range(max_cols)])

    if not rows_raw:
        return [], []
    headers = [h.strip() or f"col_{i+1}" for i, h in enumerate(rows_raw[0])]
    records: List[Dict[str, str]] = []
    for r in rows_raw[1:]:
        padded = r + [""] * max(0, len(headers) - len(r))
        records.append({headers[i]: padded[i] for i in range(len(headers))})
    return headers, records


def _xml_escape(text: Any) -> str:
    s = str(text if text is not None else "")
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def write_xlsx_bytes(headers: Sequence[str], rows: Sequence[Dict[str, Any]], sheet_name: str = "CleanedData") -> bytes:
    """Export tabular dataset to a valid Excel `.xlsx` file using zero external libraries."""
    sheet_rows: List[str] = []
    all_rows: List[List[Any]] = [list(headers)] + [[r.get(h, "") for h in headers] for r in rows]
    for r_idx, vals in enumerate(all_rows, start=1):
        cells: List[str] = []
        for c_idx, val in enumerate(vals):
            ref = f"{_index_to_col_letters(c_idx)}{r_idx}"
            if r_idx > 1 and isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
                cells.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{_xml_escape(val)}</t></is></c>')
        sheet_rows.append(f'<row r="{r_idx}">{"".join(cells)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows)}</sheetData>'
        "</worksheet>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets><sheet name="{_xml_escape(sheet_name[:31])}" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


# =============================================================================
# UNIFIED DATASET LOADER (CSV / TSV / JSON / JSONL / XLSX)
# =============================================================================

@dataclass
class LoadedDataset:
    filename: str
    format: str
    encoding: str
    delimiter: str
    headers: List[str]
    rows: List[Dict[str, str]]
    ragged_rows_repaired: int = 0


def load_dataset_bytes(raw: bytes, filename: str = "input.csv") -> LoadedDataset:
    ext = Path(filename).suffix.lower()
    if ext == ".xlsx" or raw.startswith(b"PK\x03\x04"):
        headers, rows = read_xlsx_bytes(raw)
        return LoadedDataset(
            filename=filename,
            format="xlsx",
            encoding="ooxml-utf8",
            delimiter="",
            headers=headers,
            rows=rows,
        )

    text, encoding = decode_bytes_safely(raw)
    stripped = text.lstrip()

    if ext in (".json", ".jsonl") or stripped.startswith("[") or stripped.startswith("{"):
        rows_list: List[Dict[str, str]] = []
        if stripped.startswith("["):
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict):
                        rows_list.append({str(k): "" if v is None else str(v) for k, v in item.items()})
        else:
            for ln in text.splitlines():
                ln_s = ln.strip()
                if not ln_s:
                    continue
                obj = json.loads(ln_s)
                if isinstance(obj, dict):
                    rows_list.append({str(k): "" if v is None else str(v) for k, v in obj.items()})
        headers_set: List[str] = []
        seen = set()
        for r in rows_list:
            for k in r.keys():
                if k not in seen:
                    seen.add(k)
                    headers_set.append(k)
        norm_rows = [{h: r.get(h, "") for h in headers_set} for r in rows_list]
        return LoadedDataset(
            filename=filename,
            format="jsonl" if ext == ".jsonl" else "json",
            encoding=encoding,
            delimiter="",
            headers=headers_set,
            rows=norm_rows,
        )

    delim = sniff_delimiter(text)
    reader = csv.reader(io.StringIO(text), delimiter=delim)
    raw_rows = [r for r in reader if any(cell.strip() for cell in r)]
    if not raw_rows:
        return LoadedDataset(filename, "csv", encoding, delim, [], [])

    raw_headers = [h.strip().lstrip("\ufeff") or f"col_{i+1}" for i, h in enumerate(raw_rows[0])]
    # Deduplicate duplicate header names safely
    seen_h: Counter[str] = Counter()
    headers: List[str] = []
    for h in raw_headers:
        seen_h[h] += 1
        headers.append(h if seen_h[h] == 1 else f"{h}_{seen_h[h]}")

    ragged = 0
    rows: List[Dict[str, str]] = []
    for row in raw_rows[1:]:
        if len(row) != len(headers):
            ragged += 1
        if len(row) < len(headers):
            row = row + [""] * (len(headers) - len(row))
        elif len(row) > len(headers):
            row = row[: len(headers) - 1] + [delim.join(row[len(headers) - 1 :])]
        rows.append({headers[i]: row[i] for i in range(len(headers))})

    return LoadedDataset(
        filename=filename,
        format="csv",
        encoding=encoding,
        delimiter=delim,
        headers=headers,
        rows=rows,
        ragged_rows_repaired=ragged,
    )


def load_dataset_file(path: Path | str) -> LoadedDataset:
    p = Path(path)
    return load_dataset_bytes(p.read_bytes(), filename=p.name)


# =============================================================================
# VALUE PARSERS & SCHEMA PROFILER
# =============================================================================

def parse_currency_or_number(val: str) -> Optional[Decimal]:
    s = (val or "").strip()
    if not s:
        return None
    cleaned = re.sub(r"[$€£¥₫\s]|(?:USD|EUR|GBP|VND|USDC|USDT)$", "", s, flags=re.I).strip()
    # Handle European format like 1.250,50
    if re.match(r"^-?\d{1,3}(?:\.\d{3})+,\d{1,2}$", cleaned):
        cleaned = cleaned.replace(".", "").replace(",", ".")
    else:
        cleaned = cleaned.replace(",", "")
    if not re.match(r"^-?\d+(?:\.\d+)?$", cleaned):
        return None
    try:
        return Decimal(cleaned)
    except InvalidOperation:
        return None


def normalize_date_iso(val: str) -> Optional[str]:
    s = (val or "").strip()
    if not s or len(s) < 6 or len(s) > 30:
        return None
    for fmt in DATE_FORMATS:
        try:
            dt = datetime.strptime(s, fmt)
            return dt.strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def infer_value_type(val: str) -> str:
    s = (val or "").strip()
    if not s or s.lower() in ("null", "none", "na", "n/a", "-", "nan"):
        return "null"
    if s.lower() in ("true", "false", "yes", "no"):
        return "boolean"
    if EMAIL_RE.fullmatch(s):
        return "email"
    if CURRENCY_SYMBOL_RE.match(s) and parse_currency_or_number(s) is not None:
        return "currency"
    if re.fullmatch(r"[-+]?\d+", s):
        return "integer"
    if re.fullmatch(r"[-+]?\d+\.\d+", s):
        return "float"
    if normalize_date_iso(s) is not None:
        return "date"
    if PHONE_RE.fullmatch(s):
        return "phone"
    return "string"


def detect_pii_in_value(val: str) -> List[str]:
    """Identify all PII categories present inside a single cell string."""
    s = (val or "").strip()
    if not s:
        return []
    found: List[str] = []
    if EMAIL_RE.search(s):
        found.append("EMAIL")
    if SSN_RE.search(s):
        found.append("SSN")
    if IBAN_RE.search(s):
        found.append("IBAN")
    if API_TOKEN_RE.search(s):
        found.append("API_SECRET")
    if IPV4_RE.search(s):
        found.append("IPV4")
    for m in CARD_CANDIDATE_RE.finditer(s):
        digits = re.sub(r"\D", "", m.group(0))
        if luhn_valid(digits):
            found.append("CREDIT_CARD")
            break
    if "CREDIT_CARD" not in found and PHONE_RE.search(s):
        # Avoid flagging ISO dates like 2026-01-15
        if not re.fullmatch(r"\d{4}[-/]\d{2}[-/]\d{2}", s):
            found.append("PHONE")
    return found


def redact_pii_value(val: str, mode: str = "mask", salt: str = "schemaguard") -> Tuple[str, List[str]]:
    """Redact PII inside a cell using 'mask', 'hash' (deterministic pseudonym), or 'drop'."""
    hits = detect_pii_in_value(val)
    if not hits:
        return val, []
    if mode == "drop":
        return "[REDACTED]", hits
    if mode == "hash":
        digest = hashlib.sha256(f"{salt}:{val.strip().lower()}".encode("utf-8")).hexdigest()[:12]
        return f"PII_{hits[0]}_{digest}", hits

    # Default 'mask' mode preserves visual shape while hiding identity
    out = val
    out = EMAIL_RE.sub(lambda m: m.group(0)[0] + "***@" + m.group(0).split("@", 1)[1], out)
    out = SSN_RE.sub("***-**-****", out)
    out = API_TOKEN_RE.sub("[MASKED_TOKEN]", out)
    out = IBAN_RE.sub(lambda m: m.group(0)[:4] + "****" + m.group(0)[-4:], out)
    out = IPV4_RE.sub(lambda m: ".".join(m.group(0).split(".")[:2]) + ".xxx.xxx", out)

    def _mask_card(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        if luhn_valid(digits):
            return "****-****-****-" + digits[-4:]
        return match.group(0)

    out = CARD_CANDIDATE_RE.sub(_mask_card, out)
    if "PHONE" in hits:
        out = PHONE_RE.sub(lambda m: "***-***-" + re.sub(r"\D", "", m.group(0))[-4:], out)
    return out, hits


def profile_dataset(dataset: LoadedDataset) -> Dict[str, Any]:
    """Build full column-level schema, quality, outlier, and PII telemetry."""
    total_rows = len(dataset.rows)
    col_profiles: List[Dict[str, Any]] = []
    pii_totals: Counter[str] = Counter()
    total_null_cells = 0
    whitespace_issues = 0

    for col in dataset.headers:
        type_counts: Counter[str] = Counter()
        pii_col_counts: Counter[str] = Counter()
        non_null_vals: List[str] = []
        numeric_vals: List[float] = []

        for r in dataset.rows:
            raw_v = str(r.get(col, ""))
            if raw_v != raw_v.strip() or "\u00a0" in raw_v or "  " in raw_v:
                whitespace_issues += 1
            v_type = infer_value_type(raw_v)
            type_counts[v_type] += 1
            if v_type == "null":
                total_null_cells += 1
            else:
                non_null_vals.append(raw_v.strip())
                if v_type in ("integer", "float", "currency"):
                    dec = parse_currency_or_number(raw_v)
                    if dec is not None:
                        numeric_vals.append(float(dec))
                for p in detect_pii_in_value(raw_v):
                    pii_col_counts[p] += 1
                    pii_totals[p] += 1

        null_cnt = type_counts.get("null", 0)
        null_pct = round((null_cnt / total_rows) * 100.0, 2) if total_rows else 0.0
        non_null_types = {k: v for k, v in type_counts.items() if k != "null"}
        dominant_type = max(non_null_types, key=non_null_types.get) if non_null_types else "empty"
        type_purity_pct = (
            round((non_null_types[dominant_type] / max(1, len(non_null_vals))) * 100.0, 2)
            if non_null_types
            else 100.0
        )

        stats_obj: Dict[str, Any] = {}
        outlier_count = 0
        if len(numeric_vals) >= 3:
            mean_v = statistics.mean(numeric_vals)
            stdev_v = statistics.pstdev(numeric_vals)
            stats_obj = {
                "min": round(min(numeric_vals), 4),
                "max": round(max(numeric_vals), 4),
                "mean": round(mean_v, 4),
                "median": round(statistics.median(numeric_vals), 4),
                "stdev": round(stdev_v, 4),
            }
            if stdev_v > 0:
                outlier_count = sum(1 for x in numeric_vals if abs(x - mean_v) > 3.0 * stdev_v)

        col_profiles.append(
            {
                "column": col,
                "dominant_type": dominant_type,
                "type_purity_pct": type_purity_pct,
                "type_distribution": dict(type_counts),
                "null_count": null_cnt,
                "null_pct": null_pct,
                "unique_count": len(set(non_null_vals)),
                "pii_findings": dict(pii_col_counts),
                "numeric_stats": stats_obj,
                "outlier_count": outlier_count,
            }
        )

    # Duplicate exact rows count
    row_hashes = [
        hashlib.md5(json.dumps([r.get(h, "").strip().lower() for h in dataset.headers]).encode("utf-8")).hexdigest()
        for r in dataset.rows
    ]
    exact_dupes = len(row_hashes) - len(set(row_hashes))

    # Overall Data Health Score (0-100)
    total_cells = max(1, total_rows * max(1, len(dataset.headers)))
    null_ratio = total_null_cells / total_cells
    dupe_ratio = exact_dupes / max(1, total_rows)
    avg_purity = (
        sum(c["type_purity_pct"] for c in col_profiles) / len(col_profiles) if col_profiles else 100.0
    )
    pii_penalty = min(20.0, sum(pii_totals.values()) * 1.5)
    ragged_penalty = min(15.0, dataset.ragged_rows_repaired * 3.0)
    health_score = max(
        0.0,
        min(
            100.0,
            round(
                100.0
                - (null_ratio * 35.0)
                - (dupe_ratio * 25.0)
                - ((100.0 - avg_purity) * 0.35)
                - pii_penalty
                - ragged_penalty,
                1,
            ),
        ),
    )

    return {
        "filename": dataset.filename,
        "format": dataset.format,
        "encoding": dataset.encoding,
        "delimiter": dataset.delimiter,
        "row_count": total_rows,
        "column_count": len(dataset.headers),
        "ragged_rows_repaired": dataset.ragged_rows_repaired,
        "exact_duplicate_rows": exact_dupes,
        "whitespace_anomalies": whitespace_issues,
        "total_null_cells": total_null_cells,
        "pii_summary": dict(pii_totals),
        "total_pii_cells": sum(pii_totals.values()),
        "health_score": health_score,
        "health_grade": "A" if health_score >= 90 else "B" if health_score >= 75 else "C" if health_score >= 60 else "D",
        "columns": col_profiles,
    }


def compare_schemas(baseline: LoadedDataset, target: LoadedDataset) -> Dict[str, Any]:
    """Detect breaking & non-breaking schema drift between a baseline and new vendor drop."""
    base_prof = profile_dataset(baseline)
    tgt_prof = profile_dataset(target)

    base_map = {c["column"]: c for c in base_prof["columns"]}
    tgt_map = {c["column"]: c for c in tgt_prof["columns"]}

    base_lower = {k.lower().strip(): k for k in base_map}
    tgt_lower = {k.lower().strip(): k for k in tgt_map}

    missing_cols = [c for c in base_map if c not in tgt_map and c.lower().strip() not in tgt_lower]
    added_cols = [c for c in tgt_map if c not in base_map and c.lower().strip() not in base_lower]
    case_drifted: List[Dict[str, str]] = []
    type_regressions: List[Dict[str, Any]] = []
    null_spikes: List[Dict[str, Any]] = []

    for b_low, b_name in base_lower.items():
        if b_low in tgt_lower:
            t_name = tgt_lower[b_low]
            if t_name != b_name:
                case_drifted.append({"baseline": b_name, "target": t_name})
            bc = base_map[b_name]
            tc = tgt_map[t_name]
            if bc["dominant_type"] != tc["dominant_type"] and bc["dominant_type"] != "empty":
                type_regressions.append(
                    {
                        "column": t_name,
                        "baseline_type": bc["dominant_type"],
                        "target_type": tc["dominant_type"],
                        "severity": "HIGH",
                    }
                )
            null_delta = round(tc["null_pct"] - bc["null_pct"], 2)
            if null_delta >= 15.0:
                null_spikes.append(
                    {
                        "column": t_name,
                        "baseline_null_pct": bc["null_pct"],
                        "target_null_pct": tc["null_pct"],
                        "delta_pct": null_delta,
                    }
                )

    breaking_count = len(missing_cols) + len(type_regressions)
    severity = "BREAKING" if breaking_count > 0 else "WARNING" if (added_cols or case_drifted or null_spikes) else "CLEAN"
    return {
        "baseline_file": baseline.filename,
        "target_file": target.filename,
        "drift_status": severity,
        "breaking_issues": breaking_count,
        "missing_columns": missing_cols,
        "added_columns": added_cols,
        "case_drifted_columns": case_drifted,
        "type_regressions": type_regressions,
        "null_spikes": null_spikes,
        "row_count_delta": tgt_prof["row_count"] - base_prof["row_count"],
    }


def clean_and_redact_dataset(
    dataset: LoadedDataset,
    dedupe_keys: Optional[List[str]] = None,
    pii_mode: str = "mask",
    normalize_dates: bool = True,
    normalize_currency: bool = True,
    keep_strategy: str = "most_complete",
) -> Tuple[List[str], List[Dict[str, Any]], Dict[str, Any]]:
    """
    Execute deterministic data hygiene pipeline:
      1. Strip Unicode NBSP, collapse internal spaces, trim every cell
      2. Normalize mixed currency strings -> clean numeric strings
      3. Normalize mixed dates -> ISO YYYY-MM-DD
      4. Redact PII according to `pii_mode` ('mask' | 'hash' | 'drop' | 'none')
      5. Deduplicate exact rows or by `dedupe_keys` keeping 'first', 'last', or 'most_complete'
    """
    headers = list(dataset.headers)
    cleaned_rows: List[Dict[str, Any]] = []
    pii_redacted_counts: Counter[str] = Counter()
    dates_normalized = 0
    currencies_normalized = 0

    for row in dataset.rows:
        new_row: Dict[str, Any] = {}
        for h in headers:
            raw_v = str(row.get(h, ""))
            val = re.sub(r"\s+", " ", raw_v.replace("\u00a0", " ")).strip()
            if val.lower() in ("null", "none", "n/a", "nan"):
                val = ""

            if val and normalize_currency and CURRENCY_SYMBOL_RE.match(val):
                dec = parse_currency_or_number(val)
                if dec is not None:
                    val = f"{dec:.2f}"
                    currencies_normalized += 1
            elif val and normalize_dates:
                iso = normalize_date_iso(val)
                if iso and iso != val:
                    val = iso
                    dates_normalized += 1

            if val and pii_mode != "none":
                val, hits = redact_pii_value(val, mode=pii_mode)
                for hit in hits:
                    pii_redacted_counts[hit] += 1

            new_row[h] = val
        cleaned_rows.append(new_row)

    # Deduplication
    active_keys = [k for k in (dedupe_keys or []) if k in headers]
    grouped: Dict[str, Dict[str, Any]] = {}
    order_keys: List[str] = []
    duplicates_removed = 0

    def _completeness(r: Dict[str, Any]) -> int:
        return sum(1 for v in r.values() if str(v).strip() != "")

    for r in cleaned_rows:
        if active_keys:
            sig = "||".join(str(r.get(k, "")).strip().lower() for k in active_keys)
        else:
            sig = "||".join(str(r.get(h, "")).strip().lower() for h in headers)
        if sig not in grouped:
            grouped[sig] = r
            order_keys.append(sig)
        else:
            duplicates_removed += 1
            if keep_strategy == "last":
                grouped[sig] = r
            elif keep_strategy == "most_complete":
                if _completeness(r) > _completeness(grouped[sig]):
                    grouped[sig] = r

    final_rows = [grouped[k] for k in order_keys]
    summary = {
        "input_rows": len(dataset.rows),
        "output_rows": len(final_rows),
        "duplicates_removed": duplicates_removed,
        "dates_normalized": dates_normalized,
        "currencies_normalized": currencies_normalized,
        "pii_mode": pii_mode,
        "pii_cells_redacted": sum(pii_redacted_counts.values()),
        "pii_redacted_breakdown": dict(pii_redacted_counts),
        "dedupe_keys": active_keys or ["<ALL_COLUMNS>"],
    }
    return headers, final_rows, summary


def join_datasets(
    left: LoadedDataset,
    right: LoadedDataset,
    left_key: str,
    right_key: str,
    how: str = "left",
) -> Tuple[List[str], List[Dict[str, Any]], Dict[str, Any]]:
    """Normalized case-insensitive key join (left or inner) across two messy datasets."""
    if left_key not in left.headers:
        raise ValueError(f"Left key '{left_key}' not found in {left.filename}")
    if right_key not in right.headers:
        raise ValueError(f"Right key '{right_key}' not found in {right.filename}")

    right_index: Dict[str, Dict[str, str]] = {}
    for rr in right.rows:
        k = str(rr.get(right_key, "")).strip().lower()
        if k and k not in right_index:
            right_index[k] = rr

    right_extra_cols = [c for c in right.headers if c != right_key]
    merged_headers = list(left.headers) + [
        c if c not in left.headers else f"right_{c}" for c in right_extra_cols
    ]

    merged_rows: List[Dict[str, Any]] = []
    matched = 0
    unmatched = 0
    for lr in left.rows:
        k = str(lr.get(left_key, "")).strip().lower()
        rr = right_index.get(k)
        if rr is not None:
            matched += 1
        else:
            unmatched += 1
            if how == "inner":
                continue
        out_r = dict(lr)
        for c in right_extra_cols:
            out_col = c if c not in left.headers else f"right_{c}"
            out_r[out_col] = rr.get(c, "") if rr else ""
        merged_rows.append(out_r)

    return merged_headers, merged_rows, {
        "join_type": how,
        "left_rows": len(left.rows),
        "right_rows": len(right.rows),
        "matched_rows": matched,
        "unmatched_left_rows": unmatched,
        "output_rows": len(merged_rows),
    }


def export_csv_bytes(headers: Sequence[str], rows: Sequence[Dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(headers), extrasaction="ignore")
    writer.writeheader()
    for r in rows:
        writer.writerow(r)
    return buf.getvalue().encode("utf-8")
