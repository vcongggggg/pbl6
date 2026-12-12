"""Shared metrics loader, fail-closed markdown helper, and OOXML/OMML utilities
for the PBL6 DOCX thesis builders (`build_pbl6_report_docx.py` and
`build_pbl6_report_docx_chuanhoa.py`).
"""

from __future__ import annotations

import json
import re
from html import escape as _xml_escape
from pathlib import Path
from typing import Any

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Pt, RGBColor

ROOT_DIR = Path(__file__).resolve().parents[2]
REPORTS_DIR = ROOT_DIR / "docs" / "reports"
ARCHIVE_DIR = REPORTS_DIR / "_archive"
FIGURES_DIR = REPORTS_DIR / "figures"
OUT_DOCX = REPORTS_DIR / "PBL6_Bao_Cao.docx"

NAVY_HEX = "1B365D"
NAVY_RGB = RGBColor(0x1B, 0x36, 0x5D)
BLACK_RGB = RGBColor(0x00, 0x00, 0x00)
CAPTION_RGB = RGBColor(0x33, 0x41, 0x55)
SUBTITLE_RGB = RGBColor(0x33, 0x33, 0x33)
HEADER_GRAY_RGB = RGBColor(0x66, 0x66, 0x66)
SLATE_CODE_RGB = RGBColor(0x0F, 0x17, 0x2A)
WHITE_RGB = RGBColor(0xFF, 0xFF, 0xFF)

BODY_WIDTH_CM = 15.5  # 21.0 - 3.5 - 2.0
BODY_WIDTH_DXA = 8788  # ~15.5 cm in twentieths of a point

_PROTECTED_EXACT_TOKENS = frozenset({"zero_leakage_verified"})


def load_all_metrics() -> dict[str, Any]:
    """Load all verified JSON benchmark and metadata artifacts from disk."""
    def _read(path: Path) -> dict[str, Any]:
        return json.loads(path.read_text(encoding="utf-8"))

    return {
        "adv": _read(REPORTS_DIR / "adversarial_benchmark_3x3.json"),
        "live": _read(REPORTS_DIR / "adversarial_benchmark_live_http.json"),
        "dqn": _read(ROOT_DIR / "attack-lab" / "models" / "pentest_dqn_v2_metadata.json"),
        "fp": _read(REPORTS_DIR / "fp_v3_measurement.json"),
        "fpt": _read(REPORTS_DIR / "fp_v3_tuning_c3.json"),
        "lat": _read(REPORTS_DIR / "latency_e2e_v3_csic.json"),
        "abl": _read(REPORTS_DIR / "ablation_results.json"),
        "csic": _read(REPORTS_DIR / "csic2010_benchmark_results.json"),
        "leak": _read(REPORTS_DIR / "zero_leakage_v3_verification.json"),
        "perf": _read(REPORTS_DIR / "performance_profile_results.json"),
        "aug": _read(REPORTS_DIR / "phase_e_augmentation_manifest.json"),
        "csic_tax": _read(REPORTS_DIR / "csic2010_taxonomy_breakdown.json"),
        "csic_tienda1": _read(REPORTS_DIR / "csic2010_tienda1_schema_proof.json"),
        "st33": _read(REPORTS_DIR / "strange_suite_v33_results.json"),
        "bv2": _read(REPORTS_DIR / "blind_heldout_vault_v2_results.json"),
        "bv2p": _read(REPORTS_DIR / "blind_heldout_vault_v2_postfix2_results.json"),
        "st32": _read(REPORTS_DIR / "strange_suite_v32_full_episodes.json"),
        "if_meta": _read(ROOT_DIR / "ml-engine" / "artifacts" / "iforest_v2_metadata.json"),
        "xgb_meta": _read(ROOT_DIR / "ml-engine" / "artifacts" / "xgb_v2_metadata.json"),
        "bench": _read(ROOT_DIR / "ml-engine" / "artifacts" / "models_benchmark_v2.json"),
    }


def _fmt_vi(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def _apply_replacements_checked(
    txt: str,
    replacements: list[tuple[str, str]],
    *,
    section: str,
    required_absent: tuple[str, ...] = (),
) -> str:
    """Apply required replacements and fail closed if any rule is a no-op or stale literal survives."""
    for old_s, new_s in replacements:
        if old_s == new_s:
            continue
        if old_s not in txt:
            raise AssertionError(f"[{section}] Replace rule no-op (target not found): {old_s!r}")
        txt = txt.replace(old_s, new_s)
        if old_s not in new_s and old_s in txt:
            raise AssertionError(f"[{section}] Replace rule failed to eliminate target: {old_s!r}")
    for tok in required_absent:
        if tok in txt:
            raise AssertionError(f"[{section}] Forbidden stale literal survived: {tok!r}")
    return txt


def build_matrix_md(
    suite_matrix: dict[str, Any],
    tier2_label: str,
    lat_col_title: str,
    header_prefix: str = "| Chiến Lược Tác Tử Red Team | Cấp Độ Phòng Thủ Blue Team",
) -> str:
    """Build a 3x3 adversarial benchmark markdown table from JSON."""
    lines = [
        f"{header_prefix} | Block Rate (%) | Evasion Rate (%) | Tổng Probes | {lat_col_title} |",
        "| :--- | :--- | :---: | :---: | :---: | :---: |",
    ]
    red_labels = [
        ("Static Replay", "1. Static Replay (Baseline)"),
        ("Random Mutator", "2. Random Mutator (Heuristic)"),
        ("Dueling-DQN v2.0", "3. PyTorch Dueling-DQN (64-D)"),
    ]
    blue_labels = [
        ("No WAF", "1. No WAF (Direct API)"),
        ("Rules Only", tier2_label),
        ("Hybrid v3.0", "3. Blue Team Hybrid"),
    ]
    for r_key, r_disp in red_labels:
        for b_idx, (b_key, b_disp) in enumerate(blue_labels):
            cell = suite_matrix[r_key][b_key]
            tot = int(cell.get("total_rounds", cell.get("total_episodes", cell.get("total_cases", 0))))
            blk_str = f"{cell['block_rate_pct']:.1f}% ({cell['blocked_count']}/{tot})"
            eva_str = f"{cell['evasion_rate_pct']:.1f}%"
            prb_str = str(cell.get("total_probes_dispatched", tot))
            lat_str = f"{cell['avg_latency_ms']:.3f} ms"
            lines.append(f"| {r_disp if b_idx == 0 else ''} | {b_disp} | {blk_str} | {eva_str} | {prb_str} | {lat_str} |")
    return "\n".join(lines)


def normalize_authors(text: str, is_ch2_diagram: bool = False) -> str:
    """Normalize student names, roles, and remove MSSVs/handles/stale classes in body text."""
    text = text.replace(
        "Nguyễn Văn Công (Blue Team — Lớp `21T_DT`) & Nguyễn Minh (Red Team)",
        "Ngô Văn Công (Blue Team) & Nguyễn Công Minh (Red Team)",
    )
    text = text.replace(
        "Nguyễn Văn Công (Blue Team) & Nguyễn Minh (Red Team)",
        "Ngô Văn Công (Blue Team) & Nguyễn Công Minh (Red Team)",
    )
    text = text.replace("Nguyễn Văn Công", "Ngô Văn Công")
    text = text.replace("Nguyễn Minh", "Nguyễn Công Minh")
    text = text.replace("vcongggggg", "")
    text = text.replace("naocavang08", "")

    if is_ch2_diagram:
        new_lines: list[str] = []
        for line in text.splitlines():
            if "MÁY 2: RED TEAM HOST" in line:
                inner = "MÁY 2: RED TEAM HOST (ATTACKER — Nguyễn Công Minh)"
                line = "|" + inner.center(81) + "|"
            elif "MÁY 1: BLUE TEAM HOST" in line:
                inner = "MÁY 1: BLUE TEAM HOST (DEFENDER — Ngô Văn Công)"
                line = "|" + inner.center(81) + "|"
            elif line.startswith("|") and line.endswith("|") and len(line) > 83:
                excess = len(line) - 83
                body = line[1:-1]
                if body.endswith(" " * excess):
                    line = "|" + body[:-excess] + "|"
            new_lines.append(line)
        text = "\n".join(new_lines)
    return text


def _set_section_borders(section: Any, double_black: bool) -> None:
    sectPr = section._sectPr
    existing = sectPr.find(qn("w:pgBorders"))
    if existing is not None:
        sectPr.remove(existing)
    if double_black:
        pgBdr = parse_xml(
            f'<w:pgBorders {nsdecls("w")} w:offsetFrom="page">'
            '<w:top w:val="double" w:color="000000" w:sz="18" w:space="24"/>'
            '<w:left w:val="double" w:color="000000" w:sz="18" w:space="24"/>'
            '<w:bottom w:val="double" w:color="000000" w:sz="18" w:space="24"/>'
            '<w:right w:val="double" w:color="000000" w:sz="18" w:space="24"/>'
            "</w:pgBorders>"
        )
    else:
        pgBdr = parse_xml(
            f'<w:pgBorders {nsdecls("w")} w:offsetFrom="page">'
            '<w:top w:val="none" w:sz="0" w:space="0"/>'
            '<w:left w:val="none" w:sz="0" w:space="0"/>'
            '<w:bottom w:val="none" w:sz="0" w:space="0"/>'
            '<w:right w:val="none" w:sz="0" w:space="0"/>'
            "</w:pgBorders>"
        )
    sectPr.append(pgBdr)


def _set_section_page_numbers(section: Any, fmt: str, start: int = 1) -> None:
    sectPr = section._sectPr
    existing = sectPr.find(qn("w:pgNumType"))
    if existing is not None:
        sectPr.remove(existing)
    pg_num = OxmlElement("w:pgNumType")
    pg_num.set(qn("w:fmt"), fmt)
    pg_num.set(qn("w:start"), str(start))
    sectPr.append(pg_num)


def _enable_update_fields_on_open(doc: Document) -> None:
    settings = doc.settings.element
    if settings.find(qn("w:updateFields")) is None:
        uf = OxmlElement("w:updateFields")
        uf.set(qn("w:val"), "true")
        settings.append(uf)
    compat = settings.find(qn("w:compat"))
    if compat is None:
        compat = OxmlElement("w:compat")
        settings.append(compat)
    if compat.find(qn("w:doNotExpandShiftReturn")) is None:
        compat.append(OxmlElement("w:doNotExpandShiftReturn"))


def _apply_paragraph_box(
    p: Any,
    fill_hex: str,
    border_hex: str = NAVY_HEX,
    left_sz: str = "18",
    space_before: float = 6,
    space_after: float = 6,
    line_spacing: float = 1.25,
) -> None:
    pPr = p._p.get_or_add_pPr()
    pBdr = parse_xml(
        f'<w:pBdr {nsdecls("w")}>'
        f'<w:left w:val="single" w:color="{border_hex}" w:sz="{left_sz}" w:space="8"/>'
        "</w:pBdr>"
    )
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:val="clear" w:color="auto" w:fill="{fill_hex}"/>')
    pPr.append(pBdr)
    pPr.append(shd)
    p.paragraph_format.first_line_indent = Cm(0)
    p.paragraph_format.left_indent = Cm(0.3)
    p.paragraph_format.right_indent = Cm(0.2)
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = line_spacing


def _set_cell_shading(cell: Any, fill_hex: str) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    existing = tcPr.find(qn("w:shd"))
    if existing is not None:
        tcPr.remove(existing)
    tcPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:val="clear" w:color="auto" w:fill="{fill_hex}"/>'))


def _set_cell_margins(cell: Any, top: int = 60, bottom: int = 60, left: int = 75, right: int = 75) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    existing = tcPr.find(qn("w:tcMar"))
    if existing is not None:
        tcPr.remove(existing)
    tcMar = parse_xml(
        f'<w:tcMar {nsdecls("w")}>'
        f'<w:top w:w="{top}" w:type="dxa"/>'
        f'<w:left w:w="{left}" w:type="dxa"/>'
        f'<w:bottom w:w="{bottom}" w:type="dxa"/>'
        f'<w:right w:w="{right}" w:type="dxa"/>'
        "</w:tcMar>"
    )
    tcPr.append(tcMar)


def _set_cell_valign(cell: Any, val: str = "center") -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    existing = tcPr.find(qn("w:vAlign"))
    if existing is not None:
        tcPr.remove(existing)
    tcPr.append(parse_xml(f'<w:vAlign {nsdecls("w")} w:val="{val}"/>'))


def _set_table_borders(table: Any, color_hex: str = "CBD5E1", sz: str = "4") -> None:
    tblPr = table._tbl.tblPr
    existing = tblPr.find(qn("w:tblBorders"))
    if existing is not None:
        tblPr.remove(existing)
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:color="{color_hex}" w:sz="{sz}" w:space="0"/>'
        f'<w:left w:val="single" w:color="{color_hex}" w:sz="{sz}" w:space="0"/>'
        f'<w:bottom w:val="single" w:color="{color_hex}" w:sz="{sz}" w:space="0"/>'
        f'<w:right w:val="single" w:color="{color_hex}" w:sz="{sz}" w:space="0"/>'
        f'<w:insideH w:val="single" w:color="{color_hex}" w:sz="{sz}" w:space="0"/>'
        f'<w:insideV w:val="single" w:color="{color_hex}" w:sz="{sz}" w:space="0"/>'
        "</w:tblBorders>"
    )
    tblPr.append(borders)


def _set_table_fixed_width(table: Any, col_widths_cm: list[float]) -> None:
    tblPr = table._tbl.tblPr
    total_dxa = sum(int(round(w * 566.929)) for w in col_widths_cm)
    existing_w = tblPr.find(qn("w:tblW"))
    if existing_w is not None:
        tblPr.remove(existing_w)
    tblPr.append(parse_xml(f'<w:tblW {nsdecls("w")} w:w="{total_dxa}" w:type="dxa"/>'))

    existing_layout = tblPr.find(qn("w:tblLayout"))
    if existing_layout is not None:
        tblPr.remove(existing_layout)
    tblPr.append(parse_xml(f'<w:tblLayout {nsdecls("w")} w:type="fixed"/>'))

    tblGrid = table._tbl.find(qn("w:tblGrid"))
    if tblGrid is not None:
        table._tbl.remove(tblGrid)
    new_grid = OxmlElement("w:tblGrid")
    for w_cm in col_widths_cm:
        gc = OxmlElement("w:gridCol")
        gc.set(qn("w:w"), str(int(round(w_cm * 566.929))))
        new_grid.append(gc)
    tblPr.addnext(new_grid)

    table.autofit = False
    for row in table.rows:
        for idx, w_cm in enumerate(col_widths_cm):
            if idx < len(row.cells):
                dxa = int(round(w_cm * 566.929))
                tcPr = row.cells[idx]._tc.get_or_add_tcPr()
                old_w = tcPr.find(qn("w:tcW"))
                if old_w is not None:
                    tcPr.remove(old_w)
                tcPr.append(parse_xml(f'<w:tcW {nsdecls("w")} w:w="{dxa}" w:type="dxa"/>'))


def _set_row_header_and_nosplit(row: Any, is_header: bool = False) -> None:
    trPr = row._tr.get_or_add_trPr()
    if trPr.find(qn("w:cantSplit")) is None:
        trPr.append(OxmlElement("w:cantSplit"))
    if is_header and trPr.find(qn("w:tblHeader")) is None:
        trPr.append(OxmlElement("w:tblHeader"))


def _split_soft_break_chunks(text: str) -> list[str]:
    """Split text into chunks separated at safe break points inside long tokens (>= 16 chars)."""
    if not text:
        return []
    parts = re.split(r"(\s+)", text)
    chunks: list[str] = []
    cur = ""
    for part in parts:
        if not part or part.isspace() or len(part) < 16:
            cur += part
            continue
        if any(p in part for p in _PROTECTED_EXACT_TOKENS) or re.fullmatch(r"[\d.,/%()+\-±–]+", part):
            cur += part
            continue
        tok = re.sub(r"/(?=[A-Za-z0-9_])", "/\u200b", part)
        if len(part) >= 22:
            tok = re.sub(r"_(?=[A-Za-z0-9])", "_\u200b", tok)
        tok = re.sub(r"(?<=[A-Za-z0-9_])\.(?=[A-Za-z])", ".\u200b", tok)
        tok = re.sub(r"([=,(])(?=\S)", "\\1\u200b", tok)
        sub = tok.split("\u200b")
        cur += sub[0]
        for s in sub[1:]:
            chunks.append(cur)
            cur = s
    if cur:
        chunks.append(cur)
    return chunks


def _parse_md_alignments(sep_line: str) -> list[int]:
    cells = [c.strip() for c in sep_line.strip().strip("|").split("|")]
    aligns: list[int] = []
    for c in cells:
        if c.startswith(":") and c.endswith(":"):
            aligns.append(WD_ALIGN_PARAGRAPH.CENTER)
        elif c.endswith(":"):
            aligns.append(WD_ALIGN_PARAGRAPH.RIGHT)
        else:
            aligns.append(WD_ALIGN_PARAGRAPH.LEFT)
    return aligns


def _split_md_row(line: str) -> list[str]:
    raw = line.strip()
    if raw.startswith("|"):
        raw = raw[1:]
    if raw.endswith("|"):
        raw = raw[:-1]
    parts = re.split(r"(?<!\\)\|", raw)
    return [p.strip().replace(r"\|", "|") for p in parts]


def _omml_sub(base: str, sub: str) -> str:
    return f"<m:sSub><m:e>{base}</m:e><m:sub>{sub}</m:sub></m:sSub>"


def _omml_sup(base: str, sup: str) -> str:
    return f"<m:sSup><m:e>{base}</m:e><m:sup>{sup}</m:sup></m:sSup>"


def _omml_subsup(base: str, sub: str, sup: str) -> str:
    return f"<m:sSubSup><m:e>{base}</m:e><m:sub>{sub}</m:sub><m:sup>{sup}</m:sup></m:sSubSup>"


def _omml_frac(num: str, den: str) -> str:
    return f"<m:f><m:num>{num}</m:num><m:den>{den}</m:den></m:f>"


def _omml_nary(sub: str, sup: str, body: str, op: str = "\u2211") -> str:
    return (
        f"<m:nary><m:naryPr><m:chr m:val=\"{op}\"/><m:limLoc m:val=\"undOvr\"/></m:naryPr>"
        f"<m:sub>{sub}</m:sub><m:sup>{sup}</m:sup><m:e>{body}</m:e></m:nary>"
    )


def _omml_acc(base: str, chr_val: str = "\u0302") -> str:
    return f"<m:acc><m:accPr><m:chr m:val=\"{chr_val}\"/></m:accPr><m:e>{base}</m:e></m:acc>"


def _omml_delim(body: str, beg: str = "(", end: str = ")") -> str:
    return (
        f"<m:d><m:dPr><m:begChr m:val=\"{_xml_escape(beg)}\"/>"
        f"<m:endChr m:val=\"{_xml_escape(end)}\"/></m:dPr><m:e>{body}</m:e></m:d>"
    )
