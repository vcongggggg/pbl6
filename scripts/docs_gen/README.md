# Thesis & Presentation Generators (`scripts/docs_gen/`)

Scripts in this folder generate DOCX reports, PPTX defense slides, and architecture figures from verified JSON artifacts under `docs/reports/`.

- `build_pbl6_report_docx_chuanhoa.py` — Canonicalized capstone thesis report generator (`docs/reports/PBL6_Bao_Cao_ChuanHoa.docx`).
- `build_pbl6_report_docx.py` — Consolidated technical report generator (`docs/reports/PBL6_Bao_Cao.docx`).
- `build_pbl6_slides_pptx.py` — Defense slide deck generator (`docs/reports/PBL6_Academic_Defense_Slides.pptx`).
- `generate_report_architecture_figures.py` — Architecture & convergence figures under `docs/reports/figures/`.
- `sync_thesis_documents.py` — Syncs figures and metrics across archived chapter markdown drafts.

Run `python scripts/generate_reconciliation_matrix.py --check` from repo root after regenerating any report/deck.

