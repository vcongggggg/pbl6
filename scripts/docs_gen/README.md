# Thesis & Presentation Generators (`scripts/docs_gen/`)

Scripts in this folder generate DOCX reports, PPTX defense slides, and architecture figures from verified JSON artifacts under `docs/reports/`.

- `build_pbl6_report_docx_chuanhoa.py` — Primary canonical thesis report generator (`docs/reports/PBL6_Bao_Cao.docx`, includes all 10 academic formatting & structural fixes + Word COM 2-pass real Arabic page numbering).
- `build_pbl6_report_docx.py` — Legacy/fallback technical report generator (do not use for canonical builds).
- `build_pbl6_slides_pptx.py` — Defense slide deck generator (`docs/reports/PBL6_Academic_Defense_Slides.pptx`).
- `generate_report_architecture_figures.py` — Architecture & convergence figures under `docs/reports/figures/`.

Run `python scripts/generate_reconciliation_matrix.py --check` from repo root after regenerating any report/deck.

