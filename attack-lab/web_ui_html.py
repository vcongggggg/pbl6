"""HTML/CSS/JS template for the Red Team Studio (:8080).

Visual language and Flow Workbench layout modeled closely on PentAGI
(styles/index.css oklch hue-245 palette, flow.tsx split-pane,
flow-central-tabs.tsx compact w-fit tabs, flow-task.tsx connected timeline).
"""

from __future__ import annotations

CONSOLES_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Red Team Studio — PentAGI-Style Workbench</title>
  <style>
    :root {
      --bg: #ffffff;
      --sidebar: #f6f8fa;
      --card: #ffffff;
      --muted: #f2f5f8;
      --hover: #eef2f6;
      --active: #e6ecf3;
      --border: #dfe5ec;
      --border-soft: #ebeef3;
      --fg: #1f2937;
      --fg-2: #4b5563;
      --fg-muted: #6b7280;
      --primary: #163a70;
      --primary-hover: #102d59;
      --primary-fg: #ffffff;
      --link: #1d4ed8;
      --ok: #15803d;
      --ok-bg: #ecfdf3;
      --ok-bd: #bbf7d0;
      --info: #0369a1;
      --info-bg: #f0f9ff;
      --info-bd: #bae6fd;
      --warn: #b45309;
      --warn-bg: #fffbeb;
      --warn-bd: #fde68a;
      --bad: #b91c1c;
      --bad-bg: #fef2f2;
      --bad-bd: #fecaca;
      --code-bg: #f4f6f9;
      --code-fg: #1e293b;
      --font-sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: "Roboto Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --radius: 6px;
      --shadow-xs: 0 1px 2px rgba(15, 23, 42, 0.05);
    }

    html.dark {
      --bg: #0f1520;
      --sidebar: #0c111a;
      --card: #141c2b;
      --muted: #182132;
      --hover: #1d273b;
      --active: #22304a;
      --border: #28344b;
      --border-soft: #1d2638;
      --fg: #edf1f7;
      --fg-2: #cbd5e1;
      --fg-muted: #8b99af;
      --primary: #2563eb;
      --primary-hover: #1d4ed8;
      --primary-fg: #ffffff;
      --link: #60a5fa;
      --ok: #4ade80;
      --ok-bg: rgba(34, 197, 94, 0.12);
      --ok-bd: rgba(74, 222, 128, 0.35);
      --info: #38bdf8;
      --info-bg: rgba(56, 189, 248, 0.12);
      --info-bd: rgba(56, 189, 248, 0.35);
      --warn: #fbbf24;
      --warn-bg: rgba(251, 191, 36, 0.12);
      --warn-bd: rgba(251, 191, 36, 0.35);
      --bad: #f87171;
      --bad-bg: rgba(248, 113, 113, 0.12);
      --bad-bd: rgba(248, 113, 113, 0.35);
      --code-bg: #0a0f18;
      --code-fg: #e2e8f0;
      --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.25);
    }

    * { box-sizing: border-box; }
    html, body { height: 100%; }
    body {
      margin: 0;
      font-family: var(--font-sans);
      background: var(--bg);
      color: var(--fg);
      display: flex;
      flex-direction: column;
      font-size: 13px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    code, pre, .mono { font-family: var(--font-mono); }

    /* PentAGI App Shell: Left Nav Sidebar + Main Header/Split */
    .shell {
      flex: 1;
      display: grid;
      grid-template-columns: 268px 1fr;
      min-height: 0;
    }
    @media (max-width: 1024px) {
      html, body { height: auto; min-height: 100vh; }
      .shell { grid-template-columns: 1fr; }
    }

    /* Sidebar (PentAGI app-sidebar feel) */
    .sidebar {
      background: var(--sidebar);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      min-height: 0;
    }
    .sb-brand {
      height: 52px;
      padding: 0 14px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      gap: 9px;
      flex-shrink: 0;
    }
    .sb-logo {
      width: 26px; height: 26px; border-radius: 7px;
      background: var(--primary); color: var(--primary-fg);
      display: inline-flex; align-items: center; justify-content: center;
      font-weight: 700; font-size: 13px; flex-shrink: 0;
      box-shadow: var(--shadow-xs);
    }
    .sb-title { font-size: 13.5px; font-weight: 700; color: var(--fg); line-height: 1.2; white-space: nowrap; }
    .sb-sub { font-size: 10px; color: var(--fg-muted); font-family: var(--font-mono); white-space: nowrap; }

    .sb-nav { padding: 10px 10px 6px; display: flex; flex-direction: column; gap: 2px; flex-shrink: 0; }
    .sb-nav-btn {
      width: 100%; height: 32px; padding: 0 10px; border: none; border-radius: var(--radius);
      background: transparent; color: var(--fg-2); font-family: inherit; font-size: 12.5px; font-weight: 500;
      display: flex; align-items: center; gap: 8px; cursor: pointer; text-align: left;
    }
    .sb-nav-btn:hover { background: var(--hover); color: var(--fg); }
    .sb-nav-btn.active { background: var(--active); color: var(--fg); font-weight: 600; }
    .sb-scroll { flex: 1; overflow-y: auto; min-height: 0; }
    .sb-section { border-top: 1px solid var(--border-soft); padding: 12px 12px 6px; }
    .sb-section-label {
      font-size: 10.5px; font-weight: 600; color: var(--fg-muted); text-transform: uppercase;
      letter-spacing: 0.05em; margin-bottom: 8px;
    }
    .sb-footer {
      padding: 10px 12px; border-top: 1px solid var(--border);
      font-size: 11px; color: var(--fg-muted); display: flex; align-items: center; justify-content: space-between;
      flex-shrink: 0;
    }

    /* Main Area */
    .main {
      display: flex;
      flex-direction: column;
      min-width: 0;
      min-height: 0;
      background: var(--bg);
    }

    /* PentAGI AppHeader (breadcrumb + flow actions) */
    .app-header {
      height: 52px;
      padding: 0 18px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-shrink: 0;
      background: var(--bg);
    }
    .breadcrumb { display: flex; align-items: center; gap: 8px; min-width: 0; font-size: 13px; }
    .bc-muted { color: var(--fg-muted); white-space: nowrap; }
    .bc-sep { color: var(--fg-muted); }
    .bc-current { font-weight: 600; color: var(--fg); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .header-actions { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
    .status-chip {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 3px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 500;
      border: 1px solid var(--border); background: var(--muted); color: var(--fg-2);
      white-space: nowrap;
    }
    .dot { width: 7px; height: 7px; border-radius: 999px; background: var(--ok); display: inline-block; }

    /* PentAGI Split Body: Central Flow + Side Detail Panel */
    .split {
      flex: 1;
      display: grid;
      grid-template-columns: minmax(360px, 1.08fr) minmax(360px, 0.92fr);
      min-height: 0;
    }
    @media (max-width: 1180px) {
      .split { grid-template-columns: 1fr; }
      .split-pane { border-right: none; border-bottom: 1px solid var(--border); }
    }
    .split-pane {
      display: flex;
      flex-direction: column;
      min-height: 0;
      border-right: 1px solid var(--border);
      background: var(--bg);
    }
    .split-pane:last-child { border-right: none; }
    .split-top {
      padding: 12px 18px 0;
      flex-shrink: 0;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .pane-scroll { flex: 1; overflow-y: auto; padding: 14px 18px 20px; min-height: 0; }

    /* PentAGI w-fit TabsList pill bar */
    .tabs-list {
      display: inline-flex; align-items: center; gap: 2px;
      padding: 3px; border-radius: 8px; background: var(--muted);
      border: 1px solid var(--border-soft); width: fit-content;
    }
    .tabs-trigger {
      height: 28px; padding: 0 11px; border: none; border-radius: 6px;
      background: transparent; color: var(--fg-muted); font-family: inherit;
      font-size: 12px; font-weight: 500; cursor: pointer; white-space: nowrap;
      transition: background 0.12s, color 0.12s;
    }
    .tabs-trigger:hover { color: var(--fg); }
    .tabs-trigger.active { background: var(--card); color: var(--fg); box-shadow: var(--shadow-xs); font-weight: 600; }
    .tab-pane { display: none; }
    .tab-pane.active { display: block; }

    /* Inline Progress Bar + Stats (flow-task.tsx style) */
    .progress-bar-wrap {
      display: flex; align-items: center; gap: 10px; margin: 12px 18px 0;
      padding: 8px 12px; border-radius: var(--radius); background: var(--muted);
      border: 1px solid var(--border-soft); font-size: 11.5px; color: var(--fg-2);
    }
    .progress-track { flex: 1; height: 6px; border-radius: 999px; background: var(--border); overflow: hidden; }
    .progress-fill { height: 100%; width: 0%; background: var(--primary); border-radius: 999px; transition: width 0.25s; }
    .kpi-inline { display: flex; flex-wrap: wrap; gap: 14px; font-size: 11.5px; color: var(--fg-muted); margin: 10px 18px 0; }
    .kpi-inline b { color: var(--fg); font-family: var(--font-mono); font-weight: 600; }
    .kpi-inline .ok { color: var(--ok); }
    .kpi-inline .info { color: var(--info); }
    .kpi-inline .bad { color: var(--bad); }

    /* Forms */
    .field { margin-bottom: 10px; }
    label { display: block; font-size: 11.5px; font-weight: 500; color: var(--fg-2); margin-bottom: 4px; }
    .hint { font-size: 11px; color: var(--fg-muted); margin-top: 3px; line-height: 1.35; }
    input, select {
      width: 100%; height: 32px; padding: 0 9px; border-radius: var(--radius);
      border: 1px solid var(--border); background: var(--card); color: var(--fg);
      font-family: inherit; font-size: 12px; box-shadow: var(--shadow-xs);
    }
    input:focus, select:focus { outline: none; border-color: var(--primary); }
    .row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 7px; }
    .check-row {
      display: flex; align-items: center; gap: 7px; font-size: 12px; color: var(--fg-2);
      font-weight: 400; margin: 6px 0; cursor: pointer;
    }
    .check-row input[type="checkbox"] { width: 14px; height: 14px; margin: 0; accent-color: var(--primary); box-shadow: none; }

    /* Buttons */
    .btn {
      height: 32px; padding: 0 11px; border-radius: var(--radius); border: 1px solid var(--border);
      background: var(--card); color: var(--fg); font-family: inherit; font-size: 12px; font-weight: 500;
      cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px;
      white-space: nowrap; text-decoration: none; box-shadow: var(--shadow-xs);
    }
    .btn:hover:not(:disabled) { background: var(--hover); }
    .btn:disabled { opacity: 0.45; cursor: not-allowed; }
    .btn-primary {
      width: 100%; height: 34px; background: var(--primary); color: var(--primary-fg);
      border-color: var(--primary); font-weight: 600;
    }
    .btn-primary:hover:not(:disabled) { background: var(--primary-hover); }
    .btn-sm { height: 28px; padding: 0 9px; font-size: 11.5px; }
    .btn-ghost { background: transparent; border-color: transparent; box-shadow: none; color: var(--fg-2); }
    .btn-ghost:hover:not(:disabled) { background: var(--hover); color: var(--fg); }
    .btn-row { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-top: 7px; }

    /* Accordions */
    details.acc { border-top: 1px solid var(--border-soft); }
    details.acc > summary {
      padding: 10px 12px; cursor: pointer; font-size: 12px; font-weight: 500; color: var(--fg-2);
      list-style: none; display: flex; align-items: center; justify-content: space-between; user-select: none;
    }
    details.acc > summary:hover { background: var(--hover); color: var(--fg); }
    details.acc > summary::after { content: "›"; color: var(--fg-muted); font-size: 14px; transition: transform 0.15s; }
    details.acc[open] > summary { color: var(--fg); font-weight: 600; }
    details.acc[open] > summary::after { transform: rotate(90deg); }
    .acc-body { padding: 2px 12px 12px; }

    /* PentAGI flow-task.tsx Connected Vertical Timeline */
    .timeline { display: flex; flex-direction: column; }
    .tl-item {
      position: relative;
      display: flex;
      gap: 12px;
      padding-bottom: 14px;
      cursor: pointer;
    }
    .tl-item::before {
      content: "";
      position: absolute;
      left: 10px;
      top: 22px;
      bottom: 0;
      width: 1px;
      background: var(--border);
    }
    .tl-item:last-child::before { display: none; }
    .tl-node {
      position: relative; z-index: 1;
      width: 21px; height: 21px; border-radius: 999px; flex-shrink: 0; margin-top: 1px;
      background: var(--bg); border: 1.5px solid var(--border);
      display: inline-flex; align-items: center; justify-content: center;
      font-size: 10px; font-weight: 700; font-family: var(--font-mono); color: var(--fg-2);
      box-shadow: 0 0 0 3px var(--bg);
    }
    .tl-node.st-done { border-color: var(--ok); color: var(--ok); background: var(--ok-bg); }
    .tl-node.st-finding { border-color: var(--ok); color: var(--ok); background: var(--ok-bg); }
    .tl-node.st-bypassed { border-color: var(--info); color: var(--info); background: var(--info-bg); }
    .tl-node.st-blocked { border-color: var(--bad); color: var(--bad); background: var(--bad-bg); }
    .tl-node.st-error { border-color: var(--warn); color: var(--warn); background: var(--warn-bg); }

    .tl-card {
      flex: 1; min-width: 0; padding: 9px 12px; border-radius: 8px;
      border: 1px solid transparent; background: transparent;
      transition: background 0.12s, border-color 0.12s;
    }
    .tl-item:hover .tl-card { background: var(--muted); }
    .tl-item.selected .tl-card {
      background: var(--card); border-color: var(--primary); box-shadow: var(--shadow-xs);
    }
    .tl-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .tl-title { font-size: 13px; font-weight: 600; color: var(--fg); min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .tl-meta { margin-top: 3px; font-size: 11.5px; color: var(--fg-muted); display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
    .tl-reason { margin-top: 4px; font-size: 12px; color: var(--fg-2); line-height: 1.4; }
    .tl-subtasks { margin-top: 8px; padding-left: 10px; border-left: 1.5px solid var(--border); display: flex; flex-direction: column; gap: 5px; }
    .tl-sub { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 11.5px; color: var(--fg-2); padding: 3px 6px; border-radius: 5px; background: var(--muted); }
    .tl-sub-left { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

    /* Badges */
    .badge {
      display: inline-flex; align-items: center; padding: 1px 7px; border-radius: 999px;
      font-size: 10.5px; font-weight: 600; border: 1px solid var(--border);
      background: var(--muted); color: var(--fg-2); white-space: nowrap;
    }
    .b-finding, .b-done { background: var(--ok-bg); color: var(--ok); border-color: var(--ok-bd); }
    .b-bypassed { background: var(--info-bg); color: var(--info); border-color: var(--info-bd); }
    .b-blocked { background: var(--bad-bg); color: var(--bad); border-color: var(--bad-bd); }
    .b-error { background: var(--warn-bg); color: var(--warn); border-color: var(--warn-bd); }
    .b-sev-CRITICAL { background: var(--bad-bg); color: var(--bad); border-color: var(--bad-bd); }
    .b-sev-HIGH { background: var(--warn-bg); color: var(--warn); border-color: var(--warn-bd); }
    .b-sev-MEDIUM { background: var(--info-bg); color: var(--info); border-color: var(--info-bd); }
    .b-sev-LOW { background: var(--muted); color: var(--fg-2); border-color: var(--border); }

    /* Request table */
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { padding: 8px 9px; border-bottom: 1px solid var(--border-soft); text-align: left; vertical-align: top; }
    th { position: sticky; top: 0; background: var(--muted); color: var(--fg-muted); font-size: 11px; font-weight: 600; }
    tr:hover { background: var(--hover); cursor: pointer; }
    .v-EXPLOITED, .v-BYPASSED_REDACTED, .v-BYPASSED { color: var(--ok); font-weight: 600; }
    .v-PASSED_WAF { color: var(--info); font-weight: 600; }
    .v-BLOCKED { color: var(--bad); font-weight: 600; }
    .v-RATE_LIMITED { color: var(--warn); font-weight: 600; }
    .v-REJECTED, .v-NOT_FOUND, .v-SERVER_ERROR, .v-NETWORK_ERROR { color: var(--fg-muted); }

    /* Cards inside right detail pane (PentAGI Card style) */
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: 8px;
      padding: 12px 14px; margin-bottom: 12px; box-shadow: var(--shadow-xs);
    }
    .card-title { font-size: 12px; font-weight: 600; color: var(--fg); margin-bottom: 8px; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .kv { display: grid; grid-template-columns: 110px 1fr; gap: 6px 10px; font-size: 12.5px; margin: 0; }
    .kv dt { color: var(--fg-muted); margin: 0; }
    .kv dd { color: var(--fg); margin: 0; word-break: break-word; }
    pre {
      background: var(--code-bg); color: var(--code-fg); border: 1px solid var(--border-soft);
      border-radius: 6px; padding: 10px; white-space: pre-wrap; word-break: break-word;
      font-size: 11.5px; max-height: 240px; overflow: auto; margin: 6px 0 0;
    }
    .empty {
      padding: 28px 18px; text-align: center; color: var(--fg-muted); font-size: 12.5px;
      border: 1px dashed var(--border); border-radius: 8px; background: var(--muted); line-height: 1.55;
    }
    .empty b { color: var(--fg); }
    .run-row {
      padding: 8px 10px; border-radius: 6px; cursor: pointer; margin-bottom: 2px;
      border: 1px solid transparent;
    }
    .run-row:hover { background: var(--hover); }
    .run-row.active { background: var(--active); border-color: var(--border); }
  </style>
</head>
<body>
  <div class="shell">
    <!-- PENTAGI-STYLE LEFT SIDEBAR -->
    <aside class="sidebar">
      <div class="sb-brand">
        <span class="sb-logo">R</span>
        <div>
          <div class="sb-title">Red Team Studio</div>
          <div class="sb-sub">RED TEAM // BLACK-BOX PENTEST CONSOLE</div>
        </div>
      </div>

      <nav class="sb-nav">
        <button class="sb-nav-btn active" id="left-tab-config" onclick="switchLeftTab('config')">
          <span>●</span><span>Tạo vòng chạy mới</span>
        </button>
        <button class="sb-nav-btn" id="left-tab-history" onclick="switchLeftTab('history')">
          <span>▤</span><span>Lịch sử &amp; Báo cáo</span>
        </button>
      </nav>

      <div class="sb-scroll">
        <!-- CONFIG -->
        <div id="left-pane-config" class="tab-pane active">
          <div class="sb-section">
            <div class="sb-section-label">Thiết lập chính</div>
            <div class="field">
              <label for="target_url">Mục tiêu kiểm thử (URL)</label>
              <input id="target_url" value="__DEFAULT_TARGET__" placeholder="http://127.0.0.1:8000" />
            </div>
            <div class="field">
              <label for="campaign">Phạm vi lỗ hổng</label>
              <select id="campaign">
                <option value="all">Tất cả lỗ hổng (OWASP)</option>
                <option value="sqli">SQL Injection</option>
                <option value="xss">XSS</option>
                <option value="traversal">Path Traversal</option>
                <option value="cmd">Command Injection</option>
                <option value="ssrf">SSRF</option>
                <option value="bola">BOLA / IDOR</option>
                <option value="ssti">SSTI</option>
                <option value="xxe">XXE</option>
                <option value="upload">File Upload</option>
                <option value="brute">Brute-Force</option>
              </select>
            </div>
            <div class="field">
              <label for="strategy">Chiến lược AI</label>
              <select id="strategy">
                <option value="dqn">AI thông minh (Dueling-DQN)</option>
                <option value="random">Thử ngẫu nhiên (Random)</option>
                <option value="static">Mẫu gốc (Static)</option>
              </select>
            </div>
            <div class="row-2">
              <div class="field">
                <label for="max_attempts">Số lượt thử / case</label>
                <input id="max_attempts" type="number" min="1" max="6" value="3" />
              </div>
              <div class="field">
                <label for="max_cases">Case tối đa</label>
                <input id="max_cases" type="number" min="1" max="30" value="12" title="Số test case tối đa trong campaign" />
              </div>
            </div>
            <div class="field">
              <label for="attack-source">Nguồn API</label>
              <select id="attack-source">
                <option value="auto">Tự quét</option>
                <option value="captured">Đã bắt gói</option>
              </select>
            </div>
            <div style="font-size:11px;color:var(--fg-muted);margin:-3px 0 8px">Mỗi case được thử tối đa số lượt ở trên; tổng case không vượt quá giới hạn này.</div>
            <button id="btn-attack" class="btn btn-primary">Bắt đầu vòng chạy</button>
            <div class="btn-row">
              <button id="btn-recon" class="btn">Quét API trước</button>
              <button id="btn-stop" class="btn" disabled>Dừng</button>
            </div>
          </div>

          <details class="acc">
            <summary>Tài khoản đăng nhập</summary>
            <div class="acc-body">
              <div class="field">
                <label for="auth_login">Đường dẫn login</label>
                <input id="auth_login" value="/api/v1/vulnerable/auth/login/" />
              </div>
              <div class="row-2">
                <div class="field">
                  <label for="auth_user">Tài khoản</label>
                  <input id="auth_user" placeholder="admin" />
                </div>
                <div class="field">
                  <label for="auth_pass">Mật khẩu</label>
                  <input id="auth_pass" type="password" placeholder="••••••" />
                </div>
              </div>
              <div class="field">
                <label for="auth_token">Bearer Token</label>
                <input id="auth_token" type="password" placeholder="JWT (nếu có)" />
              </div>
              <div class="field">
                <label for="auth_proxy_prefix">Proxy prefix</label>
                <input id="auth_proxy_prefix" value="/api/proxy" title="Để trống khi bắn thẳng :5000" />
              </div>
              <label class="check-row"><input id="crawl" type="checkbox" /> Quét thêm trang sau login</label>
            </div>
          </details>

          <details class="acc">
            <summary>Né WAF &amp; Kiểm chứng sâu</summary>
            <div class="acc-body">
              <div class="field">
                <label for="chain">Ghép chuỗi payload</label>
                <select id="chain">
                  <option value="auto">Tự động khi bị chặn</option>
                  <option value="off">Tắt (biến đổi đơn)</option>
                </select>
              </div>
              <label class="check-row"><input id="rotate_ua" type="checkbox" /> Xoay User-Agent</label>
              <label class="check-row"><input id="xff_rotate" type="checkbox" /> Xoay X-Forwarded-For (lab)</label>
              <div class="field">
                <label for="jitter_ms">Jitter ngẫu nhiên (ms)</label>
                <input id="jitter_ms" type="number" min="0" max="2000" step="50" value="0" />
              </div>
              <label class="check-row"><input id="blind" type="checkbox" /> SQLi Time-based blind</label>
              <label class="check-row"><input id="oob" type="checkbox" /> SSRF HTTP OOB callback</label>
              <div class="row-2">
                <div class="field">
                  <label for="oob_dns_domain">DNS OOB</label>
                  <input id="oob_dns_domain" placeholder="oob.example.com" />
                </div>
                <div class="field">
                  <label for="oob_dns_port">Port</label>
                  <input id="oob_dns_port" type="number" min="1" max="65535" value="53" />
                </div>
              </div>
            </div>
          </details>

          <details class="acc">
            <summary>Nghiệp vụ &amp; WebSocket</summary>
            <div class="acc-body">
              <div class="field">
                <label for="logic_endpoint">Endpoint nghiệp vụ</label>
                <input id="logic_endpoint" value="/api/v1/vulnerable/users/list/" />
              </div>
              <div class="row-2">
                <div class="field">
                  <label for="logic_method">Method</label>
                  <select id="logic_method" title="csrf/race/price/mass chỉ chạy trên POST/PUT/PATCH">
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                    <option value="PATCH">PATCH</option>
                  </select>
                </div>
                <div class="field">
                  <label for="logic_proxy_prefix">Prefix</label>
                  <input id="logic_proxy_prefix" value="/api/proxy" title="Để trống khi bắn thẳng :5000" />
                </div>
              </div>
              <div class="field">
                <label for="logic_csrf_token">CSRF Token</label>
                <input id="logic_csrf_token" type="password" placeholder="Tùy chọn" />
              </div>
              <button id="btn-logic" class="btn btn-sm" style="width:100%;margin-bottom:10px">Chạy test nghiệp vụ</button>
              <div class="field" style="margin-bottom:0">
                <label for="ws_url">WebSocket URL</label>
                <div style="display:flex;gap:5px">
                  <input id="ws_url" placeholder="ws://127.0.0.1:8000/ws/echo" />
                  <button id="btn-ws-probe" class="btn btn-sm" style="height:32px">Thử</button>
                </div>
              </div>
            </div>
          </details>


          <details class="acc" open>
            <summary>Công cụ chuẩn ngành (External Tools)</summary>
            <div class="acc-body">
              <div id="tools-list" style="font-size:12px;color:var(--fg-muted)">Đang kiểm tra công cụ đã cài...</div>
              <div class="row-2" style="margin-top:8px">
                <div class="field">
                  <label for="external_profile">Profile</label>
                  <select id="external_profile">
                    <option value="safe">An toàn (demo)</option>
                    <option value="full">Đầy đủ (+CVE)</option>
                  </select>
                </div>
                <div class="field">
                  <label for="external_timeout">Timeout (giây)</label>
                  <input id="external_timeout" type="number" min="10" max="600" value="180" />
                </div>
              </div>
              <div class="field">
                <label for="external_wordlist">Wordlist ffuf (trống = mặc định)</label>
                <input id="external_wordlist" placeholder="attack-lab/wordlists/api-common.txt" />
              </div>
              <label style="display:flex;gap:6px;align-items:center;font-size:12px;margin:6px 0">
                <input type="checkbox" id="external_compare_waf" /> Đối chiếu trinh sát qua WAF vs thẳng origin (Katana/ffuf)
              </label>
              <div class="field">
                <label for="external_origin_url">URL origin để đối chiếu (vd http://127.0.0.1:5000)</label>
                <input id="external_origin_url" placeholder="http://127.0.0.1:5000" />
              </div>
              <button id="btn-tools-run" class="btn btn-sm" style="width:100%">Chạy riêng công cụ đã chọn</button>
              <div style="font-size:11px;color:var(--fg-muted);margin-top:6px">
                Tick công cụ rồi bấm <b>Bắt đầu vòng chạy</b> để chạy kèm campaign, hoặc chạy riêng tại đây.
                Chưa cài thì xem lệnh cài trong tooltip. Cài nhanh: <span class="mono">attack-lab/tools/install-tools.ps1</span>
              </div>
            </div>
          </details>

          <details class="acc">
            <summary>Proxy bắt gói &amp; Nâng cao</summary>
            <div class="acc-body">
              <div class="field">
                <label>Proxy :<span class="mono">__PROXY_PORT__</span> (<b id="k-captured" class="mono">0</b> gói)</label>
                <div style="display:flex;gap:5px">
                  <button id="btn-open-proxy" class="btn btn-sm" style="flex:1">Mở</button>
                  <label for="har-file" class="btn btn-sm" style="flex:1;margin:0;cursor:pointer">Nhập .har</label>
                  <input id="har-file" type="file" accept=".har,.json" style="display:none" />
                  <button id="btn-clear-capture" class="btn btn-sm btn-ghost">Xóa</button>
                </div>
              </div>
              <div class="field">
                <label for="spec_url">OpenAPI URL</label>
                <input id="spec_url" placeholder="Tự động phát hiện" />
              </div>
              <div class="row-2">
                <div class="field">
                  <label for="payload_variants">Biến thể</label>
                  <input id="payload_variants" type="number" min="1" max="5" value="3" />
                </div>
                <div class="field">
                  <label for="concurrency">Song song</label>
                  <input id="concurrency" type="number" min="1" max="10" value="1" />
                </div>
              </div>
              <div class="row-2">
                <div class="field">
                  <label for="delay_ms">Nghỉ (ms)</label>
                  <input id="delay_ms" type="number" min="0" max="2000" step="50" value="0" />
                </div>
                <div class="field">
                  <label for="retries">Retry</label>
                  <input id="retries" type="number" min="0" max="3" value="1" />
                </div>
              </div>
              <div class="field" style="margin-bottom:0">
                <label for="red_api_key">Console API Key</label>
                <input id="red_api_key" type="password" placeholder="X-Red-API-Key" />
              </div>
            </div>
          </details>
        </div>

        <!-- HISTORY -->
        <div id="left-pane-history" class="tab-pane">
          <div class="sb-section">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
              <span class="sb-section-label" style="margin:0">Vòng đã lưu</span>
              <button id="btn-runs" class="btn btn-sm btn-ghost">Tải lại</button>
            </div>
            <div id="runs-list">
              <div class="empty" style="padding:16px 10px">Chưa có vòng chạy nào.</div>
            </div>
          </div>
        </div>
      </div>

      <div class="sb-footer">
        <span id="advisor-status"><span class="dot"></span>Kiểm tra AI...</span>
        <button class="btn btn-sm btn-ghost" id="btn-theme" onclick="toggleTheme()" title="Đổi giao diện Sáng / Tối">Tối</button>
      </div>
    </aside>

    <!-- MAIN WORKSPACE -->
    <div class="main">
      <header class="app-header">
        <div class="breadcrumb">
          <span class="bc-muted">Flows</span>
          <span class="bc-sep">/</span>
          <span class="bc-current" id="flow-heading">Vòng kiểm thử mới</span>
          <span class="badge" id="k-run-id-wrap" style="display:none"><span id="k-run-id" class="mono">-</span></span>
        </div>
        <div class="header-actions">
          <span class="status-chip"><span class="dot" id="state-dot"></span><span id="run-state">Sẵn sàng</span></span>
          <button id="btn-export-md" class="btn btn-sm">Tải .md</button>
          <button id="btn-export-json" class="btn btn-sm">Tải .json</button>
        </div>
      </header>

      <div class="split">
        <!-- CENTER: FLOW AUTOMATION & TASKS -->
        <section class="split-pane">
          <div class="split-top">
            <div class="tabs-list">
              <button class="tabs-trigger active" id="mid-tab-steps" onclick="switchMidTab('steps')">Automation</button>
              <button class="tabs-trigger" id="mid-tab-table" onclick="switchMidTab('table')">Requests</button>
            </div>
            <span class="bc-muted mono" style="font-size:11px" id="k-spec">-</span>
          </div>

          <div class="progress-bar-wrap">
            <div class="progress-track"><div class="progress-fill" id="progress-fill"></div></div>
            <span class="mono" id="progress-text">0 bước</span>
          </div>

          <div class="kpi-inline">
            <span>Đã gửi: <b id="k-sent">0</b></span>
            <span>Lỗ hổng: <b id="k-exploit" class="ok">0</b></span>
            <span>Vượt WAF: <b id="k-pass" class="info">0</b></span>
            <span>Bị chặn: <b id="k-blocked" class="bad">0</b></span>
            <span>429: <b id="k-429">0</b></span>
            <span>RTT: <b id="k-lat">0 ms</b></span>
          </div>

          <div class="pane-scroll">
            <div id="mid-pane-steps" class="tab-pane active">
              <div class="timeline" id="step-list">
                <div class="empty">
                  <b>Chưa có bước nào được chạy</b><br />
                  Chọn mục tiêu ở sidebar bên trái và bấm <b>Bắt đầu vòng chạy</b>.<br />
                  Từng bước AI thực thi sẽ nối tiếp theo dạng timeline tại đây.
                </div>
              </div>
            </div>

            <div id="mid-pane-table" class="tab-pane">
              <table>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Endpoint</th>
                    <th>Loại</th>
                    <th>Kỹ thuật</th>
                    <th>HTTP</th>
                    <th>RTT</th>
                    <th>Verdict</th>
                  </tr>
                </thead>
                <tbody id="probe-rows"></tbody>
              </table>
            </div>
          </div>
        </section>

        <!-- RIGHT: DETAIL & TOOLS / REPORT -->
        <section class="split-pane">
          <div class="split-top">
            <div class="tabs-list">
              <button class="tabs-trigger active" id="ins-tab-overview" onclick="switchInsTab('overview')">Tổng quan</button>
              <button class="tabs-trigger" id="ins-tab-exec" onclick="switchInsTab('exec')">Công cụ &amp; Lệnh</button>
              <button class="tabs-trigger" id="ins-tab-result" onclick="switchInsTab('result')">Kết quả</button>
              <button class="tabs-trigger" id="ins-tab-report" onclick="switchInsTab('report')">Báo cáo</button>
            </div>
          </div>

          <div class="pane-scroll">
            <div id="ins-pane-overview" class="tab-pane active">
              <div id="inspector">
                <div class="empty">Bấm vào một bước ở timeline bên trái để xem công cụ, lý do và kết luận.</div>
              </div>
            </div>
            <div id="ins-pane-exec" class="tab-pane">
              <div id="inspector-exec">
                <div class="empty">Chọn một bước để xem cấu hình đầu vào và lệnh <span class="mono">curl</span>.</div>
              </div>
            </div>
            <div id="ins-pane-result" class="tab-pane">
              <div id="inspector-result">
                <div class="empty">Chọn một bước để xem các lượt thử, xếp hạng AI (DQN) và phản hồi HTTP.</div>
              </div>
            </div>
            <div id="ins-pane-report" class="tab-pane">
              <div id="inspector-report">
                <div class="empty">Báo cáo bàn giao pentest sẽ tự động xuất và hiển thị tại đây sau khi vòng chạy kết thúc.</div>
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  </div>

  <script>
    let es = null;
    const probeMap = new Map();
    const stepList = [];
    const blindOobResults = [];
    let selectedStepIdx = -1;
    let currentRunId = null;
    let currentReportFiles = {};
    let currentFindings = [];

    function applyTheme(dark) {
      document.documentElement.classList.toggle("dark", dark);
      const btn = document.getElementById("btn-theme");
      if (btn) btn.textContent = dark ? "Sáng" : "Tối";
    }
    function toggleTheme() {
      const next = !document.documentElement.classList.contains("dark");
      try { localStorage.setItem("redteam_theme", next ? "dark" : "light"); } catch {}
      applyTheme(next);
    }
    try { applyTheme(localStorage.getItem("redteam_theme") === "dark"); } catch {}

    function _apiHeaders(extra = {}) {
      const headers = { ...extra };
      const apiKeyEl = document.getElementById("red_api_key");
      const apiKey = apiKeyEl ? apiKeyEl.value.trim() : "";
      if (apiKey) headers["X-Red-API-Key"] = apiKey;
      return headers;
    }

    function apiFetch(url, opts = {}) {
      return fetch(url, { ...opts, headers: _apiHeaders(opts.headers || {}) });
    }

    function esc(s) {
      return String(s ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
    }

    function switchLeftTab(name) {
      ["config", "history"].forEach(k => {
        document.getElementById("left-tab-" + k).classList.toggle("active", k === name);
        document.getElementById("left-pane-" + k).classList.toggle("active", k === name);
      });
      if (name === "history") loadRunsHistory();
    }

    function switchMidTab(name) {
      ["steps", "table"].forEach(k => {
        document.getElementById("mid-tab-" + k).classList.toggle("active", k === name);
        document.getElementById("mid-pane-" + k).classList.toggle("active", k === name);
      });
    }

    function switchInsTab(name) {
      ["overview", "exec", "result", "report"].forEach(k => {
        document.getElementById("ins-tab-" + k).classList.toggle("active", k === name);
        document.getElementById("ins-pane-" + k).classList.toggle("active", k === name);
      });
    }

    const STATUS_META = {
      done: ["Hoàn tất", "b-done", "st-done", "✓"],
      running: ["Đang chạy", "b-bypassed", "st-bypassed", "●"],
      finding: ["Phát hiện", "b-finding", "st-finding", "!"],
      bypassed: ["Vượt WAF", "b-bypassed", "st-bypassed", "↗"],
      blocked: ["Bị chặn", "b-blocked", "st-blocked", "×"],
      error: ["Lỗi", "b-error", "st-error", "!"],
      skipped: ["Bỏ qua", "b-done", "st-done", "−"],
    };

    const STAGE_LABELS = {
      auth: "Đăng nhập",
      recon: "Quét API",
      plan: "Lập kế hoạch",
      probe: "Kiểm thử",
      verify: "Kiểm chứng",
      chain: "Nối chuỗi",
      scan: "Quét công cụ ngoài",
      report: "Báo cáo",
    };

    function updateProgress(done = false) {
      const n = stepList.length;
      const pct = done ? 100 : (n ? Math.min(92, Math.round(n * 15)) : 0);
      document.getElementById("progress-fill").style.width = pct + "%";
      document.getElementById("progress-text").textContent = done ? `${n} bước · Hoàn tất` : `${n} bước`;
    }

    async function loadStatus() {
      try {
        const res = await apiFetch("/api/status");
        const d = await res.json();
        document.getElementById("advisor-status").innerHTML = d.dqn_available
          ? `<span class="dot"></span>DQN · ${esc(d.dqn_backend)}`
          : `<span class="dot" style="background:var(--warn)"></span>Fallback`;
      } catch {
        document.getElementById("advisor-status").innerHTML = `<span class="dot" style="background:var(--bad)"></span>Offline`;
      }
    }
    loadStatus();

    function selectedExternalTools() {
      return Array.from(document.querySelectorAll(".ext-tool:checked")).map(el => el.value);
    }

    async function loadToolsStatus() {
      const box = document.getElementById("tools-list");
      try {
        const res = await apiFetch("/api/tools/status");
        const d = await res.json();
        box.innerHTML = (d.tools || []).map(t => `
          <label class="check-row" title="${esc(t.installed ? (t.path + " " + (t.version || "")) : ("Cài: " + t.install_hint))}">
            <input type="checkbox" class="ext-tool" value="${esc(t.tool)}" ${t.runnable ? "" : "disabled"} />
            <span>${esc(t.label)}</span>
            <span class="badge ${t.installed ? "b-done" : "b-error"}" style="margin-left:auto">${t.installed ? "đã cài" : "chưa cài"}</span>
          </label>`).join("");
      } catch {
        box.textContent = "Không đọc được trạng thái công cụ.";
      }
    }
    loadToolsStatus();

    document.getElementById("btn-tools-run").onclick = async () => {
      const tools = selectedExternalTools();
      if (!tools.length) { document.getElementById("run-state").textContent = "Tick ít nhất 1 công cụ"; return; }
      const target_url = document.getElementById("target_url").value.trim();
      document.getElementById("run-state").textContent = "Đang chạy công cụ ngoài...";
      try {
        const authResult = await loginIfNeeded(target_url);
        const res = await apiFetch("/api/tools/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            target_url, tools,
            profile: document.getElementById("external_profile").value,
            wordlist: document.getElementById("external_wordlist").value.trim() || null,
            timeout_s: Number(document.getElementById("external_timeout").value) || 180,
            auth_session_id: authResult.ok ? authResult.session_id : null,
          }),
        });
        const d = await res.json();
        if (!res.ok) { document.getElementById("run-state").textContent = d.detail || "Lỗi chạy công cụ"; return; }
        (d.results || []).forEach(r => {
          const findings = r.findings || [];
          currentFindings.push(...findings);
          stepList.push({
            step_index: stepList.length + 1,
            stage: "scan", tool: r.tool,
            title: `Công cụ ngoài: ${r.tool}`,
            status: findings.length ? "finding" : (r.status === "ok" ? "done" : "error"),
            duration_ms: r.duration_ms || 0,
            reasoning: r.status === "ok" ? `${r.tool}: ${findings.length} finding, ${(r.endpoints || []).length} endpoint.` : (r.error || r.status),
            input: { target_url, command: (r.command_redacted || []).join(" ") },
            output: r, finding_count: findings.length,
          });
        });
        selectedStepIdx = stepList.length - 1;
        renderStepList(); updateProgress(true); selectStep(selectedStepIdx); renderReportTab();
        document.getElementById("run-state").textContent = "Công cụ ngoài xong";
      } catch (err) {
        document.getElementById("run-state").textContent = "Lỗi chạy công cụ";
      }
    };

    async function refreshCaptureCount() {
      try {
        const res = await apiFetch("/api/capture/list");
        const d = await res.json();
        document.getElementById("k-captured").textContent = d.count ?? 0;
      } catch {}
    }
    refreshCaptureCount();
    setInterval(refreshCaptureCount, 3000);

    document.getElementById("btn-open-proxy").onclick = async () => {
      const target_url = document.getElementById("target_url").value.trim();
      const res = await apiFetch("/api/capture/target", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_url }),
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        document.getElementById("run-state").textContent = d.detail || "Không mở được proxy";
        return;
      }
      const d = await res.json().catch(() => ({}));
      if (d.proxy_auth_url) window.open(d.proxy_auth_url, "_blank");
    };

    document.getElementById("btn-clear-capture").onclick = async () => {
      await apiFetch("/api/capture/clear", { method: "POST" });
      refreshCaptureCount();
    };

    document.getElementById("har-file").onchange = async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        const res = await apiFetch("/api/capture/import-har", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: text,
        });
        const d = await res.json();
        if (!res.ok) {
          document.getElementById("run-state").textContent = d.detail || "Lỗi nhập .har";
          return;
        }
        document.getElementById("k-captured").textContent = d.count ?? 0;
        document.getElementById("attack-source").value = "captured";
        document.getElementById("run-state").textContent = `Đã nhập ${d.imported} gói`;
      } catch {
        document.getElementById("run-state").textContent = "Lỗi đọc .har";
      } finally {
        e.target.value = "";
      }
    };

    function renderStepList(followTail = false) {
      const box = document.getElementById("step-list");
      if (!stepList.length) {
        box.innerHTML = `<div class="empty"><b>Chưa có bước nào được chạy</b><br />Chọn mục tiêu bên trái rồi bấm <b>Bắt đầu vòng chạy</b>.</div>`;
        return;
      }
      box.innerHTML = stepList.map((s, idx) => {
        const m = STATUS_META[s.status] || [s.status || "done", "b-done", "st-done", "✓"];
        const stageVi = STAGE_LABELS[s.stage] || s.stage;
        const sel = idx === selectedStepIdx ? " selected" : "";
        const ms = Math.round(Number(s.duration_ms || 0));
        const attempts = (s.output && Array.isArray(s.output.attempts)) ? s.output.attempts : [];
        const subHtml = attempts.length
          ? `<div class="tl-subtasks">${attempts.map(a => `
              <div class="tl-sub">
                <span class="tl-sub-left mono">Lượt ${esc(a.round || a.attempt)}: ${esc(a.action || "-")}</span>
                <span class="v-${esc(a.verdict)} mono" style="white-space:nowrap">${esc(a.status_code)} · ${esc(a.verdict)} · ${esc(Math.round(Number(a.latency_ms || 0)))}ms</span>
              </div>`).join("")}</div>`
          : "";
        const fromTool = (s.input && s.input.discovered_by) ? s.input.discovered_by : "";
        return `
          <div class="tl-item${sel}" onclick="selectStep(${idx})">
            <span class="tl-node ${m[2]}">${m[3]}</span>
            <div class="tl-card">
              <div class="tl-head">
                <span class="tl-title">${esc(s.title || stageVi)}</span>
                <span class="badge ${m[1]}">${esc(m[0])}</span>
              </div>
              <div class="tl-meta">
                <span>${esc(stageVi)}</span>
                <span>·</span>
                <span class="mono">${esc(s.tool || "-")}</span>
                ${fromTool ? `<span class="badge">từ ${esc(fromTool)}</span>` : ""}
                ${ms > 0 ? `<span>·</span><span class="mono">${esc(ms)} ms</span>` : ""}
              </div>
              ${s.reasoning ? `<div class="tl-reason">${esc(s.reasoning)}</div>` : ""}
              ${subHtml}
            </div>
          </div>
        `;
      }).join("");
      const sc = box.closest(".pane-scroll");
      if (followTail && sc) {
        sc.scrollTop = sc.scrollHeight;
      }
    }

    function selectStep(idx, keepTab = false) {
      selectedStepIdx = idx;
      renderStepList();
      const s = stepList[idx];
      if (!s) return;
      const m = STATUS_META[s.status] || [s.status || "done", "b-done", "st-done", "✓"];
      const stageVi = STAGE_LABELS[s.stage] || s.stage;

      document.getElementById("inspector").innerHTML = `
        <div class="card">
          <div class="card-title">
            <span>Bước ${esc(s.step_index || idx + 1)}: ${esc(s.title || stageVi)}</span>
            <span class="badge ${m[1]}">${esc(m[0])}</span>
          </div>
          <dl class="kv">
            <dt>Giai đoạn</dt><dd>${esc(stageVi)}</dd>
            <dt>Công cụ</dt><dd class="mono">${esc(s.tool || "-")}</dd>
            <dt>Thời gian</dt><dd class="mono">${esc(Math.round(Number(s.duration_ms || 0)))} ms</dd>
            <dt>Ghi chú AI</dt><dd>${esc(s.reasoning || "—")}</dd>
          </dl>
        </div>
      `;

      const pocCurl = (s.output && s.output.poc_curl) || "";
      document.getElementById("inspector-exec").innerHTML = `
        <div class="card">
          <div class="card-title">Đầu vào &amp; cấu hình</div>
          <pre>${esc(JSON.stringify(s.input || {}, null, 2))}</pre>
        </div>
        ${pocCurl ? `
        <div class="card">
          <div class="card-title">
            <span>Lệnh kiểm chứng (curl)</span>
            <button class="btn btn-sm" onclick="copyText(this)" data-copy="${esc(pocCurl)}">Sao chép</button>
          </div>
          <pre>${esc(pocCurl)}</pre>
        </div>` : ""}
      `;

      const out = s.output || {};
      let resHtml = "";
      if (Array.isArray(out.attempts) && out.attempts.length) {
        out.attempts.forEach(a => {
          const rankHtml = (a.dqn_rankings || []).slice(0, 4).map(r =>
            `<div class="mono" style="font-size:11px;color:${r.selected ? 'var(--fg)' : 'var(--fg-muted)'}">${r.selected ? "▸" : "·"} ${esc(r.action)} (Q=${esc(r.q_value)})</div>`
          ).join("");
          resHtml += `
            <div class="card">
              <div class="card-title">
                <span class="mono">#${esc(a.round || a.attempt)} ${esc(a.action)}</span>
                <span class="v-${esc(a.verdict)} mono" style="font-size:11.5px">${esc(a.status_code)} · ${esc(a.verdict)}</span>
              </div>
              <div class="mono" style="font-size:11px;color:var(--fg-muted)">${esc(a.payload)} · ${esc(a.latency_ms)} ms</div>
              ${a.response_preview ? `<pre>${esc(a.response_preview)}</pre>` : ""}
              ${rankHtml ? `<div style="margin-top:8px">${rankHtml}</div>` : ""}
            </div>
          `;
        });
      } else {
        resHtml = `<div class="card"><div class="card-title">Kết quả trả về</div><pre>${esc(JSON.stringify(out, null, 2))}</pre></div>`;
      }
      document.getElementById("inspector-result").innerHTML = resHtml;
      if (!keepTab) switchInsTab("overview");
    }

    function copyText(btn) {
      const txt = btn.getAttribute("data-copy") || "";
      if (navigator.clipboard && txt) {
        navigator.clipboard.writeText(txt).then(() => {
          const old = btn.textContent;
          btn.textContent = "Đã chép";
          setTimeout(() => { btn.textContent = old; }, 1200);
        });
      }
    }

    function renderReportTab() {
      const el = document.getElementById("inspector-report");
      const findings = currentFindings || [];
      let html = "";
      if (currentRunId) {
        html += `
          <div class="card">
            <div class="card-title">
              <span>Báo cáo vòng <span class="mono">${esc(currentRunId)}</span></span>
            </div>
            <div style="font-size:11.5px;color:var(--fg-2);line-height:1.6">
              <div>MD: <span class="mono">${esc(currentReportFiles.md || ("attack-lab/artifacts/reports/" + currentRunId + "/report.md"))}</span></div>
              <div>JSON: <span class="mono">${esc(currentReportFiles.json || ("attack-lab/artifacts/reports/" + currentRunId + "/report.json"))}</span></div>
            </div>
            <div class="btn-row" style="margin-top:10px">
              <a class="btn btn-sm" href="/api/runs/${encodeURIComponent(currentRunId)}/report?format=md">Tải .md</a>
              <a class="btn btn-sm" href="/api/runs/${encodeURIComponent(currentRunId)}/report?format=json">Tải .json</a>
            </div>
          </div>
        `;
      }
      if (!findings.length) {
        html += `<div class="empty">Chưa ghi nhận lỗ hổng hoặc điểm vượt WAF trong vòng này.</div>`;
      } else {
        html += findings.map((f, i) => `
          <div class="card">
            <div class="card-title">
              <span>${i + 1}. ${esc(f.title || f.family)}</span>
              <span class="badge b-sev-${esc(f.severity || 'LOW')}">${esc(f.severity || 'LOW')}</span>
            </div>
            <div style="font-size:11.5px;color:var(--fg-muted)">
              <span class="v-${esc(f.verdict)}">${esc(f.verdict)}</span> · ${f.confirmed ? "Đã xác nhận khai thác" : "Cần kiểm chứng thêm"}
            </div>
            ${f.remediation ? `<div style="margin-top:6px;font-size:12px;color:var(--fg-2)">${esc(f.remediation)}</div>` : ""}
            ${f.poc_curl ? `<pre>${esc(f.poc_curl)}</pre>` : ""}
          </div>
        `).join("");
      }
      el.innerHTML = html;
    }

    function showProbeDetail(p) {
      document.getElementById("inspector").innerHTML = `
        <div class="card">
          <div class="card-title">
            <span class="mono">${esc(p.method)} ${esc(p.endpoint)}</span>
            <span class="badge">${esc(p.status_code)}</span>
          </div>
          <dl class="kv">
            <dt>Request</dt><dd class="mono">#${esc(p.round)}</dd>
            <dt>Loại lỗi</dt><dd>${esc(p.family)}</dd>
            <dt>Kỹ thuật</dt><dd class="mono">${esc(p.action_id || p.action)}</dd>
            <dt>Kết quả</dt><dd><span class="v-${esc(p.verdict)}">${esc(p.verdict)}</span> · ${esc(p.latency_ms)} ms</dd>
          </dl>
        </div>
      `;
      document.getElementById("inspector-exec").innerHTML = `
        <div class="card"><div class="card-title">Payload</div><pre>${esc(p.payload_sent || "")}</pre></div>
        ${p.poc_curl ? `<div class="card"><div class="card-title">curl</div><pre>${esc(p.poc_curl)}</pre></div>` : ""}
      `;
      const ranks = (p.q_ranking || []).map(r => `${r.selected ? "▸" : "·"} ${r.action} (Q=${r.q_value})`).join("\\n");
      document.getElementById("inspector-result").innerHTML = `
        <div class="card"><div class="card-title">Phản hồi</div><pre>${esc(p.body_preview || "(rỗng)")}</pre></div>
        ${ranks ? `<div class="card"><div class="card-title">Xếp hạng AI (DQN)</div><pre>${esc(ranks)}</pre></div>` : ""}
      `;
      switchInsTab("overview");
    }

    function setAttackRunning(running) {
      document.getElementById("btn-attack").disabled = running;
      document.getElementById("btn-recon").disabled = running;
      document.getElementById("btn-stop").disabled = !running;
      document.getElementById("state-dot").style.background = running ? "var(--info)" : "var(--ok)";
    }

    function resetKpis() {
      ["k-sent", "k-exploit", "k-pass", "k-blocked", "k-429"].forEach(id => {
        document.getElementById(id).textContent = "0";
      });
      document.getElementById("k-lat").textContent = "0 ms";
      document.getElementById("k-spec").textContent = "-";
      document.getElementById("k-run-id-wrap").style.display = "none";
      document.getElementById("probe-rows").innerHTML = "";
      probeMap.clear();
      stepList.length = 0;
      blindOobResults.length = 0;
      selectedStepIdx = -1;
      currentRunId = null;
      currentReportFiles = {};
      currentFindings = [];
      renderStepList();
      renderReportTab();
      updateProgress(false);
    }

    async function loginIfNeeded(target_url) {
      const auth_user = document.getElementById("auth_user").value.trim();
      const auth_pass = document.getElementById("auth_pass").value;
      const auth_token = document.getElementById("auth_token").value.trim();
      const auth_login = document.getElementById("auth_login").value.trim();
      const proxy_prefix = document.getElementById("auth_proxy_prefix").value.trim();
      if (!(auth_user || auth_pass || auth_token)) return { ok: true, session_id: null };
      document.getElementById("run-state").textContent = "Đang đăng nhập...";
      const loginRes = await apiFetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_url, login_path: auth_login, username: auth_user, password: auth_pass, token: auth_token || null, proxy_prefix }),
      });
      const loginData = await loginRes.json().catch(() => ({}));
      if (!loginRes.ok) return { ok: false, detail: loginData.detail || "Đăng nhập thất bại" };
      return { ok: true, session_id: loginData.session_id };
    }

    document.getElementById("btn-stop").onclick = () => {
      if (es) { es.close(); es = null; }
      setAttackRunning(false);
      document.getElementById("run-state").textContent = "Đã dừng";
    };

    document.getElementById("btn-recon").onclick = async () => {
      const target_url = document.getElementById("target_url").value.trim();
      const spec_url = document.getElementById("spec_url").value.trim();
      const campaign = document.getElementById("campaign").value;
      const payload_variants = Math.max(1, Math.min(5, parseInt(document.getElementById("payload_variants").value || "3", 10) || 3));
      const max_cases = Math.max(1, Math.min(30, parseInt(document.getElementById("max_cases").value || "12", 10) || 12));
      const crawl = document.getElementById("crawl").checked;
      document.getElementById("run-state").textContent = "Đang quét API...";
      document.getElementById("flow-heading").textContent = `Recon · ${target_url}`;
      try {
        const authResult = await loginIfNeeded(target_url);
        if (!authResult.ok) {
          document.getElementById("run-state").textContent = "Lỗi đăng nhập";
          document.getElementById("inspector").innerHTML = `<div class="card" style="color:var(--bad)">${esc(authResult.detail)}</div>`;
          return;
        }
        const res = await apiFetch("/api/recon", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target_url, spec_url: spec_url || null, campaign, payload_variants, max_cases, crawl, auth_session_id: authResult.session_id}),
        });
        const d = await res.json();
        if (!res.ok) {
          document.getElementById("run-state").textContent = "Quét thất bại";
          document.getElementById("inspector").innerHTML = `<div class="card" style="color:var(--bad)">${esc(d.detail || "Recon failed")}</div>`;
          return;
        }
        document.getElementById("k-spec").textContent = d.spec_source;
        const casesSelected = d.cases_selected ?? Math.min(d.cases_synthesized || 0, max_cases);
        document.getElementById("run-state").textContent = `${d.endpoints_discovered} API · ${casesSelected}/${d.cases_synthesized} case được chọn`;
        stepList.length = 0;
        stepList.push({
          step_index: 1,
          stage: "recon",
          tool: crawl ? "Crawler + APIReconAgent" : "APIReconAgent",
          title: "Quét bản đồ API mục tiêu",
          status: "done",
          duration_ms: 0,
          reasoning: `Phát hiện ${d.endpoints_discovered} endpoint, tạo ${d.cases_synthesized} case và chọn tối đa ${max_cases} case để chạy.`,
          input: { target_url, campaign, crawl, max_cases },
          output: d,
          finding_count: 0,
        });
        selectedStepIdx = 0;
        renderStepList();
        updateProgress(true);
        selectStep(0);
      } catch (err) {
        document.getElementById("run-state").textContent = "Lỗi quét API";
        document.getElementById("inspector").innerHTML = `<div class="card" style="color:var(--bad)">${esc(err)}</div>`;
      }
    };

    document.getElementById("btn-attack").onclick = async () => {
      if (es) { es.close(); es = null; }
      resetKpis();
      const target_url = document.getElementById("target_url").value.trim();
      const spec_url = document.getElementById("spec_url").value.trim();
      const strategy = document.getElementById("strategy").value;
      const campaign = document.getElementById("campaign").value;
      const max_attempts = document.getElementById("max_attempts").value;
      const max_cases = Math.max(1, Math.min(30, parseInt(document.getElementById("max_cases").value || "12", 10) || 12));
      const delay_ms = document.getElementById("delay_ms").value;
      const source = document.getElementById("attack-source").value;
      const chain = document.getElementById("chain").value;
      const rotate_ua = document.getElementById("rotate_ua").checked;
      const xff_rotate = document.getElementById("xff_rotate").checked;
      const jitter_ms = document.getElementById("jitter_ms").value;
      const blind = document.getElementById("blind").checked;
      const oob = document.getElementById("oob").checked;
      const crawl = document.getElementById("crawl").checked;
      const payload_variants = Math.max(1, Math.min(5, parseInt(document.getElementById("payload_variants").value || "3", 10) || 3));
      const retries = Math.max(0, Math.min(3, parseInt(document.getElementById("retries").value || "1", 10) || 0));
      const concurrency = Math.max(1, Math.min(10, parseInt(document.getElementById("concurrency").value || "1", 10) || 1));
      const oob_dns_domain = document.getElementById("oob_dns_domain").value.trim();
      const oob_dns_port = Math.max(1, Math.min(65535, parseInt(document.getElementById("oob_dns_port").value || "53", 10) || 53));

      document.getElementById("flow-heading").textContent = `${campaign.toUpperCase()} · ${target_url}`;

      let auth_session_id = null;
      try {
        const authResult = await loginIfNeeded(target_url);
        if (!authResult.ok) {
          document.getElementById("run-state").textContent = "Lỗi đăng nhập";
          document.getElementById("inspector").innerHTML = `<div class="card" style="color:var(--bad)">${esc(authResult.detail)}</div>`;
          return;
        }
        auth_session_id = authResult.session_id;
      } catch (err) {
        document.getElementById("run-state").textContent = "Lỗi đăng nhập";
        document.getElementById("inspector").innerHTML = `<div class="card" style="color:var(--bad)">${esc(err)}</div>`;
        return;
      }

      const tokenBody = {
        target_url, strategy, campaign,
        max_attempts: Number(max_attempts) || 3,
        max_cases,
        delay_ms: Number(delay_ms) || 0,
        source, chain, rotate_ua, xff_rotate,
        jitter_ms: Number(jitter_ms) || 0,
        blind, oob, auth_session_id, crawl,
        payload_variants, retries, concurrency, oob_dns_domain, oob_dns_port,
        external_tools: selectedExternalTools(),
        external_profile: document.getElementById("external_profile").value,
        external_wordlist: document.getElementById("external_wordlist").value.trim() || null,
        external_timeout_s: Number(document.getElementById("external_timeout").value) || 180,
        external_compare_waf: document.getElementById("external_compare_waf").checked,
        external_origin_url: document.getElementById("external_origin_url").value.trim() || null,
      };
      if (spec_url) tokenBody.spec_url = spec_url;

      let stream_token = null;
      try {
        const tokRes = await apiFetch("/api/attack/token", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(tokenBody),
        });
        const tokData = await tokRes.json().catch(() => ({}));
        if (!tokRes.ok || !tokData.stream_token) {
          document.getElementById("run-state").textContent = "Lỗi tạo phiên";
          document.getElementById("inspector").innerHTML = `<div class="card" style="color:var(--bad)">${esc(tokData.detail || "Lỗi stream token")}</div>`;
          return;
        }
        stream_token = tokData.stream_token;
      } catch {
        document.getElementById("run-state").textContent = "Lỗi kết nối";
        return;
      }

      setAttackRunning(true);
      document.getElementById("run-state").textContent = "Đang chạy...";
      es = new EventSource(`/api/attack/stream?stream_token=${encodeURIComponent(stream_token)}`);

      es.addEventListener("start", (ev) => {
        const d = JSON.parse(ev.data);
        window.__evalRunMeta = { target_url: d.target_url, strategy: d.strategy, campaign: d.campaign, spec_source: d.recon.spec_source };
        document.getElementById("k-spec").textContent = `${d.recon.spec_source} (${d.recon.cases_selected} case)`;
      });

      es.addEventListener("step", (ev) => {
        const s = JSON.parse(ev.data);
        const existingIdx = s.step_key ? stepList.findIndex(item => item.step_key === s.step_key) : -1;
        const sc = document.getElementById("step-list").closest(".pane-scroll");
        const wasNearBottom = sc && sc.scrollHeight - sc.scrollTop - sc.clientHeight < 80;
        let idx = existingIdx;
        if (existingIdx >= 0) {
          stepList[existingIdx] = s;
        } else {
          stepList.push(s);
          idx = stepList.length - 1;
        }
        renderStepList(existingIdx < 0 && wasNearBottom);
        updateProgress(false);
        if (selectedStepIdx < 0) {
          selectStep(0, true);
        } else if (selectedStepIdx === idx) {
          selectStep(idx, true);
        }
        if (s.status === "running") {
          document.getElementById("run-state").textContent = s.title || "Đang chạy...";
        }
        if (s.finding_count > 0 && s.stage === "probe" && s.output) {
          const confirmed = Boolean(s.output.confirmed || s.output.verdict === "EXPLOITED" || s.output.verdict === "BYPASSED_REDACTED");
          currentFindings.push({
            title: s.title,
            family: (s.input && s.input.family) || "",
            severity: confirmed ? "HIGH" : "MEDIUM",
            verdict: s.output.verdict || "",
            confirmed,
            poc_curl: s.output.poc_curl || "",
            remediation: s.reasoning || "",
          });
          renderReportTab();
        }
        if (s.stage === "report" && s.output && s.output.run_id) {
          currentRunId = s.output.run_id;
          currentReportFiles = s.output.report_files || {};
          document.getElementById("k-run-id-wrap").style.display = "inline-flex";
          document.getElementById("k-run-id").textContent = "#" + currentRunId;
          renderReportTab();
        }
      });

      es.addEventListener("probe", (ev) => {
        const p = JSON.parse(ev.data);
        probeMap.set(p.round, p);
        const s = p.summary || {};
        document.getElementById("k-sent").textContent = s.sent ?? 0;
        document.getElementById("k-exploit").textContent = s.exploited ?? 0;
        document.getElementById("k-pass").textContent = s.passed_waf ?? 0;
        document.getElementById("k-blocked").textContent = s.blocked ?? 0;
        document.getElementById("k-429").textContent = s.rate_limited ?? 0;
        document.getElementById("k-lat").textContent = `${s.avg_latency_ms ?? 0} ms`;

        const tr = document.createElement("tr");
        tr.onclick = () => showProbeDetail(p);
        tr.innerHTML = `
          <td class="mono">${esc(p.round)}</td>
          <td class="mono"><b>${esc(p.method)}</b> ${esc(p.endpoint)}</td>
          <td>${esc(p.family)}</td>
          <td class="mono">${esc(p.action_id || p.action)}</td>
          <td class="mono">${esc(p.status_code)}</td>
          <td class="mono">${esc(p.latency_ms)} ms</td>
          <td class="v-${esc(p.verdict)}">${esc(p.verdict)}${p.confirmed ? " ✓" : ""}</td>
        `;
        document.getElementById("probe-rows").appendChild(tr);
      });

      es.addEventListener("auth", (ev) => {
        const d = JSON.parse(ev.data);
        const line = `Auth: logged_in=${d.logged_in} has_token=${d.has_token}`;
        document.getElementById("inspector").innerHTML += `<div><b>Auth</b></div><pre>${esc(line)}</pre>`;
      });
      es.addEventListener("blind", (ev) => {
        const d = JSON.parse(ev.data);
        blindOobResults.push({ kind: "blind", family: d.family, endpoint: d.endpoint, confirmed: d.confirmed, baseline_ms: d.baseline_ms, delay_s: d.delay_s });
        const line = `Blind ${d.family} ${d.endpoint}: ${d.confirmed ? "CONFIRMED" : "not confirmed"} (baseline ${d.baseline_ms} ms, delay ${d.delay_s}s)`;
        document.getElementById("inspector").innerHTML += `<div><b>Time-based blind</b></div><pre>${esc(line)}</pre>`;
      });
      es.addEventListener("oob", (ev) => {
        const d = JSON.parse(ev.data);
        blindOobResults.push({ kind: "oob", family: d.family, endpoint: d.endpoint, hit: d.hit, callback_url: d.callback_url || null });
        const line = `OOB ${d.family} ${d.endpoint}: ${d.hit ? "HIT " + d.callback_url : "no hit"}`;
        document.getElementById("inspector").innerHTML += `<div><b>OOB callback</b></div><pre>${esc(line)}</pre>`;
      });
      es.addEventListener("dns_oob", (ev) => {
        const d = JSON.parse(ev.data);
        blindOobResults.push({ kind: "dns_oob", family: d.family, endpoint: d.endpoint, hit: d.hit, dns_name: d.dns_name || null });
        const line = `DNS OOB ${d.family} ${d.endpoint}: ${d.hit ? "HIT " + d.dns_name : "no hit"}`;
        document.getElementById("inspector").innerHTML += `<div><b>DNS OOB</b></div><pre>${esc(line)}</pre>`;
      });

      es.addEventListener("done", (ev) => {
        try {
          const doneData = JSON.parse(ev.data);
          window.__evalSummary = doneData;
          if (doneData.run_id) {
            currentRunId = doneData.run_id;
            currentReportFiles = doneData.report_files || {};
            document.getElementById("k-run-id-wrap").style.display = "inline-flex";
            document.getElementById("k-run-id").textContent = "#" + currentRunId;
          }
        } catch {}
        document.getElementById("run-state").textContent = "Hoàn tất";
        setAttackRunning(false);
        updateProgress(true);
        renderReportTab();
        if (es) { es.close(); es = null; }
      });

      es.onerror = () => {
        document.getElementById("run-state").textContent = "Ngắt kết nối";
        setAttackRunning(false);
        if (es) { es.close(); es = null; }
      };
    };

    async function loadRunsHistory() {
      const listEl = document.getElementById("runs-list");
      try {
        const res = await apiFetch("/api/runs");
        const d = await res.json();
        const runs = d.runs || [];
        if (!runs.length) {
          listEl.innerHTML = `<div class="empty" style="padding:16px 10px">Chưa có vòng chạy nào.</div>`;
          return;
        }
        listEl.innerHTML = runs.map(r => `
          <div class="run-row${r.run_id === currentRunId ? ' active' : ''}" onclick="openSavedRun('${esc(r.run_id)}')">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
              <b class="mono" style="font-size:11.5px">#${esc(r.run_id)}</b>
              <span class="badge ${r.n_findings > 0 ? 'b-finding' : ''}">${esc(r.n_findings ?? 0)} lỗi</span>
            </div>
            <div style="font-size:11px;color:var(--fg-muted);margin-top:2px">
              ${esc(r.campaign)} · ${esc(r.mode)} · ${esc(r.n_steps ?? 0)} bước
            </div>
          </div>
        `).join("");
      } catch (err) {
        listEl.innerHTML = `<div class="empty" style="color:var(--bad)">${esc(err)}</div>`;
      }
    }

    async function openSavedRun(runId) {
      try {
        const res = await apiFetch(`/api/runs/${encodeURIComponent(runId)}`);
        const d = await res.json();
        if (!res.ok) {
          document.getElementById("run-state").textContent = d.detail || "Không mở được";
          return;
        }
        currentRunId = d.run_id;
        currentReportFiles = d.report_files || {};
        currentFindings = d.findings || [];
        const s = d.summary || {};
        document.getElementById("k-sent").textContent = s.sent ?? 0;
        document.getElementById("k-exploit").textContent = s.exploited ?? 0;
        document.getElementById("k-pass").textContent = s.passed_waf ?? 0;
        document.getElementById("k-blocked").textContent = s.blocked ?? 0;
        document.getElementById("k-429").textContent = s.rate_limited ?? 0;
        document.getElementById("k-lat").textContent = `${s.avg_latency_ms ?? 0} ms`;
        document.getElementById("k-spec").textContent = `${d.campaign} (${d.mode})`;
        document.getElementById("flow-heading").textContent = `${d.campaign.toUpperCase()} · ${d.target_url}`;
        document.getElementById("k-run-id-wrap").style.display = "inline-flex";
        document.getElementById("k-run-id").textContent = "#" + d.run_id;
        stepList.length = 0;
        (d.steps || []).forEach(st => stepList.push(st));
        selectedStepIdx = stepList.length ? 0 : -1;
        renderStepList();
        updateProgress(true);
        if (selectedStepIdx >= 0) selectStep(0);
        renderReportTab();
        switchInsTab("report");
        loadRunsHistory();
        document.getElementById("run-state").textContent = `Đang xem #${d.run_id}`;
      } catch {
        document.getElementById("run-state").textContent = "Lỗi tải vòng chạy";
      }
    }

    document.getElementById("btn-runs").onclick = loadRunsHistory;

    document.getElementById("btn-ws-probe").onclick = async () => {
      const ws_url = document.getElementById("ws_url").value.trim();
      if (!ws_url) { document.getElementById("run-state").textContent = "Nhập ws:// trước"; return; }
      document.getElementById("run-state").textContent = "Đang thử WS...";
      try {
        const res = await apiFetch("/api/ws/probe", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ws_url, payload: "PBL6_WS_PROBE" }),
        });
        const d = await res.json();
        stepList.push({
          step_index: stepList.length + 1,
          stage: "probe",
          tool: "WebSocket Probe",
          title: `WebSocket: ${ws_url}`,
          status: res.ok && d.connected ? "done" : "error",
          duration_ms: 0,
          reasoning: d.connected ? "Kết nối thành công và đã nhận phản hồi." : (d.detail || d.error || "Kết nối thất bại."),
          input: { ws_url },
          output: d,
          finding_count: 0,
        });
        selectedStepIdx = stepList.length - 1;
        renderStepList();
        updateProgress(false);
        selectStep(selectedStepIdx);
        document.getElementById("run-state").textContent = d.connected ? "WS OK" : "WS lỗi";
      } catch {
        document.getElementById("run-state").textContent = "Lỗi WS";
      }
    };

    document.getElementById("btn-logic").onclick = async () => {
      const target_url = document.getElementById("target_url").value.trim();
      const endpoint = document.getElementById("logic_endpoint").value.trim() || "/api/v1/vulnerable/users/list/";
      const method = document.getElementById("logic_method").value || "GET";
      const proxy_prefix = document.getElementById("logic_proxy_prefix").value.trim();
      const token = document.getElementById("auth_token").value.trim() || null;
      const csrf_token = document.getElementById("logic_csrf_token").value.trim() || null;
      const runState = document.getElementById("run-state");
      runState.textContent = "Đang test nghiệp vụ...";
      try {
        const res = await apiFetch("/api/logic/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target_url, endpoint, method, proxy_prefix, tests: ["jwt", "csrf", "race", "price", "mass_assignment"], concurrency: 10, token, csrf_token }),
        });
        const rawText = await res.text();
        let d = {};
        try { d = JSON.parse(rawText); } catch { d = { detail: rawText.slice(0, 300) }; }
        if (!res.ok) {
          runState.textContent = `Lỗi HTTP ${res.status}`;
          document.getElementById("inspector").innerHTML = `<div class="card" style="color:var(--bad)">${esc(d.detail || rawText)}</div>`;
          return;
        }
        const nFind = (d.findings || []).length;
        runState.textContent = `Nghiệp vụ: ${nFind} phát hiện`;
        stepList.push({
          step_index: stepList.length + 1,
          stage: "verify",
          tool: "LogicExploitEngine",
          title: `Nghiệp vụ: ${method} ${endpoint}`,
          status: nFind > 0 ? "finding" : "done",
          duration_ms: 0,
          reasoning: `Đã kiểm tra JWT/CSRF/Race/Giá/Mass Assignment — ${nFind} phát hiện.`,
          input: { target_url, endpoint, method, proxy_prefix },
          output: d,
          finding_count: nFind,
        });
        selectedStepIdx = stepList.length - 1;
        renderStepList();
        updateProgress(false);
        selectStep(selectedStepIdx);
      } catch (err) {
        runState.textContent = "Lỗi test nghiệp vụ";
        document.getElementById("inspector").innerHTML = `<div class="card" style="color:var(--bad)">${esc(err)}</div>`;
      }
    };

    function buildEvalReport() {
      const rows = Array.from(probeMap.values()).map(p => ({
        round: p.round,
        endpoint: `${p.method} ${p.endpoint}`,
        family: p.family,
        action_id: p.action_id,
        status_code: p.status_code,
        baseline_status: p.baseline_status || 0,
        latency_ms: p.latency_ms,
        verdict: p.verdict,
        confirmed: p.confirmed || false,
        poc_curl: p.poc_curl || null,
      }));
      const summary = window.__evalSummary || {
        sent: rows.length,
        blocked: rows.filter(r => r.verdict === "BLOCKED").length,
        rate_limited: rows.filter(r => r.verdict === "RATE_LIMITED").length,
        passed_waf: rows.filter(r => r.verdict === "PASSED_WAF").length,
        exploited: rows.filter(r => r.verdict === "EXPLOITED").length,
        avg_latency_ms: 0,
      };
      return {
        meta: window.__evalRunMeta || { target_url: document.getElementById("target_url").value.trim() },
        run_id: currentRunId,
        summary,
        steps: stepList,
        findings: currentFindings,
        results: rows,
        blind_oob: blindOobResults,
      };
    }

    function downloadTextFile(filename, content, mime) {
      const blob = new Blob([content], { type: mime });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }

    document.getElementById("btn-export-json").onclick = () => {
      if (currentRunId) {
        window.location.href = `/api/runs/${encodeURIComponent(currentRunId)}/report?format=json`;
        return;
      }
      downloadTextFile("redteam_report.json", JSON.stringify(buildEvalReport(), null, 2), "application/json");
    };

    document.getElementById("btn-export-md").onclick = () => {
      if (currentRunId) {
        window.location.href = `/api/runs/${encodeURIComponent(currentRunId)}/report?format=md`;
        return;
      }
      const rep = buildEvalReport();
      const s = rep.summary;
      const lines = [
        "# Báo cáo AI Red Team",
        "- Mục tiêu: " + (rep.meta.target_url || ""),
        "- Tổng request: " + (s.sent || 0) + " | Lỗ hổng: " + (s.exploited || 0) + " | Vượt WAF: " + (s.passed_waf || 0) + " | Bị chặn: " + (s.blocked || 0),
        "",
        "| Bước | Công cụ | Trạng thái | Ghi chú |",
        "| :---: | :--- | :---: | :--- |",
        ...(rep.steps || []).map(st => "| " + st.step_index + " | " + st.tool + " | " + st.status + " | " + (st.reasoning || "") + " |"),
      ];
      const pocLines = rep.results.filter(r => r.poc_curl).map(r => "### Round " + r.round + " — " + r.endpoint + "\\n```sh\\n" + r.poc_curl + "\\n```");
      if (rep.blind_oob && rep.blind_oob.length) {
        lines.push("", "## Blind / OOB verification", "", ...rep.blind_oob.map(b => "- " + (b.kind === "blind" ? `Blind ${b.family} ${b.endpoint}: ${b.confirmed ? "CONFIRMED" : "not confirmed"} (baseline ${b.baseline_ms} ms)` : b.kind === "dns_oob" ? `DNS OOB ${b.family} ${b.endpoint}: ${b.hit ? "HIT " + b.dns_name : "no hit"}` : `OOB ${b.family} ${b.endpoint}: ${b.hit ? "HIT " + b.callback_url : "no hit"}`)));
      }
      if (pocLines.length) lines.push("", "## Proof-of-Concept (curl)", "", ...pocLines);
      downloadTextFile("redteam_report.md", lines.join("\\n"), "text/markdown");
    };
  </script>
</body>
</html>
"""
