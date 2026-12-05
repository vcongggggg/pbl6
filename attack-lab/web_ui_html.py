"""HTML/CSS/JS template for the Red Team Black-Box Pentest Console (:8080)."""

from __future__ import annotations

CONSOLES_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Red Team Black-Box Pentest Console</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      background: #090b10; color: #e2e8f0; height: 100vh; display: flex; flex-direction: column;
    }
    header {
      padding: 12px 18px; background: #111520; border-bottom: 1px solid #232a3b;
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; color: #fb7185; font-size: 14px; }
    .pill { font-size: 11px; padding: 3px 8px; border-radius: 6px; background: #1e1b2e; color: #fda4af; border: 1px solid #881337; }
    .controls {
      padding: 12px 18px; background: #0f131d; border-bottom: 1px solid #1e2433;
      display: grid; grid-template-columns: 1.8fr 1.4fr 1fr 0.9fr 0.55fr 0.65fr auto auto auto; gap: 8px; align-items: end;
    }
    label { display: block; font-size: 10px; color: #94a3b8; margin-bottom: 4px; text-transform: uppercase; }
    input, select {
      width: 100%; padding: 7px 9px; border-radius: 6px; border: 1px solid #2d3748;
      background: #07090e; color: #f8fafc; font-family: inherit; font-size: 12px;
    }
    button {
      padding: 8px 14px; border-radius: 6px; border: 1px solid transparent; cursor: pointer;
      font-family: inherit; font-size: 12px; font-weight: 700;
    }
    .btn-recon { background: #1e293b; color: #38bdf8; border-color: #0369a1; }
    .btn-attack { background: #9f1239; color: #fff; border-color: #fb7185; }
    .btn-stop { background: #334155; color: #cbd5e1; }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    .capture-bar {
      padding: 8px 18px; background: #0c101a; border-bottom: 1px solid #1e2433;
      display: flex; align-items: center; justify-content: space-between; gap: 10px; font-size: 11px; flex-wrap: wrap;
    }
    .capture-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .btn-sm { padding: 5px 10px; font-size: 11px; border-radius: 5px; }
    .kpis {
      display: flex; gap: 10px; padding: 10px 18px; background: #0b0e16; border-bottom: 1px solid #1e2433; font-size: 12px;
    }
    .kpi { padding: 5px 10px; background: #131826; border: 1px solid #242c40; border-radius: 6px; }
    main { flex: 1; display: grid; grid-template-columns: 1.8fr 1fr; gap: 12px; padding: 12px 18px; min-height: 0; }
    .panel {
      background: #0f131d; border: 1px solid #1f2637; border-radius: 8px; display: flex; flex-direction: column; min-height: 0;
    }
    .panel-title {
      padding: 9px 12px; border-bottom: 1px solid #1f2637; font-size: 11px; font-weight: 700; color: #cbd5e1;
      display: flex; justify-content: space-between;
    }
    .scroll { flex: 1; overflow: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 11px; }
    th, td { padding: 7px 9px; border-bottom: 1px solid #1a2030; text-align: left; vertical-align: top; }
    th { position: sticky; top: 0; background: #131826; color: #94a3b8; font-size: 10px; text-transform: uppercase; }
    tr:hover { background: #161c2c; cursor: pointer; }
    .v-EXPLOITED, .v-BYPASSED_REDACTED, .v-BYPASSED { color: #34d399; font-weight: 700; }
    .v-PASSED_WAF { color: #38bdf8; font-weight: 700; }
    .v-BLOCKED { color: #fb7185; font-weight: 700; }
    .v-RATE_LIMITED { color: #fbbf24; font-weight: 700; }
    .v-REJECTED, .v-NOT_FOUND, .v-SERVER_ERROR, .v-NETWORK_ERROR { color: #94a3b8; }
    .detail-box { padding: 12px; font-size: 11px; space-y: 8px; }
    pre {
      background: #07090e; border: 1px solid #1e2433; border-radius: 6px; padding: 8px;
      white-space: pre-wrap; word-break: break-word; font-size: 11px; max-height: 180px; overflow: auto;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span>RED TEAM // BLACK-BOX PENTEST CONSOLE</span>
      <span class="pill">Blind Attacker View (HTTP Only)</span>
    </div>
    <div id="advisor-status" style="font-size:11px;color:#94a3b8">Checking DQN model...</div>
  </header>

  <section class="controls">
    <div>
      <label>Target URL (HTTP Endpoint / Proxy)</label>
      <input id="target_url" value="__DEFAULT_TARGET__" placeholder="http://127.0.0.1:8000" />
    </div>
    <div>
      <label>OpenAPI Spec URL (Optional)</label>
      <input id="spec_url" placeholder="Auto-detect /swagger/v1/swagger.json" />
    </div>
    <div>
      <label>Strategy</label>
      <select id="strategy">
        <option value="dqn">Dueling-DQN (74-D)</option>
        <option value="random">Random Mutator</option>
        <option value="static">Static Replay</option>
      </select>
    </div>
    <div>
      <label>Campaign</label>
      <select id="campaign">
        <option value="all">All OWASP</option>
        <option value="sqli">SQLi</option>
        <option value="xss">XSS</option>
        <option value="traversal">Path Traversal</option>
        <option value="cmd">Command Injection</option>
        <option value="ssrf">SSRF</option>
        <option value="bola">BOLA</option>
        <option value="ssti">SSTI</option>
        <option value="xxe">XXE</option>
        <option value="upload">File Upload</option>
        <option value="brute">Brute-Force</option>
      </select>
    </div>
    <div>
      <label>Attempts</label>
      <input id="max_attempts" type="number" min="1" max="6" value="3" />
    </div>
    <div>
      <label>Delay (ms)</label>
      <input id="delay_ms" type="number" min="0" max="2000" step="50" value="0" />
    </div>
    <button id="btn-recon" class="btn-recon">Recon Target</button>
    <button id="btn-attack" class="btn-attack">Launch Attack</button>
    <button id="btn-stop" class="btn-stop" disabled>Stop</button>
  </section>

  <section class="controls" style="grid-template-columns: 1fr 1fr 1fr 1fr 1fr; border-bottom: 1px solid #1e2433;">
    <div>
      <label>Chaining</label>
      <select id="chain">
        <option value="auto">Auto (chain khi chặn liên tiếp)</option>
        <option value="off">Off (chỉ đột biến đơn)</option>
      </select>
    </div>
    <div>
      <label>Stealth</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="rotate_ua" type="checkbox" style="width:auto" /> Xoay User-Agent</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="xff_rotate" type="checkbox" style="width:auto" /> Xoay X-Forwarded-For (lab)</label>
    </div>
    <div>
      <label>Jitter (ms)</label>
      <input id="jitter_ms" type="number" min="0" max="2000" step="50" value="0" />
    </div>
    <div>
      <label>Kiểm chứng mù</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="blind" type="checkbox" style="width:auto" /> Time-based blind (SQLi)</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="oob" type="checkbox" style="width:auto" /> OOB callback (SSRF)</label>
    </div>
    <div>
      <label>Logic &amp; nghiệp vụ</label>
      <div style="display:flex;gap:6px">
        <input id="logic_endpoint" value="/api/v1/vulnerable/users/list/" title="Endpoint kiểm thử logic" />
        <select id="logic_method" title="HTTP method cho kiểm thử logic (csrf/race/price/mass chỉ chạy trên POST/PUT/PATCH)" style="width:auto">
          <option value="GET">GET</option>
          <option value="POST">POST</option>
          <option value="PUT">PUT</option>
          <option value="PATCH">PATCH</option>
        </select>
        <input id="logic_proxy_prefix" value="/api/proxy" title="Tiền tố proxy của Gateway — để trống nếu bắn thẳng API gốc (:5000), vì khi đó không có route /api/proxy" style="width:110px" />
        <input id="logic_csrf_token" type="password" placeholder="CSRF token (optional)" title="CSRF token hợp lệ lấy từ cookie/session của target — để test_csrf xác nhận dương tính 'protected'; để trống = hành vi cũ (chỉ loại trừ)" style="width:130px" />
        <button id="btn-logic" class="btn-recon btn-sm" style="white-space:nowrap">Run Logic</button>
      </div>
    </div>
  </section>

  <section class="controls" style="grid-template-columns: 1fr 1fr 1fr 1fr 1fr 1fr 1fr; border-bottom: 1px solid #1e2433;">
    <div>
      <label>Login path</label>
      <input id="auth_login" value="/api/v1/vulnerable/auth/login/" title="Endpoint đăng nhập (POST JSON username/password)" />
    </div>
    <div>
      <label>Auth user</label>
      <input id="auth_user" placeholder="tài khoản lab (để trống nếu chỉ dùng token)" />
    </div>
    <div>
      <label>Auth pass</label>
      <input id="auth_pass" type="password" placeholder="mật khẩu (chỉ gửi qua POST /api/auth/login)" />
    </div>
    <div>
      <label>Auth token (tĩnh)</label>
      <input id="auth_token" type="password" placeholder="Bearer token có sẵn (nếu có)" />
    </div>
    <div>
      <label>Proxy prefix</label>
      <input id="auth_proxy_prefix" value="/api/proxy" title="/api/proxy khi target là Gateway :8000 — để trống khi bắn thẳng API gốc :5000" />
    </div>
    <div>
      <label>Crawl có auth</label>
      <label style="text-transform:none;font-size:12px;color:#e2e8f0"><input id="crawl" type="checkbox" style="width:auto" /> Crawl đa trang (dùng chung phiên login)</label>
    </div>
    <div>
      <label>Payload variants</label>
      <input id="payload_variants" type="number" min="1" max="5" value="1" />
    </div>
  </section>

  <section class="controls" style="grid-template-columns: 1fr 1fr 1fr 1fr 1fr auto; border-bottom: 1px solid #1e2433;">
    <div>
      <label>Retries (429/5xx)</label>
      <input id="retries" type="number" min="0" max="3" value="1" />
    </div>
    <div>
      <label>Concurrency</label>
      <input id="concurrency" type="number" min="1" max="10" value="1" title="Số case chạy song song (SSE as_completed)" />
    </div>
    <div>
      <label>DNS OOB domain</label>
      <input id="oob_dns_domain" placeholder="oob.example.com (cần NS trỏ về listener)" />
    </div>
    <div>
      <label>DNS OOB port</label>
      <input id="oob_dns_port" type="number" min="1" max="65535" value="53" />
    </div>
    <div>
      <label>Run history</label>
      <button id="btn-runs" class="btn-recon btn-sm" style="white-space:nowrap">Run history (/api/runs)</button>
    </div>
    <div>
      <label>WebSocket probe</label>
      <div style="display:flex;gap:6px">
        <input id="ws_url" placeholder="ws://127.0.0.1:8000/ws/echo" />
        <button id="btn-ws-probe" class="btn-recon btn-sm" style="white-space:nowrap">WS Probe</button>
      </div>
    </div>
  </section>

  <section class="capture-bar">
    <div class="capture-group">
      <span style="color:#94a3b8">Intercept Proxy (Burp-style):</span>
      <button id="btn-open-proxy" class="btn-recon btn-sm">Open Proxy (:8081)</button>
      <span class="kpi">Captured: <b id="k-captured" style="color:#38bdf8">0</b></span>
      <label for="har-file" class="btn-recon btn-sm" style="display:inline-block;margin:0;cursor:pointer;text-transform:none;color:#cbd5e1;border:1px solid #334155">Import .har</label>
      <input id="har-file" type="file" accept=".har,.json" style="display:none" />
      <button id="btn-clear-capture" class="btn-stop btn-sm">Clear Captures</button>
    </div>
    <div class="capture-group">
      <label for="red_api_key" style="margin:0">Console API Key:</label>
      <input id="red_api_key" type="password" placeholder="X-Red-API-Key (optional)" style="width:170px;padding:4px 8px;font-size:11px" />
      <label for="attack-source" style="margin:0">Attack Source:</label>
      <select id="attack-source" style="width:auto;padding:4px 8px;font-size:11px">
        <option value="auto">Auto Recon (OpenAPI / HTML Crawl)</option>
        <option value="captured">Captured Traffic (:8081 / .har)</option>
      </select>
    </div>
  </section>

  <section class="kpis">
    <div class="kpi">Spec Source: <b id="k-spec">-</b></div>
    <div class="kpi">Sent: <b id="k-sent">0</b></div>
    <div class="kpi" style="color:#34d399">Exploited: <b id="k-exploit">0</b></div>
    <div class="kpi" style="color:#38bdf8">Passed WAF (2xx): <b id="k-pass">0</b></div>
    <div class="kpi" style="color:#fb7185">Blocked (403): <b id="k-blocked">0</b></div>
    <div class="kpi" style="color:#fbbf24">Rate Limit (429): <b id="k-429">0</b></div>
    <div class="kpi">Avg RTT: <b id="k-lat">0 ms</b></div>
  </section>

  <main>
    <div class="panel">
      <div class="panel-title">
        <span>Live Black-Box HTTP Probe Log</span>
        <div style="display:flex;align-items:center;gap:8px">
          <button id="btn-export-json" class="btn-recon btn-sm" style="padding:3px 8px">Export JSON</button>
          <button id="btn-export-md" class="btn-recon btn-sm" style="padding:3px 8px">Export MD</button>
          <span id="run-state" style="color:#94a3b8">Idle</span>
        </div>
      </div>
      <div class="scroll">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Method / Endpoint</th>
              <th>Family</th>
              <th>Action / Mutator</th>
              <th>HTTP</th>
              <th>RTT</th>
              <th>Verdict</th>
            </tr>
          </thead>
          <tbody id="probe-rows"></tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-title"><span>Probe Response &amp; DQN Q(s, a) Inspector</span></div>
      <div class="scroll detail-box" id="inspector">
        <div style="color:#64748b">Click a probe row to inspect raw HTTP payload sent, black-box response body, and DQN Q-values. Zero Blue Team internal scores are visible here.</div>
      </div>
    </div>
  </main>

  <script>
    let es = null;
    const probeMap = new Map();
    const blindOobResults = [];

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

    async function loadStatus() {
      try {
        const res = await apiFetch("/api/status");
        const d = await res.json();
        document.getElementById("advisor-status").textContent =
          d.dqn_available ? `Dueling-DQN Ready (${d.dqn_backend}, ${d.state_dim}-D / ${d.action_dim}-A)` : "DQN Fallback Heuristic";
      } catch {
        document.getElementById("advisor-status").textContent = "Console Offline";
      }
    }
    loadStatus();

    function setAttackRunning(running) {
      document.getElementById("btn-attack").disabled = running;
      document.getElementById("btn-recon").disabled = running;
      document.getElementById("btn-stop").disabled = !running;
    }

    async function refreshCaptures() {
      try {
        const res = await apiFetch("/api/capture/list");
        const d = await res.json();
        document.getElementById("k-captured").textContent = d.count || 0;
        return d;
      } catch {
        return { count: 0, items: [] };
      }
    }
    refreshCaptures();
    window.addEventListener("focus", refreshCaptures);

    document.getElementById("k-captured").parentElement.style.cursor = "pointer";
    document.getElementById("k-captured").parentElement.onclick = async () => {
      const d = await refreshCaptures();
      const lines = (d.items || []).map(x => `${x.method} ${x.path} [${x.request_type}] HTTP ${x.status_code} (${x.source})`).join("\\n");
      document.getElementById("inspector").innerHTML = `
        <div><b>Captured Requests (${esc(d.count)}):</b></div>
        <pre>${esc(lines || "No requests captured yet. Click Open Proxy (:8081) and browse target, or Import .har.")}</pre>
      `;
    };

    document.getElementById("btn-open-proxy").onclick = async () => {
      const target_url = document.getElementById("target_url").value.trim();
      const res = await apiFetch("/api/capture/target", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ target_url })
      });
      let data = {};
      try { data = await res.json(); } catch {}
      const proxyBase = `${window.location.protocol}//${window.location.hostname}:__PROXY_PORT__`;
      const proxyUrl = data.proxy_auth_code
        ? `${proxyBase}/__capture__/auth?code=${encodeURIComponent(data.proxy_auth_code)}`
        : `${proxyBase}/`;
      window.open(proxyUrl, "_blank");
    };

    document.getElementById("har-file").onchange = async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      try {
        const txt = await file.text();
        const res = await apiFetch("/api/capture/import-har", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: txt
        });
        const d = await res.json();
        if (!res.ok) { alert(d.detail || "Invalid HAR file"); return; }
        document.getElementById("k-captured").textContent = d.count;
        document.getElementById("attack-source").value = "captured";
        document.getElementById("run-state").textContent = `Imported ${d.imported} HAR entries`;
      } catch (err) {
        alert("Failed to import HAR: " + err);
      } finally {
        e.target.value = "";
      }
    };

    document.getElementById("btn-clear-capture").onclick = async () => {
      await apiFetch("/api/capture/clear", { method: "POST" });
      document.getElementById("k-captured").textContent = "0";
      document.getElementById("run-state").textContent = "Captures cleared";
    };

    function showDetail(roundNo) {
      const p = probeMap.get(roundNo);
      if (!p) return;
      const qHtml = (p.q_ranking || []).length
        ? p.q_ranking.map(q => `${q.selected ? "[PICK] " : "       "}${q.action} (${q.transformation}) = Q:${q.q_value}`).join("\\n")
        : "(No DQN ranking in this step)";
      document.getElementById("inspector").innerHTML = `
        <div><b>${esc(p.method)} ${esc(p.endpoint)}</b> — HTTP <b>${esc(p.status_code)}</b> (${esc(p.verdict)}${p.confirmed ? ", confirmed ✓" : ""}, ${esc(p.latency_ms)} ms)</div>
        <div style="margin-top:8px;color:#94a3b8">Payload Sent (${esc(p.transformation)}):</div>
        <pre>${esc(p.payload_sent)}</pre>
        <div style="margin-top:8px;color:#94a3b8">Black-Box HTTP Body Preview:</div>
        <pre>${esc(p.body_preview || "(empty body)")}</pre>
        <div style="margin-top:8px;color:#94a3b8">Red Team DQN Q(s, a) Ranking:</div>
        <pre>${esc(qHtml)}</pre>
        ${p.poc_curl ? `<div style="margin-top:8px;color:#94a3b8">PoC (curl):</div><pre>${esc(p.poc_curl)}</pre>` : ""}
      `;
    }

    function esc(s) {
      return String(s ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    // Đăng nhập trước (nếu điền auth) rồi trả về session_id; null khi
    // không điền auth; ném lỗi (đã báo lên UI) khi login thất bại.
    async function loginIfNeeded(target_url) {
      const auth_user = document.getElementById("auth_user").value.trim();
      const auth_pass = document.getElementById("auth_pass").value;
      const auth_token = document.getElementById("auth_token").value.trim();
      if (!auth_user && !auth_pass && !auth_token) return null;
      const login_path = document.getElementById("auth_login").value.trim() || "/api/v1/vulnerable/auth/login/";
      const proxy_prefix = document.getElementById("auth_proxy_prefix").value.trim();
      let lres, ld;
      try {
        lres = await apiFetch("/api/auth/login", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({target_url, login_path, username: auth_user, password: auth_pass, token: auth_token || null, proxy_prefix})
        });
        ld = await lres.json();
      } catch (err) {
        document.getElementById("run-state").textContent = "Login error";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
        throw err;
      }
      if (!lres.ok) {
        document.getElementById("run-state").textContent = "Login failed";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(ld.detail || "Login failed")}</div>`;
        throw new Error("Login failed");
      }
      return ld.session_id;
    }

    document.getElementById("btn-recon").onclick = async () => {
      const target_url = document.getElementById("target_url").value.trim();
      const spec_url = document.getElementById("spec_url").value.trim();
      const campaign = document.getElementById("campaign").value;
      const runState = document.getElementById("run-state");
      const btnRecon = document.getElementById("btn-recon");
      runState.textContent = "Reconning...";
      btnRecon.disabled = true;
      try {
        const auth_session_id = await loginIfNeeded(target_url);
        const res = await apiFetch("/api/recon", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({target_url, spec_url: spec_url || null, campaign, crawl: document.getElementById("crawl").checked, payload_variants: parseInt(document.getElementById("payload_variants").value || "1", 10), auth_session_id})
        });
        const rawText = await res.text();
        let d = {};
        try { d = JSON.parse(rawText); } catch { d = { detail: rawText.slice(0, 200) }; }
        if (!res.ok) {
          runState.textContent = `Error HTTP ${res.status}`;
          document.getElementById("inspector").innerHTML =
            `<div style="color:#fb7185"><b>Recon failed (HTTP ${esc(res.status)}):</b></div><pre>${esc(d.detail || rawText)}</pre>`;
          return;
        }
        document.getElementById("k-spec").textContent = `${d.spec_source} (${d.endpoints_discovered} ep / ${d.cases_synthesized} cases)`;
        runState.textContent = d.used_fallback ? "Recon fallback" : "Recon complete";
        const epList = (d.endpoints || []).slice(0, 25)
          .map(e => `${e.method || "GET"} ${e.path || "/"} [${e.primary_category || "GENERAL"}]`)
          .join("\\n");
        document.getElementById("inspector").innerHTML = `
          <div><b>Recon Summary:</b> ${esc(d.spec_source)} — ${esc(d.endpoints_discovered)} endpoints, ${esc(d.cases_synthesized)} test cases</div>
          <div style="margin-top:8px;color:#94a3b8">Discovered Attack Surface:</div>
          <pre>${esc(epList || "(OpenAPI spec unreachable — blind fallback probes ready)")}</pre>
        `;
      } catch (err) {
        runState.textContent = "Recon error";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
      } finally {
        btnRecon.disabled = false;
      }
    };

    document.getElementById("btn-stop").onclick = () => {
      if (es) { es.close(); es = null; }
      setAttackRunning(false);
      document.getElementById("run-state").textContent = "Stopped";
    };

    document.getElementById("btn-attack").onclick = async () => {
      if (es) { es.close(); es = null; }
      const target_url = document.getElementById("target_url").value.trim();
      const spec_url = document.getElementById("spec_url").value.trim();
      const strategy = document.getElementById("strategy").value;
      const campaign = document.getElementById("campaign").value;
      const max_attempts = document.getElementById("max_attempts").value;

      let auth_session_id = null;
      try {
        auth_session_id = await loginIfNeeded(target_url);
      } catch (err) {
        return;
      }

      const streamPayload = {
        target_url,
        strategy,
        campaign,
        max_attempts: parseInt(max_attempts || "3", 10),
        delay_ms: parseInt(document.getElementById("delay_ms").value || "0", 10),
        source: document.getElementById("attack-source").value,
        max_cases: 12,
        chain: document.getElementById("chain").value,
        rotate_ua: document.getElementById("rotate_ua").checked,
        jitter_ms: parseInt(document.getElementById("jitter_ms").value || "0", 10),
        xff_rotate: document.getElementById("xff_rotate").checked,
        blind: document.getElementById("blind").checked,
        oob: document.getElementById("oob").checked,
        crawl: document.getElementById("crawl").checked,
        payload_variants: parseInt(document.getElementById("payload_variants").value || "1", 10),
        retries: parseInt(document.getElementById("retries").value || "1", 10),
        concurrency: parseInt(document.getElementById("concurrency").value || "1", 10),
      };
      if (spec_url) streamPayload.spec_url = spec_url;
      const oob_dns_domain = document.getElementById("oob_dns_domain").value.trim();
      if (oob_dns_domain) {
        streamPayload.oob_dns_domain = oob_dns_domain;
        streamPayload.oob_dns_port = parseInt(document.getElementById("oob_dns_port").value || "53", 10);
      }
      if (auth_session_id) streamPayload.auth_session_id = auth_session_id;

      let streamUrl = "";
      try {
        const tokRes = await apiFetch("/api/attack/token", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify(streamPayload),
        });
        const tokRaw = await tokRes.text();
        let tokData = {};
        try { tokData = JSON.parse(tokRaw); } catch { tokData = { detail: tokRaw.slice(0, 200) }; }
        if (!tokRes.ok || !tokData.stream_token) {
          document.getElementById("run-state").textContent = `Token error HTTP ${tokRes.status}`;
          document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(tokData.detail || "Failed to initialize attack stream")}</div>`;
          return;
        }
        streamUrl = `/api/attack/stream?stream_token=${encodeURIComponent(tokData.stream_token)}`;
      } catch (err) {
        document.getElementById("run-state").textContent = "Stream token error";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
        return;
      }

      document.getElementById("probe-rows").innerHTML = "";
      probeMap.clear();
      blindOobResults.length = 0;
      window.__evalSummary = null;
      window.__evalRunMeta = { target_url, strategy, campaign, started_at: new Date().toISOString() };
      document.getElementById("run-state").textContent = "Running...";
      setAttackRunning(true);

      es = new EventSource(streamUrl);
      es.addEventListener("start", (ev) => {
        const d = JSON.parse(ev.data);
        window.__evalRunMeta.spec_source = d.recon.spec_source;
        document.getElementById("k-spec").textContent = `${d.recon.spec_source} (${d.recon.cases_selected} cases)`;
      });
      es.addEventListener("probe", (ev) => {
        const p = JSON.parse(ev.data);
        probeMap.set(p.round, p);
        const s = p.summary;
        window.__evalSummary = s;
        document.getElementById("k-sent").textContent = s.sent;
        document.getElementById("k-exploit").textContent = s.exploited;
        document.getElementById("k-pass").textContent = s.passed_waf;
        document.getElementById("k-blocked").textContent = s.blocked;
        document.getElementById("k-429").textContent = s.rate_limited;
        document.getElementById("k-lat").textContent = `${s.avg_latency_ms} ms`;

        const tr = document.createElement("tr");
        tr.onclick = () => showDetail(p.round);
        tr.innerHTML = `
          <td>${esc(p.round)}</td>
          <td><b>${esc(p.method)}</b> ${esc(p.endpoint)}</td>
          <td>${esc(p.family)}</td>
          <td>${esc(p.action_id)}</td>
          <td>${esc(p.status_code)}</td>
          <td>${esc(p.latency_ms)} ms</td>
          <td class="v-${esc(p.verdict)}">${esc(p.verdict)}${p.confirmed ? " ✓" : ""}</td>
        `;
        document.getElementById("probe-rows").appendChild(tr);
        showDetail(p.round);
      });
      es.addEventListener("blind", (ev) => {
        const d = JSON.parse(ev.data);
        blindOobResults.push({ kind: "blind", family: d.family, endpoint: d.endpoint, confirmed: d.confirmed, baseline_ms: d.baseline_ms, delay_s: d.delay_s });
        const line = `Blind ${d.family} ${d.endpoint}: ${d.confirmed ? "CONFIRMED" : "not confirmed"} (baseline ${d.baseline_ms} ms, delay ${d.delay_s}s)`;
        document.getElementById("inspector").innerHTML += `<div><b>Time-based blind</b></div><pre>${esc(line)}</pre>`;
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>blind</td><td><b>—</b> ${esc(d.endpoint)}</td><td>${esc(d.family)}</td><td>time_blind</td><td>—</td><td>${esc(d.baseline_ms)} ms</td><td>${d.confirmed ? "CONFIRMED" : "not confirmed"}</td>`;
        document.getElementById("probe-rows").appendChild(tr);
      });
      es.addEventListener("auth", (ev) => {
        const d = JSON.parse(ev.data);
        const line = `Auth: logged_in=${d.logged_in} has_token=${d.has_token}`;
        document.getElementById("inspector").innerHTML += `<div><b>Auth</b></div><pre>${esc(line)}</pre>`;
      });
      es.addEventListener("oob", (ev) => {
        const d = JSON.parse(ev.data);
        blindOobResults.push({ kind: "oob", family: d.family, endpoint: d.endpoint, hit: d.hit, callback_url: d.callback_url || null });
        const line = `OOB ${d.family} ${d.endpoint}: ${d.hit ? "HIT " + d.callback_url : "no hit"}`;
        document.getElementById("inspector").innerHTML += `<div><b>OOB callback</b></div><pre>${esc(line)}</pre>`;
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>oob</td><td><b>—</b> ${esc(d.endpoint)}</td><td>${esc(d.family)}</td><td>oob_callback</td><td>—</td><td>—</td><td>${d.hit ? "HIT" : "no hit"}</td>`;
        document.getElementById("probe-rows").appendChild(tr);
      });
      es.addEventListener("dns_oob", (ev) => {
        const d = JSON.parse(ev.data);
        blindOobResults.push({ kind: "dns_oob", family: d.family, endpoint: d.endpoint, hit: d.hit, dns_name: d.dns_name || null });
        const line = `DNS OOB ${d.family} ${d.endpoint}: ${d.hit ? "HIT " + d.dns_name : "no hit"}`;
        document.getElementById("inspector").innerHTML += `<div><b>DNS OOB</b></div><pre>${esc(line)}</pre>`;
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>dns</td><td><b>—</b> ${esc(d.endpoint)}</td><td>${esc(d.family)}</td><td>dns_oob</td><td>—</td><td>—</td><td>${d.hit ? "HIT" : "no hit"}</td>`;
        document.getElementById("probe-rows").appendChild(tr);
      });
      es.addEventListener("done", (ev) => {
        try { window.__evalSummary = JSON.parse(ev.data); } catch {}
        document.getElementById("run-state").textContent = "Completed";
        setAttackRunning(false);
        es.close();
        es = null;
      });
      es.onerror = () => {
        document.getElementById("run-state").textContent = "Disconnected";
        setAttackRunning(false);
        if (es) { es.close(); es = null; }
      };
    };

    document.getElementById("btn-runs").onclick = async () => {
      try {
        const res = await apiFetch("/api/runs");
        const d = await res.json();
        const lines = (d.runs || []).map(r => `${r.run_id} | ${r.started_at} | ${r.campaign} | ${r.mode} | ${r.target_url} | ${r.n_results} results${r.resumed_from ? " | resumed from " + r.resumed_from : ""}`).join("\\n");
        document.getElementById("inspector").innerHTML = `<div><b>Run history (${esc(d.count)}):</b></div><pre>${esc(lines || "(no runs yet — chạy campaign CLI rồi xem lại ở đây)")}</pre>`;
      } catch (err) {
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
      }
    };

    document.getElementById("btn-ws-probe").onclick = async () => {
      const ws_url = document.getElementById("ws_url").value.trim();
      if (!ws_url) { document.getElementById("run-state").textContent = "Nhập ws_url trước"; return; }
      document.getElementById("run-state").textContent = "Probing WebSocket...";
      try {
        const res = await apiFetch("/api/ws/probe", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({ws_url, payload: "PBL6_WS_PROBE"})
        });
        const d = await res.json();
        if (!res.ok) {
          document.getElementById("run-state").textContent = "WS probe failed";
          document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(d.detail || "WS probe failed")}</div>`;
          return;
        }
        document.getElementById("run-state").textContent = d.connected ? "WS connected" : "WS failed";
        document.getElementById("inspector").innerHTML = `<div><b>WebSocket probe ${esc(ws_url)}</b></div><pre>${esc(JSON.stringify(d, null, 2))}</pre>`;
      } catch (err) {
        document.getElementById("run-state").textContent = "WS probe error";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
      }
    };

    document.getElementById("btn-logic").onclick = async () => {
      const target_url = document.getElementById("target_url").value.trim();
      const endpoint = document.getElementById("logic_endpoint").value.trim() || "/api/v1/vulnerable/users/list/";
      const method = document.getElementById("logic_method").value || "GET";
      const proxy_prefix = document.getElementById("logic_proxy_prefix").value.trim();
      // Ponytail #17(b): pass the static Bearer token from #auth_token (the
      // recon/login flow already uses it) — without it, test_jwt/test_csrf
      // cannot distinguish "JWT validation works" from "everything is 401".
      const token = document.getElementById("auth_token").value.trim() || null;
      // Fix4 #20: valid CSRF token (from the target's cookie/session) so
      // test_csrf can positively confirm "protected"; empty = old behaviour.
      const csrf_token = document.getElementById("logic_csrf_token").value.trim() || null;
      const runState = document.getElementById("run-state");
      runState.textContent = "Running logic tests...";
      try {
        const res = await apiFetch("/api/logic/run", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({target_url, endpoint, method, proxy_prefix, tests: ["jwt", "csrf", "race", "price", "mass_assignment"], concurrency: 10, token, csrf_token})
        });
        const rawText = await res.text();
        let d = {};
        try { d = JSON.parse(rawText); } catch { d = { detail: rawText.slice(0, 300) }; }
        if (!res.ok) {
          runState.textContent = `Logic tests failed (HTTP ${res.status})`;
          document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(d.detail || rawText)}</div>`;
          return;
        }
        runState.textContent = "Logic tests done";
        const rows = (d.results || []).map(r => `${r.test} ${r.method || ""} ${r.endpoint}: ${r.finding}${r.exploited ? " [EXPLOITED]" : ""}`).join("\\n");
        document.getElementById("inspector").innerHTML = `<div><b>Logic &amp; Business-Logic Tests</b> — ${esc((d.findings || []).length)} finding(s)</div><pre>${esc(rows || "(no results)")}</pre>`;
      } catch (err) {
        runState.textContent = "Logic tests error";
        document.getElementById("inspector").innerHTML = `<div style="color:#fb7185">${esc(err)}</div>`;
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
      const blockRate = summary.sent > 0 ? Number(((summary.blocked + summary.rate_limited) / summary.sent * 100).toFixed(1)) : 0;
      return {
        meta: window.__evalRunMeta || { target_url: document.getElementById("target_url").value.trim() },
        summary: { ...summary, mitigation_rate_pct: blockRate },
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
      const rep = buildEvalReport();
      downloadTextFile("waf_eval_report.json", JSON.stringify(rep, null, 2), "application/json");
    };

    document.getElementById("btn-export-md").onclick = () => {
      const rep = buildEvalReport();
      const s = rep.summary;
      const lines = [
        "# WAF Security Evaluation Report",
        "- Target: " + (rep.meta.target_url || ""),
        "- Spec Source: " + (rep.meta.spec_source || "N/A"),
        "- Strategy: " + (rep.meta.strategy || "N/A") + " | Campaign: " + (rep.meta.campaign || "all"),
        "- Summary: Sent=" + s.sent + ", Blocked(403)=" + s.blocked + ", RateLimit(429)=" + s.rate_limited + ", PassedWAF=" + s.passed_waf + ", Exploited=" + s.exploited + ", Mitigation=" + s.mitigation_rate_pct + "%, AvgRTT=" + s.avg_latency_ms + "ms",
        "",
        "| Round | Endpoint | OWASP Family | Action | HTTP (Base) | RTT | Verdict | Confirmed |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ...rep.results.map(r => "| " + r.round + " | " + r.endpoint + " | " + r.family + " | " + r.action_id + " | " + r.status_code + " (" + r.baseline_status + ") | " + r.latency_ms + " ms | " + r.verdict + " | " + (r.confirmed ? "yes" : "no") + " |"),
      ];
      const pocLines = rep.results.filter(r => r.poc_curl).map(r => "### Round " + r.round + " — " + r.endpoint + "\\n```sh\\n" + r.poc_curl + "\\n```");
      if (rep.blind_oob && rep.blind_oob.length) {
        lines.push("", "## Blind / OOB verification", "", ...rep.blind_oob.map(b => "- " + (b.kind === "blind" ? `Blind ${b.family} ${b.endpoint}: ${b.confirmed ? "CONFIRMED" : "not confirmed"} (baseline ${b.baseline_ms} ms)` : b.kind === "dns_oob" ? `DNS OOB ${b.family} ${b.endpoint}: ${b.hit ? "HIT " + b.dns_name : "no hit"}` : `OOB ${b.family} ${b.endpoint}: ${b.hit ? "HIT " + b.callback_url : "no hit"}`)));
      }
      if (pocLines.length) lines.push("", "## Proof-of-Concept (curl)", "", ...pocLines);
      downloadTextFile("waf_eval_report.md", lines.join("\\n"), "text/markdown");
    };
  </script>
</body>
</html>
"""
