/* Oranfe v1.2 Editorial Command Center Client — Zero-Dependency, CSP-Safe, XSS-Hardened */
(function () {
  "use strict";

  let activeEventSource = null;
  let currentJobId = null;
  let turnstileEnabled = false;
  let turnstileSiteKey = "";
  let scanWidgetId = undefined;
  let scanTurnstileToken = "";
  let tfWidgetId = undefined;
  let tfTurnstileToken = "";

  function renderTurnstileSurfaces() {
    if (!turnstileEnabled || !turnstileSiteKey || !window.turnstile) return;
    const theme = currentTheme();
    if (document.getElementById("oranfe-turnstile-widget") && scanWidgetId === undefined) {
      scanWidgetId = window.turnstile.render("#oranfe-turnstile-widget", {
        sitekey: turnstileSiteKey,
        action: "run_scan",
        theme: theme,
        callback: (tok) => {
          scanTurnstileToken = tok || "";
          const st = document.getElementById("turnstile-status");
          if (st) st.textContent = "Verified — ready to launch scan.";
        },
        "expired-callback": () => {
          scanTurnstileToken = "";
          const st = document.getElementById("turnstile-status");
          if (st) st.textContent = "Verification expired — please re-verify.";
        },
        "error-callback": () => {
          scanTurnstileToken = "";
          const st = document.getElementById("turnstile-status");
          if (st) st.textContent = "Turnstile failed to load — check allowed hostnames in Cloudflare.";
        },
      });
    }
    if (document.getElementById("tf-turnstile-widget") && tfWidgetId === undefined) {
      tfWidgetId = window.turnstile.render("#tf-turnstile-widget", {
        sitekey: turnstileSiteKey,
        action: "threat_lookup",
        theme: theme,
        callback: (tok) => { tfTurnstileToken = tok || ""; },
        "expired-callback": () => { tfTurnstileToken = ""; },
        "error-callback": () => { tfTurnstileToken = ""; },
      });
    }
  }

  function resetScanTurnstile() {
    scanTurnstileToken = "";
    if (scanWidgetId !== undefined && window.turnstile) {
      try { window.turnstile.reset(scanWidgetId); } catch (_) {}
    }
  }

  function resetTfTurnstile() {
    tfTurnstileToken = "";
    if (tfWidgetId !== undefined && window.turnstile) {
      try { window.turnstile.reset(tfWidgetId); } catch (_) {}
    }
  }

  async function loadPublicConfig() {
    try {
      const cfg = await apiJson("/api/v1/config/public");
      turnstileEnabled = Boolean(cfg.data.turnstile_enabled && cfg.data.turnstile_site_key);
      turnstileSiteKey = cfg.data.turnstile_site_key || "";
      if (turnstileEnabled) {
        const bar = document.getElementById("turnstile-bar");
        if (bar) bar.classList.remove("hidden");
        window.onOranfeTurnstileLoad = renderTurnstileSurfaces;
        const s = document.createElement("script");
        s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onOranfeTurnstileLoad&render=explicit";
        s.async = true;
        s.defer = true;
        document.head.appendChild(s);
      }
    } catch (_) {}
  }

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function badge(sev) {
    const s = String(sev || "info").toLowerCase();
    return `<span class="badge badge-${esc(s)}">${esc(s)}</span>`;
  }

  async function apiJson(path, options = {}) {
    const resp = await fetch(path, options);
    const body = await resp.json().catch(() => ({ ok: false, error: { message: `HTTP ${resp.status}` } }));
    if (!resp.ok || !body.ok) {
      const msg = (body.error && body.error.message) || `Request failed (HTTP ${resp.status})`;
      throw new Error(msg);
    }
    return body;
  }

  // --- Inline notices (zero blocking browser dialogs) ---
  let noticeTimer = null;
  function notify(message) {
    const el = document.getElementById("notice");
    if (!el) return;
    el.textContent = message;
    el.classList.remove("hidden");
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => el.classList.add("hidden"), 8000);
  }

  function setBusy(btn, busy, label) {
    if (!btn) return;
    const span = btn.querySelector("span") || btn;
    if (busy) {
      btn.dataset.orig = span.textContent;
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      if (label) span.textContent = label;
    } else {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
      if (btn.dataset.orig) span.textContent = btn.dataset.orig;
    }
  }

  // --- Theme: follows OS preference until toggled, then remembered ---
  function currentTheme() {
    const set = document.documentElement.getAttribute("data-theme");
    if (set === "light" || set === "dark") return set;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  const themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = currentTheme() === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("oranfe-theme", next); } catch (_) {}
    });
  }

  // --- Lazy-load heavier sections on first open (2 API calls on first paint) ---
  function onFirstOpen(id, fn) {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("toggle", function once() {
      if (!el.open) return;
      el.removeEventListener("toggle", once);
      fn();
    });
  }

  // --- Universal OSINT Omnibar Auto-Classifier ---
  function classifyOmnibar(raw) {
    const v = (raw || "").trim();
    if (!v) return { label: "AUTO", scanType: "individual", opts: {} };
    if (/^[a-fA-F0-9]{64}$/.test(v)) return { label: "SHA-256", scanType: "threat_intel", opts: { indicator_type: "sha256" } };
    if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) return { label: "EMAIL", scanType: "individual", opts: { email: v } };
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v) || /^[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*$/i.test(v)) return { label: "PUBLIC IP", scanType: "infrastructure", opts: {} };
    // Phone: 7-15 digits, optional leading +, spaces/dashes/brackets allowed (local formats parsed with NG default region).
    if (/^\+?[\d\s().-]+$/.test(v) && /^\+?\d{7,15}$/.test(v.replace(/[\s().-]/g, ""))) return { label: "PHONE", scanType: "individual", opts: { phone: v } };
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(v) && !v.includes(" ")) return { label: "DOMAIN", scanType: "organization", opts: { include_brand_radar: true } };
    if (v.length > 45 || v.includes(" ")) return { label: "PII / TEXT", scanType: "pii_scan", opts: { content: v } };
    return { label: "USERNAME", scanType: "individual", opts: { username: v } };
  }

  const omnibarInput = document.getElementById("omnibar-input");
  const omnibarType = document.getElementById("omnibar-type");
  const omnibarForm = document.getElementById("form-omnibar");
  const omnibarSubmitBtn = document.getElementById("btn-omnibar-submit");

  if (omnibarInput && omnibarType) {
    omnibarInput.addEventListener("input", () => {
      const detected = classifyOmnibar(omnibarInput.value);
      omnibarType.textContent = detected.label;
      omnibarType.classList.toggle("is-typed", detected.label !== "AUTO");
    });
  }
  if (omnibarForm && omnibarInput) {
    omnibarForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const raw = omnibarInput.value.trim();
      if (!raw) return;
      const detected = classifyOmnibar(raw);
      setBusy(omnibarSubmitBtn, true, "Scanning…");
      try {
        await startScan(detected.scanType, raw, { ...detected.opts, redact: true });
      } catch (err) {
        notify(err.message);
      } finally {
        setBusy(omnibarSubmitBtn, false);
      }
    });
  }

  // --- Search box polish: example fills, "/" to focus, rotating placeholder ---
  const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  document.querySelectorAll(".try-btn[data-fill]").forEach((b) => {
    b.addEventListener("click", () => {
      if (!omnibarInput) return;
      omnibarInput.value = b.dataset.fill;
      omnibarInput.dispatchEvent(new Event("input"));
      omnibarInput.focus();
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
    const t = e.target;
    if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)) return;
    e.preventDefault();
    if (omnibarInput) omnibarInput.focus();
  });
  if (omnibarInput && !reduceMotion) {
    const hints = ["name@company.com", "company.com", "8.8.8.8", "@username", "+2348012345678"];
    let hi = 0;
    setInterval(() => {
      if (document.activeElement === omnibarInput || omnibarInput.value) return;
      hi = (hi + 1) % hints.length;
      omnibarInput.placeholder = hints[hi];
    }, 2600);
  }

  let latestScanPayload = null;
  const rawToggleBtn = document.getElementById("btn-toggle-raw");
  if (rawToggleBtn) {
    rawToggleBtn.addEventListener("click", () => {
      const rawPre = document.getElementById("raw-json-view");
      const structDiv = document.getElementById("structured-view");
      const showingRaw = !rawPre.classList.contains("hidden");
      rawPre.classList.toggle("hidden", showingRaw);
      structDiv.classList.toggle("hidden", !showingRaw);
      rawToggleBtn.textContent = showingRaw ? "Raw" : "Report";
      if (!showingRaw && latestScanPayload) {
        rawPre.textContent = JSON.stringify(latestScanPayload, null, 2);
      }
    });
  }

  // --- Editorial Report: animated score, proportional severity bar, grouped findings ---
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const TYPE_LABEL = {
    individual: "Person check", organization: "Organisation scan", brand: "Brand lookalikes",
    staff_audit: "Staff audit", infrastructure: "IP exposure", threat_intel: "Threat intel",
    pii_scan: "Text scan", darkweb_crawl: "Crawl",
  };

  function countUp(el, to) {
    if (reduceMotion || !el) { if (el) el.textContent = String(to); return; }
    const start = performance.now();
    const dur = 700;
    function frame(now) {
      const t = Math.min(1, (now - start) / dur);
      el.textContent = String(Math.round(to * (1 - Math.pow(1 - t, 3))));
      if (t < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  function updateRiskMeter(score, sev, findings) {
    const s = String(sev || "info").toLowerCase();
    const label = document.getElementById("score-label");
    const bar = document.getElementById("score-bar");
    const legend = document.getElementById("score-legend");
    countUp(document.getElementById("score-value"), Math.max(0, Math.min(100, Number(score) || 0)));
    if (label) {
      label.textContent = (findings && findings.length) ? s : "clear";
      label.className = `score-label sev-${(findings && findings.length) ? s : "ok"}`;
    }
    if (!bar) return;
    const counts = {};
    (findings || []).forEach((f) => { const k = String(f.severity || "info").toLowerCase(); counts[k] = (counts[k] || 0) + 1; });
    bar.replaceChildren();
    SEVERITIES.forEach((k) => {
      if (!counts[k]) return;
      const seg = document.createElement("span");
      seg.className = `sev-${k}`;
      seg.style.flexGrow = String(counts[k]);
      bar.appendChild(seg);
    });
    if (!bar.children.length) {
      const seg = document.createElement("span");
      seg.className = "empty";
      bar.appendChild(seg);
    }
    if (legend) {
      const parts = SEVERITIES.filter((k) => counts[k]).map((k) => `${counts[k]} ${k}`);
      legend.textContent = parts.length ? parts.join(" · ") : "No exposure found";
    }
  }

  function renderSampleReport() {
    if (activeEventSource) {
      activeEventSource.close();
      activeEventSource = null;
    }
    const sample = {
      sample: true,
      job: {
        id: "sample_report",
        scan_type: "organization",
        target: "acme-payments.example",
        status: "completed",
        risk_score: 82,
        severity: "critical",
        ai_analysis: {
          risk_score: 82,
          severity: "critical",
          executive_summary:
            "Observed 1 active infostealer credential exposure, 1 phishing-ready lookalike domain with live MX records, and a monitoring-only DMARC policy (p=none).",
          attack_path_summary:
            "Adversaries can replay stolen browser session cookies from infostealer logs or send spoofed invoices from acme-payments-login.example.",
          remediation_steps: [
            {
              priority: "P0",
              action: "Revoke active SSO sessions and rotate passwords for exposed staff accounts",
              rationale: "Infostealer malware captures session cookies alongside credentials; password reset alone leaves stolen sessions active.",
              source_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            },
            {
              priority: "P1",
              action: "Enforce DMARC p=reject and initiate registrar takedown for phishing-ready lookalike MX domains",
              rationale: "Permissive DMARC allows exact-domain spoofing while live MX lookalikes enable BEC reply threads.",
              source_url: "https://dmarc.org/overview/",
            },
          ],
          uncertainties: [
            "Simulated demonstration report — search your own authorised email, domain, or IP above for live telemetry.",
          ],
          ai_meta: { provider: "deterministic_offline", model: "hybrid-rag-sample", latency_ms: 12 },
        },
      },
      findings: [
        {
          severity: "critical",
          category: "infostealer_exposure",
          collector: "hudson_rock",
          title: "Corporate employee credentials observed in RedLine infostealer telemetry",
          normalized_value: "fi***@acme-payments.example",
          confidence: "high",
          source_url: "https://www.hudsonrock.com/threat-intelligence-cybercrime-tools",
        },
        {
          severity: "high",
          category: "brand_impersonation",
          collector: "brand_radar",
          title: "Phishing-ready lookalike domain resolves with active MX mail servers",
          normalized_value: "acme-payments-login.example",
          confidence: "high",
          source_url: "",
        },
        {
          severity: "medium",
          category: "email_security",
          collector: "domain_osint",
          title: "DMARC policy is set to monitoring-only (p=none)",
          normalized_value: "v=DMARC1; p=none",
          confidence: "high",
          source_url: "https://dmarc.org/overview/",
        },
        {
          severity: "low",
          category: "attack_surface",
          collector: "crt_sh",
          title: "Staging subdomain exposed in Certificate Transparency logs",
          normalized_value: "staging-admin.acme-payments.example",
          confidence: "medium",
          source_url: "https://crt.sh/",
        },
      ],
    };

    currentJobId = null;
    latestScanPayload = sample;
    const ws = document.getElementById("scan-workspace");
    ws.classList.remove("hidden");
    const sb = document.getElementById("sample-banner");
    if (sb) sb.classList.remove("hidden");
    const note = document.getElementById("scan-note");
    if (note) note.classList.add("hidden");
    ["export-md", "export-csv", "export-json"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.classList.add("hidden");
    });
    setReportHeader(sample.job);
    const meta = document.getElementById("scan-meta");
    if (meta) meta.textContent = "Sample report · organisation scan";
    updateRiskMeter(sample.job.risk_score, sample.job.severity, sample.findings);
    renderFindings(sample.findings);
    renderAiAnalysis(sample.job.ai_analysis);
    const fbRow = document.getElementById("ai-feedback-row");
    if (fbRow) fbRow.classList.add("hidden");
    const log = document.getElementById("sse-log");
    if (log) {
      log.innerHTML = "";
      appendSseLine("sample_loaded", "Loaded representative organisation & infostealer exposure report.");
    }
    ws.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  const sampleBtn = document.getElementById("btn-sample-report");
  if (sampleBtn) sampleBtn.addEventListener("click", renderSampleReport);

  // --- Live Health Status ---
  async function refreshTelemetry() {
    const pill = document.getElementById("health-pill");
    if (!pill) return;
    try {
      const health = await apiJson("/api/health");
      const ok = health.data.status === "healthy";
      pill.innerHTML = `<span class="status-dot${ok ? "" : " status-dot-warn"}"></span><span class="status-text">${ok ? "Operational" : "Degraded"}</span>`;
    } catch (_) {
      pill.innerHTML = '<span class="status-dot status-dot-warn"></span><span class="status-text">Unavailable</span>';
    }
  }

  // --- Browser-Side Zero-Knowledge SHA-1 k-Anonymity Password Check ---
  async function sha1UpperHex(text) {
    const encoded = new TextEncoder().encode(text);
    const buf = await crypto.subtle.digest("SHA-1", encoded);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
      .toUpperCase();
  }

  const pwForm = document.getElementById("form-password-check");
  if (pwForm) {
    pwForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("pw-input");
      const out = document.getElementById("pw-result");
      const pw = input.value || "";
      if (!pw) return;
      out.classList.remove("hidden");
      out.textContent = "Hashing locally with WebCrypto SHA-1 (zero plaintext sent)…";
      try {
        if (window.crypto && window.crypto.subtle) {
          const fullHash = await sha1UpperHex(pw);
          const prefix = fullHash.slice(0, 5);
          const suffix = fullHash.slice(5);
          const res = await apiJson("/api/v1/tools/password-check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ sha1_prefix: prefix }),
          });
          const count = (res.data.suffixes && res.data.suffixes[suffix]) || 0;
          const pwned = count > 0;
          out.innerHTML = `
            <div class="row-between">
              <strong>${pwned ? "Exposed in known breaches" : "Not found in Pwned Passwords"}</strong>
              ${badge(pwned ? "critical" : "ok")}
            </div>
            <p class="small muted">Sent SHA-1 prefix: <code>${esc(prefix)}</code> · Plaintext transmitted: <strong>None</strong></p>
            <p>${pwned
              ? `Observed <strong>${count.toLocaleString()}</strong> time(s) in known breach corpora. Rotate immediately and enable FIDO2/Passkey MFA.`
              : "Not observed in Pwned Passwords range results. Use a unique 16+ character passphrase in a password manager."}</p>
          `;
        } else {
          const res = await apiJson("/api/v1/tools/password-check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password: pw }),
          });
          const d = res.data;
          out.innerHTML = `
            <div class="row-between"><strong>${d.pwned ? "Exposed" : "Clean"}</strong> ${badge(d.severity)}</div>
            <p class="small">${esc(d.recommendation)}</p>
          `;
        }
      } catch (err) {
        out.innerHTML = `<span class="badge badge-high">Error</span> ${esc(err.message)}`;
      } finally {
        input.value = "";
      }
    });
  }

  // --- Live Scan Execution + SSE Streaming ---
  function appendSseLine(eventType, msg) {
    const log = document.getElementById("sse-log");
    if (!log) return;
    const line = document.createElement("div");
    const ts = new Date().toISOString().split("T")[1].slice(0, 8);
    line.innerHTML = `<span class="muted">[${ts}]</span> <strong>${esc(eventType)}</strong> ${esc(msg)}`;
    log.appendChild(line);
    log.scrollTop = log.scrollHeight;
  }

  function renderAiAnalysis(ai) {
    const panel = document.getElementById("ai-panel");
    const fbRow = document.getElementById("ai-feedback-row");
    if (!panel) return;
    if (!ai) {
      panel.textContent = "No assessment available yet.";
      return;
    }
    const steps = ai.remediation_steps || [];
    const [first, ...rest] = steps;
    const stepHtml = (s) => `
        <li>
          <strong>[${esc(s.priority)}] ${esc(s.action)}</strong>
          <p>${esc(s.rationale)}</p>
          ${s.source_url ? `<a class="small" href="${esc(s.source_url)}" target="_blank" rel="noopener noreferrer">Reference &nearr;</a>` : ""}
        </li>`;
    const firstHtml = first
      ? `<div class="first-step">
           <p class="eyebrow">Start here</p>
           <strong>[${esc(first.priority)}] ${esc(first.action)}</strong>
           <p>${esc(first.rationale)}</p>
           ${first.source_url ? `<a class="small" href="${esc(first.source_url)}" target="_blank" rel="noopener noreferrer">Reference &nearr;</a>` : ""}
         </div>`
      : '<p class="muted">No urgent remediation required.</p>';
    const moreHtml = rest.length
      ? `<details><summary>${rest.length} more recommended step${rest.length === 1 ? "" : "s"}</summary><ol>${rest.map(stepHtml).join("")}</ol></details>`
      : "";
    const unc = (ai.uncertainties || []).map((u) => `<li>${esc(u)}</li>`).join("");
    const flags = (ai.guardrail_flags || []).length ? `<li>Guardrails: ${esc(ai.guardrail_flags.join(", "))}</li>` : "";
    const meta = ai.ai_meta || {};
    const howHtml = `<details><summary>How this was assessed</summary>
        ${ai.attack_path_summary ? `<p class="small muted"><strong>Attack path.</strong> ${esc(ai.attack_path_summary)}</p>` : ""}
        <ul>${unc}${flags}<li>Engine: ${esc(meta.provider)} · ${esc(meta.model)} · ${esc(meta.latency_ms)} ms</li></ul>
      </details>`;
    panel.innerHTML = `<p class="lead">${esc(ai.executive_summary)}</p>${firstHtml}${moreHtml}${howHtml}`;
    if (fbRow) fbRow.classList.remove("hidden");
  }

  function renderFindings(findings) {
    const list = document.getElementById("findings-list");
    if (!list) return;
    if (!findings || !findings.length) {
      list.innerHTML = '<p class="f-empty">Nothing found. No exposure was discovered in this scan.</p>';
      return;
    }
    const groups = SEVERITIES.map((sev) => [sev, findings.filter((f) => String(f.severity || "info").toLowerCase() === sev)]).filter(([, items]) => items.length);
    list.innerHTML = groups
      .map(([sev, items]) => `
        <h4 class="f-group sev-${sev}">${sev} · ${items.length}</h4>
        ${items.map((f) => `
          <details class="finding">
            <summary><span class="f-title">${esc(f.title)}</span><span class="f-src">${esc(f.collector)}</span></summary>
            <dl class="f-body">
              <dt>Entity</dt><dd><code>${esc(f.normalized_value)}</code></dd>
              <dt>Category</dt><dd>${esc(f.category)}</dd>
              <dt>Confidence</dt><dd>${esc(f.confidence)}</dd>
              ${f.source_url ? `<dt>Source</dt><dd><a href="${esc(f.source_url)}" target="_blank" rel="noopener noreferrer">${esc(f.source_url)} &nearr;</a></dd>` : ""}
            </dl>
          </details>`).join("")}`)
      .join("");
  }

  function setReportHeader(job) {
    const title = document.getElementById("scan-title");
    const meta = document.getElementById("scan-meta");
    if (title) title.textContent = job.target || job.id;
    if (meta) meta.textContent = `${TYPE_LABEL[job.scan_type] || job.scan_type} · ${job.status}`;
    const note = document.getElementById("scan-note");
    if (note) {
      const phoneOnly = job.scan_type === "individual" && classifyOmnibar(job.target || "").label === "PHONE";
      note.textContent = phoneOnly
        ? "This checks the number itself (country, carrier, line type). It is not looked up in breach databases. To check for leaks, search the email address or username linked to it."
        : "";
      note.classList.toggle("hidden", !phoneOnly);
    }
  }

  async function loadScanDetails(jobId) {
    currentJobId = jobId;
    const ws = document.getElementById("scan-workspace");
    ws.classList.remove("hidden");
    const sb = document.getElementById("sample-banner");
    if (sb) sb.classList.add("hidden");
    ["export-md", "export-csv", "export-json"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.classList.remove("hidden");
    });
    document.getElementById("export-md").href = `/api/v1/scans/${encodeURIComponent(jobId)}/export?format=markdown`;
    document.getElementById("export-csv").href = `/api/v1/scans/${encodeURIComponent(jobId)}/export?format=csv`;
    document.getElementById("export-json").href = `/api/v1/scans/${encodeURIComponent(jobId)}/export?format=json`;
    const res = await apiJson(`/api/v1/scans/${encodeURIComponent(jobId)}`);
    latestScanPayload = res.data;
    const job = res.data.job;
    setReportHeader(job);
    updateRiskMeter(job.risk_score, job.severity, res.data.findings || []);
    renderFindings(res.data.findings);
    renderAiAnalysis(job.ai_analysis);
  }

  async function startScan(scanType, target, options = {}, attestation = null) {
    if (activeEventSource) {
      activeEventSource.close();
      activeEventSource = null;
    }
    if (turnstileEnabled && !scanTurnstileToken) {
      const bar = document.getElementById("turnstile-bar");
      const st = document.getElementById("turnstile-status");
      if (st) st.textContent = "Please complete the Cloudflare Turnstile verification first.";
      notify("Complete the Cloudflare Turnstile check above before running a live scan.");
      if (bar) bar.scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }

    const ws = document.getElementById("scan-workspace");
    ws.classList.remove("hidden");
    const sb = document.getElementById("sample-banner");
    if (sb) sb.classList.add("hidden");
    ["export-md", "export-csv", "export-json"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.classList.remove("hidden");
    });
    document.getElementById("sse-log").innerHTML = "";
    document.getElementById("ai-panel").innerHTML = '<div class="skeleton" aria-label="Scanning"><i></i><i></i><i></i></div>';
    document.getElementById("findings-list").innerHTML = "";
    document.getElementById("score-value").textContent = "0";
    document.getElementById("score-label").textContent = "scanning";
    document.getElementById("score-label").className = "score-label";
    document.getElementById("score-bar").replaceChildren();
    document.getElementById("score-legend").textContent = "";
    document.getElementById("ai-feedback-row").classList.add("hidden");

    const idemKey = `ui_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`;
    const body = {
      scan_type: scanType,
      target: target,
      scope_attestation: attestation || "Authorized defensive OSINT self-check / organization assessment",
      options: options,
    };
    const headers = {
      "Content-Type": "application/json",
      "Idempotency-Key": idemKey,
    };
    if (turnstileEnabled && scanTurnstileToken) {
      headers["X-Turnstile-Token"] = scanTurnstileToken;
    }
    let res;
    try {
      res = await apiJson("/api/v1/scans", {
        method: "POST",
        headers: headers,
        body: JSON.stringify(body),
      });
    } finally {
      if (turnstileEnabled) resetScanTurnstile();
    }
    const job = res.data.job;
    currentJobId = job.id;
    setReportHeader(job);
    document.getElementById("export-md").href = `/api/v1/scans/${encodeURIComponent(job.id)}/export?format=markdown`;
    document.getElementById("export-csv").href = `/api/v1/scans/${encodeURIComponent(job.id)}/export?format=csv`;
    document.getElementById("export-json").href = `/api/v1/scans/${encodeURIComponent(job.id)}/export?format=json`;
    ws.scrollIntoView({ behavior: "smooth", block: "start" });

    if (job.status === "completed") {
      latestScanPayload = res.data;
      updateRiskMeter(job.risk_score, job.severity, res.data.findings || []);
      appendSseLine("scan_completed", `Risk ${job.risk_score}/100 · Completed inline`);
      renderFindings(res.data.findings || []);
      renderAiAnalysis(job.ai_analysis);
      refreshRecentScans();
      refreshTelemetry();
      return;
    }

    activeEventSource = new EventSource(res.data.stream_url);
    const events = ["scan_queued", "scan_started", "collector_started", "collector_completed", "finding_discovered", "scan_completed", "scan_failed"];
    events.forEach((evName) => {
      activeEventSource.addEventListener(evName, async (ev) => {
        const d = JSON.parse(ev.data || "{}");
        if (evName === "finding_discovered") {
          appendSseLine(evName, `[${d.severity}] ${d.title}`);
        } else if (evName === "scan_completed") {
          appendSseLine(evName, `Risk ${d.risk_score}/100 · ${d.findings_count} findings`);
          activeEventSource.close();
          await loadScanDetails(job.id);
          refreshRecentScans();
          refreshTelemetry();
        } else if (evName === "scan_failed") {
          appendSseLine(evName, d.error || "Failed");
          activeEventSource.close();
          await loadScanDetails(job.id);
        } else {
          appendSseLine(evName, d.collector || d.stage || d.status || "");
        }
      });
    });
  }

  // --- Wire Scan Forms ---
  document.getElementById("form-individual-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = document.getElementById("ind-email").value.trim();
    const username = document.getElementById("ind-username").value.trim();
    const phone = document.getElementById("ind-phone").value.trim();
    const target = email || username || phone;
    if (!target) {
      notify("Enter at least an email, username, or phone number.");
      return;
    }
    try {
      await startScan("individual", target, { email: email || null, username: username || null, phone: phone || null, redact: true });
    } catch (err) {
      notify(err.message);
    }
  });

  document.getElementById("form-org-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const domain = document.getElementById("org-domain").value.trim();
    const includeBrand = document.getElementById("org-include-brand").checked;
    try {
      await startScan("organization", domain, { include_brand_radar: includeBrand, redact: true });
    } catch (err) {
      notify(err.message);
    }
  });

  document.getElementById("staff-csv-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const text = await file.text();
    const matches = text.match(/[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}/g) || [];
    const unique = Array.from(new Set(matches.map((m) => m.toLowerCase())));
    document.getElementById("staff-emails").value = unique.join("\n");
  });

  document.getElementById("form-staff-audit").addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = document.getElementById("staff-emails").value;
    const emails = raw.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
    if (!emails.length) {
      notify("Paste or load at least one staff email address.");
      return;
    }
    try {
      await startScan("staff_audit", `${emails.length} staff email(s)`, { emails, redact: true });
    } catch (err) {
      notify(err.message);
    }
  });

  const domVerifyBox = document.getElementById("domain-verify-result");
  document.getElementById("btn-gen-challenge").addEventListener("click", async () => {
    const dom = document.getElementById("verify-domain-input").value.trim();
    if (!dom) return;
    domVerifyBox.classList.remove("hidden");
    try {
      const res = await apiJson("/api/v1/domains/challenge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: dom }),
      });
      domVerifyBox.innerHTML = `<strong>DNS TXT Token:</strong> <code>${esc(res.data.verification_token)}</code><p class="small muted">${esc(res.data.instructions)}</p>`;
    } catch (err) {
      domVerifyBox.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  document.getElementById("form-domain-verify").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dom = document.getElementById("verify-domain-input").value.trim();
    domVerifyBox.classList.remove("hidden");
    try {
      const res = await apiJson("/api/v1/domains/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: dom }),
      });
      domVerifyBox.innerHTML = `${badge(res.data.verified ? "ok" : "medium")} ${esc(res.data.detail)}`;
    } catch (err) {
      domVerifyBox.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  document.getElementById("form-brand-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dom = document.getElementById("brand-domain").value.trim();
    const maxL = parseInt(document.getElementById("brand-max").value, 10) || 35;
    try {
      await startScan("brand", dom, { max_lookalikes: maxL });
    } catch (err) {
      notify(err.message);
    }
  });

  document.getElementById("form-infra-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const ip = document.getElementById("infra-ip").value.trim();
    try {
      await startScan("infrastructure", ip, {});
    } catch (err) {
      notify(err.message);
    }
  });

  // --- Instant PII/Secret Scanner & File Metadata Forensics ---
  document.getElementById("form-pii-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = document.getElementById("pii-text").value;
    const redact = document.getElementById("pii-redact").checked;
    const out = document.getElementById("pii-result");
    if (!text.trim()) return;
    out.classList.remove("hidden");
    out.textContent = "Scanning for secrets & PII…";
    try {
      const res = await apiJson("/api/v1/tools/pii-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: text, redact }),
      });
      const d = res.data;
      const items = (d.findings || [])
        .map((f) => `<li>${badge(f.severity)} <strong>${esc(f.title)}</strong> — <code>${esc(f.normalized_value)}</code></li>`)
        .join("");
      out.innerHTML = `
        <div class="row-between"><strong>Risk Score: ${esc(d.risk_score)}/100 (${esc(d.total_matches)} findings)</strong> ${badge(d.severity)}</div>
        <ul style="margin:8px 0 0;padding-left:18px;">${items || "<li>No leaked secrets or regulated PII detected.</li>"}</ul>
      `;
    } catch (err) {
      out.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  document.getElementById("form-file-meta").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("meta-file-input");
    const out = document.getElementById("file-meta-result");
    if (!input.files[0]) return;
    out.classList.remove("hidden");
    out.textContent = "Extracting cryptographic hashes, EXIF/PDF/OOXML metadata, and embedded leaks…";
    const fd = new FormData();
    fd.append("file", input.files[0]);
    try {
      const res = await apiJson("/api/v1/tools/file-metadata?redact=true", { method: "POST", body: fd });
      const d = res.data;
      out.innerHTML = `
        <strong>${esc(d.filename)}</strong> (${esc(d.mime_type)}, ${d.size_bytes.toLocaleString()} bytes)
        <p class="small">SHA-256: <code>${esc(d.hashes.sha256)}</code></p>
        <p class="small"><strong>Metadata Extracted:</strong></p>
        <pre class="code-box">${esc(JSON.stringify(d.metadata, null, 2))}</pre>
        <p class="small"><strong>Embedded Leak Score:</strong> ${esc(d.exposure.risk_score)}/100 (${esc(d.findings.length)} finding(s))</p>
      `;
    } catch (err) {
      out.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  // --- Watchlists, Hybrid RAG Search & AI Feedback ---
  async function refreshWatchlists() {
    const container = document.getElementById("watchlist-list");
    if (!container) return;
    try {
      const res = await apiJson("/api/v1/watchlists");
      if (!res.data.length) {
        container.innerHTML = '<div class="small muted">No monitored assets yet. Add a domain, brand, email, or IP above.</div>';
        return;
      }
      container.innerHTML = res.data
        .map(
          (a) => `
        <div class="list-item">
          <div>
            <strong>${esc(a.label)}</strong> <span class="badge badge-info">${esc(a.asset_type)}</span>
            <div class="small muted"><code>${esc(a.value)}</code> · Last Risk: ${esc(a.last_risk_score)}/100</div>
          </div>
          <div class="btn-group">
            <button type="button" class="btn btn-secondary wl-run" data-id="${esc(a.id)}">Re-Scan</button>
            <button type="button" class="btn btn-ghost wl-del" data-id="${esc(a.id)}">Remove</button>
          </div>
        </div>`
        )
        .join("");

      container.querySelectorAll(".wl-run").forEach((b) =>
        b.addEventListener("click", async () => {
          const r = await apiJson(`/api/v1/watchlists/${encodeURIComponent(b.dataset.id)}/run`, { method: "POST" });
          await loadScanDetails(r.data.job.id);
          refreshWatchlists();
        })
      );
      container.querySelectorAll(".wl-del").forEach((b) =>
        b.addEventListener("click", async () => {
          await apiJson(`/api/v1/watchlists/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" });
          refreshWatchlists();
        })
      );
    } catch (_) {}
  }

  document.getElementById("form-watchlist").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiJson("/api/v1/watchlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          asset_type: document.getElementById("wl-type").value,
          value: document.getElementById("wl-value").value.trim(),
          label: document.getElementById("wl-label").value.trim(),
        }),
      });
      document.getElementById("wl-value").value = "";
      refreshWatchlists();
    } catch (err) {
      notify(err.message);
    }
  });

  document.getElementById("form-rag-search").addEventListener("submit", async (e) => {
    e.preventDefault();
    const q = document.getElementById("rag-query").value.trim();
    const box = document.getElementById("rag-results");
    try {
      const res = await apiJson("/api/v1/tools/rag-search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: q, top_k: 4 }),
      });
      box.innerHTML = res.data.results
        .map(
          (c) => `
        <div class="result-box" style="margin-top:4px;">
          <div class="row-between">
            <strong>${esc(c.title)}</strong>
            <span class="small muted">RRF: ${esc(c.rerank_score)} · BM25: #${esc(c.bm25_rank || "-")}</span>
          </div>
          <p class="small">${esc(c.content)}</p>
          <a class="small" href="${esc(c.source_url)}" target="_blank" rel="noopener noreferrer">${esc(c.source_url)} &nearr;</a>
        </div>`
        )
        .join("");
    } catch (err) {
      box.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  async function sendFeedback(rating) {
    if (!currentJobId) return;
    const note = document.getElementById("fb-note").value.trim();
    const status = document.getElementById("fb-status");
    try {
      await apiJson("/api/v1/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ job_id: currentJobId, rating, correction: note || null }),
      });
      status.textContent = "Saved to feedback ledger.";
      document.getElementById("fb-note").value = "";
    } catch (err) {
      status.textContent = err.message;
    }
  }
  document.getElementById("btn-fb-up").addEventListener("click", () => sendFeedback("up"));
  document.getElementById("btn-fb-down").addEventListener("click", () => sendFeedback("down"));

  async function refreshRecentScans() {
    const box = document.getElementById("recent-scans");
    if (!box) return;
    try {
      const res = await apiJson("/api/v1/scans?limit=10");
      if (!res.data.length) {
        box.innerHTML = '<div class="small muted">No scans in this session yet. Search any indicator above or open the sample report.</div>';
        return;
      }
      box.innerHTML = res.data
        .map(
          (j) => `
        <div class="list-item">
          <div>
            ${badge(j.severity)} <strong>${esc(j.scan_type)}</strong> — <code>${esc(j.target)}</code>
            <div class="small muted">ID: ${esc(j.id)} · Status: ${esc(j.status)} · Risk: ${esc(j.risk_score)}/100</div>
          </div>
          <button type="button" class="btn btn-ghost view-scan" data-id="${esc(j.id)}">Inspect</button>
        </div>`
        )
        .join("");
      box.querySelectorAll(".view-scan").forEach((b) =>
        b.addEventListener("click", () => loadScanDetails(b.dataset.id))
      );
    } catch (_) {}
  }

  // --- Threat Feeds Hub, CISA KEV & Data Source Matrix ---
  async function refreshFeedsMatrix() {
    const box = document.getElementById("feeds-matrix");
    if (!box) return;
    try {
      const res = await apiJson("/api/v1/feeds/status");
      const d = res.data;
      const renderGroup = (title, map) => {
        const badges = Object.entries(map)
          .map(
            ([k, active]) =>
              `<span class="badge ${active ? "badge-ok" : "badge-info"}" style="margin:2px;">${esc(k)}: ${active ? "ACTIVE" : "OPTIONAL KEY"}</span>`
          )
          .join(" ");
        return `<div class="result-box" style="margin-top:4px;"><strong>${esc(title)}</strong><div style="margin-top:8px;display:flex;flex-wrap:wrap;gap:4px;">${badges}</div></div>`;
      };
      box.innerHTML =
        `<p class="small muted"><strong>${esc(d.active_total)} / ${esc(d.total_integrations)}</strong> feeds active · Synthesis: <code>${esc(d.ai_llm_provider)}</code></p>` +
        renderGroup("Built-in Zero-Key Feeds (Active Out of the Box)", d.free_zero_key_feeds) +
        renderGroup("Optional API-Key Integrations", d.enterprise_keyed_feeds);
    } catch (_) {}
  }

  const tfForm = document.getElementById("form-threat-feed");
  if (tfForm) {
    tfForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const ind = document.getElementById("tf-indicator").value.trim();
      const kind = document.getElementById("tf-kind").value || null;
      const out = document.getElementById("tf-result");
      if (!ind) return;
      out.classList.remove("hidden");
      out.textContent = "Querying threat intelligence feeds in parallel…";
      try {
        const tfHeaders = { "Content-Type": "application/json" };
        if (turnstileEnabled && tfTurnstileToken) tfHeaders["X-Turnstile-Token"] = tfTurnstileToken;
        const res = await apiJson("/api/v1/tools/threat-feeds", {
          method: "POST",
          headers: tfHeaders,
          body: JSON.stringify({ indicator: ind, kind, redact: true }),
        });
        const d = res.data;
        const rows = (d.findings || [])
          .map((f) => `<li>${badge(f.severity)} <strong>${esc(f.collector)}:</strong> ${esc(f.title)}</li>`)
          .join("");
        out.innerHTML = `
          <div class="row-between"><strong>${esc(d.indicator)} (${esc(d.indicator_type)})</strong> <span class="small muted">${esc(d.feeds_queried.length)} feeds queried</span></div>
          <ul style="margin:8px 0;padding-left:18px;">${rows || "<li>No malicious, infostealer, or ransomware matches returned.</li>"}</ul>
          <details><summary class="small muted" style="cursor:pointer;">Raw Feed Responses</summary><pre class="code-box">${esc(JSON.stringify(d.feeds, null, 2))}</pre></details>
        `;
      } catch (err) {
        out.innerHTML = `${badge("high")} ${esc(err.message)}`;
      } finally {
        if (turnstileEnabled) resetTfTurnstile();
      }
    });
  }

  const tfSseBtn = document.getElementById("btn-tf-sse-scan");
  if (tfSseBtn) {
    tfSseBtn.addEventListener("click", async () => {
      const ind = document.getElementById("tf-indicator").value.trim();
      const kind = document.getElementById("tf-kind").value || null;
      if (!ind) return;
      try {
        await startScan("threat_intel", ind, { indicator_type: kind, redact: true });
      } catch (err) {
        notify(err.message);
      }
    });
  }

  const kevForm = document.getElementById("form-cisa-kev");
  if (kevForm) {
    kevForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const raw = document.getElementById("kev-cves").value;
      const cves = raw.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
      const out = document.getElementById("kev-result");
      if (!cves.length) return;
      out.classList.remove("hidden");
      out.textContent = "Checking CISA KEV catalog…";
      try {
        const res = await apiJson("/api/v1/tools/cisa-kev", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cves }),
        });
        const d = res.data;
        const items = (d.matches || [])
          .map((m) => `<li>${badge("critical")} <strong>${esc(m.cve_id)}</strong> — ${esc(m.vendor)} ${esc(m.product)} (${esc(m.name)}) · Ransomware: <code>${esc(m.ransomware_use)}</code> · Due: <code>${esc(m.due_date)}</code></li>`)
          .join("");
        out.innerHTML = `<strong>Status: ${esc(d.status)} (${esc(d.matched_count)} KEV match(es))</strong><ul style="margin:8px 0 0;padding-left:18px;">${items || "<li>None of the supplied CVEs appear in CISA KEV.</li>"}</ul>`;
      } catch (err) {
        out.innerHTML = `${badge("high")} ${esc(err.message)}`;
      } finally {
        if (turnstileEnabled) resetTfTurnstile();
      }
    });
  }

  const btnRefreshFeeds = document.getElementById("btn-refresh-feeds");
  if (btnRefreshFeeds) btnRefreshFeeds.addEventListener("click", refreshFeedsMatrix);

  document.getElementById("btn-reload-scans").addEventListener("click", refreshRecentScans);

  loadPublicConfig();
  refreshTelemetry();
  onFirstOpen("history", refreshRecentScans);
  onFirstOpen("tool-watch", refreshWatchlists);
  onFirstOpen("tool-threat", refreshFeedsMatrix);
})();
