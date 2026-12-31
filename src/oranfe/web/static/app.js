/* Oranfe v1.0 Command Center Client — Zero-Dependency, CSP-Safe, XSS-Hardened */
(function () {
  "use strict";

  let activeEventSource = null;
  let currentJobId = null;
  let koboguardUrl = "https://koboguard.vercel.app";
  let turnstileEnabled = false;
  let turnstileSiteKey = "";
  let scanWidgetId = undefined;
  let scanTurnstileToken = "";
  let tfWidgetId = undefined;
  let tfTurnstileToken = "";
  let reportIncomplete = false; // true when some data sources could not be reached for the current report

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
          if (st) st.textContent = "Turnstile failed to load — verify allowed hostname in Cloudflare.";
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
      if (cfg.data && "koboguard_url" in cfg.data) {
        koboguardUrl = String(cfg.data.koboguard_url || "").replace(/\/+$/, "");
        const kgBtn = document.getElementById("btn-koboguard-open");
        if (kgBtn && koboguardUrl) kgBtn.href = `${koboguardUrl}/`;
      }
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

  // --- Inline notices (replaces blocking notify() dialogs) ---
  let noticeTimer = null;
  function notify(message) {
    const el = document.getElementById("notice");
    if (!el) return;
    el.textContent = message;
    el.classList.remove("hidden");
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => el.classList.add("hidden"), 8000);
  }

  // --- Theme: follows the system until the user picks one; the choice is remembered ---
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

  // --- Load heavier sections only when the user opens them (fewer requests on first paint) ---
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
    if (/^https?:\/\/\S+/i.test(v)) return { label: "KOBOGUARD", scanType: "koboguard_handoff", opts: { kind: "link" } };
    if (/\*{1,2}(?:21|61|62|67|004|72)\*[\+]?\d{6,15}#?/.test(v)) return { label: "KOBOGUARD", scanType: "koboguard_handoff", opts: { kind: "ussd" } };
    if (/^[a-fA-F0-9]{64}$/.test(v)) return { label: "SHA-256", scanType: "threat_intel", opts: { indicator_type: "sha256" } };
    if (/^0x[a-fA-F0-9]{40}$/.test(v) || /^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(v) || /^(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(v)) return { label: "CRYPTO", scanType: "crypto_wallet", opts: {} };
    if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) return { label: "EMAIL", scanType: "individual", opts: { email: v } };
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v) || /^[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*$/i.test(v)) return { label: "PUBLIC IP", scanType: "infrastructure", opts: {} };
    // Phone: 7-15 digits, optional leading +, spaces/dashes/brackets allowed. Local formats such as
    // 08012345678 or (0801) 234-5678 are parsed server-side with the default region (NG).
    if (/^\+?[\d\s().-]+$/.test(v) && /^\+?\d{7,15}$/.test(v.replace(/[\s().-]/g, ""))) return { label: "PHONE", scanType: "individual", opts: { phone: v } };
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(v) && !v.includes(" ")) return { label: "DOMAIN", scanType: "organization", opts: { include_brand_radar: true } };
    if (v.length > 45 || v.includes(" ")) {
      // Secrets, cloud keys, PEM headers, DB URIs, JWTs, or payment card numbers stay in Oranfe's secret/PII scanner;
      // everyday suspicious messages or embedded links are routed to KòbòGuard first.
      const looksLikeSecretOrCard = /(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|rk)_(?:live|test)_|gh[pousr]_|BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{10,}\.|(?:postgres|mysql|mongodb|redis)s?:\/\/|(?:\b\d{4}[ -]?){3}\d{4}\b|\b(?:API_KEY|SECRET_KEY|PASSWORD)\s*[:=]/i.test(v);
      if (looksLikeSecretOrCard) return { label: "PII / TEXT", scanType: "pii_scan", opts: { content: v } };
      return { label: "KOBOGUARD", scanType: "koboguard_handoff", opts: { kind: "message" } };
    }
    return { label: "USERNAME", scanType: "individual", opts: { username: v } };
  }

  const omnibarInput = document.getElementById("omnibar-input");
  const omnibarType = document.getElementById("omnibar-type");
  const omnibarForm = document.getElementById("form-omnibar");
  const koboHandoff = document.getElementById("koboguard-handoff");
  const koboHandoffCopy = document.getElementById("koboguard-handoff-copy");
  const koboOpenBtn = document.getElementById("btn-koboguard-open");

  function syncKoboGuardHandoff(raw, detected) {
    if (!koboHandoff) return;
    const isHandoff = Boolean(koboguardUrl) && detected && detected.scanType === "koboguard_handoff";
    koboHandoff.classList.toggle("hidden", !isHandoff);
    if (!isHandoff) return;
    const kind = detected.opts && detected.opts.kind;
    if (koboHandoffCopy) {
      koboHandoffCopy.textContent =
        kind === "link"
          ? "You pasted a website link. KòbòGuard checks Nigerian bank, fintech, telco & government phishing links and unmasks shorteners safely (copied to clipboard, never placed in the URL)."
          : kind === "ussd"
          ? "You pasted a USSD call-forwarding code (*21* / *61* / *004*). KòbòGuard gives immediate ##002# rescue steps in English & Pidgin."
          : "You pasted a message. Copy it and check with KòbòGuard for Nigerian scams, fake bank alerts, or hijacks — or scan it in Oranfe for leaked API keys & PII.";
    }
    if (koboOpenBtn) {
      koboOpenBtn.href = `${koboguardUrl}/`;
    }
  }
  if (koboOpenBtn && omnibarInput) {
    koboOpenBtn.addEventListener("click", () => {
      const raw = omnibarInput.value.trim();
      if (raw && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(raw).catch(() => {});
      }
    });
  }

  if (omnibarInput && omnibarType) {
    omnibarInput.addEventListener("input", () => {
      const detected = classifyOmnibar(omnibarInput.value);
      omnibarType.textContent = detected.label;
      omnibarType.classList.toggle("is-typed", detected.label !== "AUTO");
      syncKoboGuardHandoff(omnibarInput.value, detected);
    });
  }
  if (omnibarForm && omnibarInput) {
    omnibarForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const raw = omnibarInput.value.trim();
      if (!raw) return;
      const detected = classifyOmnibar(raw);
      if (detected.scanType === "koboguard_handoff") {
        syncKoboGuardHandoff(raw, detected);
        if (koboOpenBtn) koboOpenBtn.focus();
        return;
      }
      try {
        await startScan(detected.scanType, raw, { ...detected.opts, redact: true });
      } catch (err) {
        notify(err.message);
      }
    });
  }
  const scanSecretsAnywayBtn = document.getElementById("btn-scan-secrets-anyway");
  if (scanSecretsAnywayBtn && omnibarInput) {
    scanSecretsAnywayBtn.addEventListener("click", async () => {
      const raw = omnibarInput.value.trim();
      if (!raw) return;
      try {
        await startScan("pii_scan", raw, { content: raw, redact: true });
      } catch (err) {
        notify(err.message);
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
    const hints = ["name@company.com", "+2348012345678", "company.com", "8.8.8.8", "@username"];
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

  // --- Report: score, severity bar, grouped findings ---
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const TYPE_LABEL = {
    individual: "Person check", organization: "Organisation scan", brand: "Brand lookalikes",
    staff_audit: "Staff audit", infrastructure: "IP exposure", threat_intel: "Threat intel",
    infostealer: "Infostealer intel", pii_scan: "Text scan", crypto_wallet: "Crypto wallet triage",
    darkweb_crawl: "Crawl",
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
    const numScore = Math.max(0, Math.min(100, Number(score) || 0));
    const hasExposure = (findings || []).some((f) => String(f.severity || "info").toLowerCase() !== "info");
    const isClear = !hasExposure && numScore === 0;
    countUp(document.getElementById("score-value"), numScore);
    if (label) {
      // "clear" would be a false reassurance when some sources could not be checked.
      label.textContent = isClear ? (reportIncomplete ? "not verified" : "clear") : (reportIncomplete ? `${s} · partial` : s);
      label.className = `score-label sev-${isClear ? (reportIncomplete ? "medium" : "ok") : s}`;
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
      if (isClear) {
        legend.textContent = counts.info ? `No exposure found · ${counts.info} info` : "No exposure found";
      } else {
        legend.textContent = parts.length ? parts.join(" · ") : "No exposure found";
      }
    }
  }

  // --- Health & Golden Signals Telemetry ---
  async function refreshTelemetry() {
    const pill = document.getElementById("health-pill");
    if (!pill) return;
    try {
      const health = await apiJson("/api/health");
      const ok = health.data.status === "healthy";
      pill.innerHTML = `<span class="status-dot${ok ? "" : " status-dot-warn"}"></span><span class="status-text">${ok ? "Operational" : "Degraded"}</span>`;
    } catch (err) {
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
              <strong>${pwned ? "EXPOSED IN KNOWN BREACHES" : "NOT FOUND IN PWNED PASSWORDS"}</strong>
              ${badge(pwned ? "critical" : "ok")}
            </div>
            <p class="small muted">Mode: <code>browser_zero_knowledge_k_anonymity</code> · Sent SHA-1 Prefix: <code>${esc(prefix)}</code> · Plaintext transmitted: <strong>NO</strong></p>
            <p>${pwned
              ? `Observed <strong>${count.toLocaleString()}</strong> time(s) in known breach corpora. Rotate immediately and enable FIDO2/Passkey MFA.`
              : "Not observed in Pwned Passwords range results. Use a unique 16+ char passphrase in a password manager."}</p>
          `;
        } else {
          const res = await apiJson("/api/v1/tools/password-check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password: pw }),
          });
          const d = res.data;
          out.innerHTML = `
            <div class="row-between"><strong>${d.pwned ? "EXPOSED" : "CLEAN"}</strong> ${badge(d.severity)}</div>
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
      panel.textContent = "No AI analysis available yet.";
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

  function formatEvidenceValue(val) {
    if (val === undefined || val === null || val === "") return "";
    if (Array.isArray(val)) {
      return val.map((item) => formatEvidenceValue(item)).filter(Boolean).join(", ");
    }
    if (typeof val === "object") {
      // Friendly formatting for structured OSINT objects (never emit "[object Object]")
      const primary = val.url || val.domain || val.name || val.email || val.breach || val.ioc || val.malware || val.keyword || val.title;
      if (primary) {
        const count = val.occurrence ?? val.count ?? val.hits;
        return count !== undefined && count !== null && count !== "" ? `${primary} (${count})` : String(primary);
      }
      const pairs = Object.entries(val)
        .filter(([k, v]) => k.toLowerCase() !== "total" && v !== undefined && v !== null && v !== "" && v !== 0 && v !== false)
        .slice(0, 8)
        .map(([k, v]) => (typeof v === "number" ? `${k} (${v})` : `${k}: ${formatEvidenceValue(v)}`));
      return pairs.join(", ");
    }
    return String(val);
  }

  function renderEvidenceRows(ev) {
    if (!ev || typeof ev !== "object") return "";
    const rows = [];
    const add = (label, val, isCode = false) => {
      const text = formatEvidenceValue(val);
      if (!text) return;
      rows.push(`<dt>${esc(label)}</dt><dd>${isCode ? `<code>${esc(text)}</code>` : esc(text)}</dd>`);
    };
    add("Breach site", ev.breach_name || ev.name);
    add("Domain", ev.domain, true);
    add("Breach date", ev.breach_date);
    add("Exposed data", ev.exposed_data || ev.data_classes);
    if (ev.password_risk && ev.password_risk !== "unknown") {
      add("Password risk", ev.password_risk, true);
    }
    add("Industry", ev.industry);
    add("Leaked in", ev.breaches || ev.databases || ev.sources);
    add("Compromised names", ev.compromised_names);
    add("Affected staff emails", ev.sample_staff_emails, true);
    add("Usernames", ev.usernames, true);
    if (Array.isArray(ev.compromised_identities) && ev.compromised_identities.length) {
      const items = ev.compromised_identities.map((p) => {
        const name = p.name ? `${esc(p.name)} · ` : "";
        const on = (p.compromised_on || []).length ? ` — compromised on: ${esc(p.compromised_on.join(", "))}` : "";
        const sites = (p.websites || []).length ? ` — sites: ${esc(p.websites.join(", "))}` : "";
        return `<li>${name}<code>${esc(p.email)}</code>${on}${sites}</li>`;
      });
      rows.push(`<dt>Compromised accounts</dt><dd><ul class="f-people">${items.join("")}</ul></dd>`);
    }
    add("Identified via", ev.identity_sources);
    add("Visibility", ev.visibility_note);
    add("Staff checked", ev.staff_checked_count);
    add("Discovery sources", ev.discovery_sources, true);
    if (ev.password_records_count) {
      add("Password records", `${Number(ev.password_records_count).toLocaleString()} credential record(s) (redacted)`, true);
    }
    if (ev.total_records) {
      add("Total records", Number(ev.total_records).toLocaleString());
    }
    if (typeof ev.employee_password_strength === "string" && ev.employee_password_strength) {
      add("Employee password stats", ev.employee_password_strength, true);
    } else if (ev.employee_password_strength && typeof ev.employee_password_strength === "object" && Object.keys(ev.employee_password_strength).length) {
      const summaryPairs = Object.entries(ev.employee_password_strength)
        .filter(([, v]) => v !== null && v !== undefined && v !== "")
        .slice(0, 5)
        .map(([k, v]) => `${k}: ${formatEvidenceValue(v)}`);
      if (summaryPairs.length) add("Employee password stats", summaryPairs.join(" · "), true);
    }
    if (typeof ev.user_password_strength === "string" && ev.user_password_strength) {
      add("User password stats", ev.user_password_strength, true);
    } else if (ev.user_password_strength && typeof ev.user_password_strength === "object" && Object.keys(ev.user_password_strength).length) {
      const summaryPairs = Object.entries(ev.user_password_strength)
        .filter(([, v]) => v !== null && v !== undefined && v !== "")
        .slice(0, 5)
        .map(([k, v]) => `${k}: ${formatEvidenceValue(v)}`);
      if (summaryPairs.length) add("User password stats", summaryPairs.join(" · "), true);
    }
    add("Emergency recovery", ev.recovery_code);
    add("Matched codes", ev.matched_codes, true);
    add("Impersonated brand", ev.impersonated_brand);
    add("Official brand", ev.official_brand_verified);
    add("Official domains", ev.official_domains, true);
    add("Final URL", ev.final_url, true);
    if (Array.isArray(ev.redirect_chain) && ev.redirect_chain.length > 1) {
      add("Redirect hops", ev.redirect_chain.join(" -> "), true);
    }
    if (ev.domain_age_days !== undefined && ev.domain_age_days !== null && ev.domain_age_days !== "") {
      add("Domain age", `${ev.domain_age_days} day(s)`);
    }
    add("Page title", ev.page_title);
    add("Form lures", ev.form_lures);
    add("Lure keywords", ev.lure_keywords, true);
    add("Original carrier", ev.original_carrier);
    add("Live carrier", ev.live_carrier);
    add("Caller name", ev.caller_name);
    add("Fraud score", ev.fraud_score, true);
    add("Line type", ev.live_line_type || ev.line_type, true);
    add("Region", ev.region);
    add("Location", ev.location);
    add("Timezones", ev.timezones);
    add("Critical APK permissions", ev.critical_permissions, true);
    add("Sensitive APK permissions", ev.sensitive_permissions, true);
    add("Package hints", ev.package_hints, true);
    add("Network", ev.network);
    if (ev.tx_count !== undefined && ev.tx_count !== null && ev.tx_count !== "") {
      add("Transactions", Number(ev.tx_count).toLocaleString());
    }
    add("Total received", ev.total_received_btc, true);
    add("Current balance", ev.current_balance_btc, true);
    add("Risk tag", ev.red_tag || ev.public_tag);
    add("Wallet label", ev.wallet_label);
    add("Summary", ev.details);
    add("Password note", ev.password_guidance);
    add("Stealers", ev.stealers_count ? `${ev.stealers_count} infostealer log(s)` : "");
    add("Compromised employees", ev.employees_compromised);
    add("Compromised users", ev.users_compromised);
    add("Third-party staff", ev.third_party_employees);
    add("Last employee hit", ev.last_employee_compromised, true);
    add("Last user hit", ev.last_user_compromised, true);
    add("Stealer families", ev.stealer_families, true);
    add("Compromised websites", ev.urls, true);
    add("Employee portals", ev.employees_urls, true);
    add("User / client portals", ev.clients_urls, true);
    add("Third-party websites", ev.third_party_domains, true);
    add("Affected machines", ev.affected_machines, true);
    add("Matched companies", ev.companies, true);
    add("Email attribution", ev.attribution_note);
    add("Sensitive subdomains", ev.sensitive_subdomains, true);
    if (ev.total_subdomains) {
      add("Total CT subdomains", Number(ev.total_subdomains).toLocaleString());
    }
    add("Missing headers", ev.missing_headers, true);
    add("Email grade", ev.grade, true);
    add("SPF", ev.spf, true);
    add("DMARC", ev.dmarc, true);
    add("Threat tags", ev.tags, true);
    add("Threat pulses", ev.pulses);
    add("GTI verdict", ev.verdict, true);
    if (ev.threat_score !== undefined && ev.threat_score !== null && ev.threat_score !== "") {
      add("GTI threat score", `${ev.threat_score}/100`, true);
    }
    add("GTI summary", ev.description);
    add("Categories", ev.categories);
    add("Open ports", ev.ports, true);
    add("CVEs", ev.vulns || ev.cves, true);
    add("Lookalikes", ev.lookalikes);
    add("Pastes", ev.pastes_count ? `${ev.pastes_count} public paste dump(s)` : "");
    if (Array.isArray(ev.matches) && ev.matches.length) {
      const mText = ev.matches.map((m) => (typeof m === "object" ? (m.url || m.indicator_type || JSON.stringify(m)) : String(m))).slice(0, 6);
      add("Matches", mText, true);
    }
    if (Array.isArray(ev.records) && ev.records.length) {
      add("Records", `${ev.records.length} record(s) matched`);
    }
    if (Array.isArray(ev.pivot_links) && ev.pivot_links.length) {
      const safeLinks = ev.pivot_links
        .filter((p) => p && typeof p.url === "string" && /^https?:\/\//i.test(p.url))
        .map((p) => `<a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">${esc(p.label || p.url)} &nearr;</a>`);
      if (safeLinks.length) {
        rows.push(`<dt>Passive pivots</dt><dd>${safeLinks.join(" · ")}</dd>`);
      }
    }
    return rows.join("");
  }

  function renderFindings(findings) {
    const list = document.getElementById("findings-list");
    if (!list) return;
    if (!findings || !findings.length) {
      list.innerHTML = '<p class="f-empty">Nothing found. No exposure was discovered in this scan.</p>';
      return;
    }
    const groups = SEVERITIES.map((sev) => [sev, findings.filter((f) => String(f.severity || "info").toLowerCase() === sev)]).filter(([, items]) => items.length);
    let shownIdx = 0;
    list.innerHTML = groups
      .map(([sev, items]) => `
        <h4 class="f-group sev-${sev}">${sev} · ${items.length}</h4>
        ${items.map((f) => {
          const autoOpen = (shownIdx < 3 && (sev === "critical" || sev === "high")) || findings.length <= 2;
          shownIdx += 1;
          return `
          <details class="finding"${autoOpen ? " open" : ""}>
            <summary><span class="f-title">${esc(f.title)}</span><span class="f-src">${esc(f.collector)}</span></summary>
            <dl class="f-body">
              <dt>Entity</dt><dd><code>${esc(f.normalized_value)}</code></dd>
              ${renderEvidenceRows(f.evidence)}
              <dt>Category</dt><dd>${esc(f.category)}</dd>
              <dt>Confidence</dt><dd>${esc(f.confidence)}</dd>
              ${f.source_url && !/xposedornot\.com/i.test(f.source_url) ? `<dt>Source</dt><dd><a href="${esc(f.source_url)}" target="_blank" rel="noopener noreferrer">${esc(f.source_url)} &nearr;</a></dd>` : ""}
            </dl>
          </details>`;
        }).join("")}`)
      .join("");
  }

  // --- Client-side serverless-safe report export + ephemeral sessionStorage history ---
  const SESSION_SCANS_KEY = "oranfe_session_scans";

  function saveScanToSession(payload) {
    if (!payload || !payload.job || payload.sample) return;
    try {
      const existing = JSON.parse(sessionStorage.getItem(SESSION_SCANS_KEY) || "[]");
      const filtered = existing.filter((item) => item && item.job && item.job.id !== payload.job.id);
      filtered.unshift(payload);
      sessionStorage.setItem(SESSION_SCANS_KEY, JSON.stringify(filtered.slice(0, 10)));
    } catch (_) {}
  }

  function loadSessionScans() {
    try {
      const items = JSON.parse(sessionStorage.getItem(SESSION_SCANS_KEY) || "[]");
      return Array.isArray(items) ? items : [];
    } catch (_) {
      return [];
    }
  }

  function buildMarkdownReport(payload) {
    const job = payload.job || {};
    const findings = payload.findings || [];
    const ai = job.ai_analysis || {};
    const lines = [
      "# Oranfe Exposure & OSINT Intelligence Report",
      "",
      `- **Scan ID:** \`${job.id || "local"}\``,
      `- **Type:** \`${job.scan_type || ""}\``,
      `- **Target:** \`${job.target || ""}\``,
      `- **Status:** \`${job.status || ""}\``,
      `- **Risk Score:** **${job.risk_score ?? 0}/100** (\`${String(job.severity || "info").toUpperCase()}\`)`,
      "",
      "## Executive Summary",
      ai.executive_summary || "No executive summary generated.",
      "",
      "## Attack Path Assessment",
      ai.attack_path_summary || "N/A",
      "",
      `## Findings (${findings.length})`,
      "",
      "| Severity | Source | Title | Entity | Details |",
      "| :--- | :--- | :--- | :--- | :--- |",
    ];
    findings.forEach((f) => {
      const ev = f.evidence || {};
      const detailParts = [];
      if (ev.breach_date) detailParts.push(`Date: ${ev.breach_date}`);
      if (ev.exposed_data && ev.exposed_data.length) detailParts.push(`Data: ${ev.exposed_data.join(", ")}`);
      if (ev.password_risk && ev.password_risk !== "unknown") detailParts.push(`Password risk: ${ev.password_risk}`);
      if (ev.breaches && ev.breaches.length) detailParts.push(`Breaches: ${ev.breaches.join(", ")}`);
      const title = String(f.title || "").replace(/\|/g, "/");
      const det = detailParts.join(" · ").replace(/\|/g, "/");
      lines.push(`| ${String(f.severity || "info").toUpperCase()} | ${f.collector || ""} | ${title} | \`${f.normalized_value || ""}\` | ${det} |`);
    });
    lines.push("", "## Grounded Remediation Playbook", "");
    (ai.remediation_steps || []).forEach((s, i) => {
      lines.push(`${i + 1}. **[${s.priority || "P2"}] ${s.action || ""}**`);
      lines.push(`   - ${s.rationale || ""}`);
      if (s.source_url) lines.push(`   - Reference: ${s.source_url}`);
    });
    lines.push("", "---", "Generated by Oranfe (Authorised Defensive OSINT Platform).");
    return lines.join("\n");
  }

  function buildCsvReport(payload) {
    const findings = payload.findings || [];
    const cell = (v) => `"${String(v == null ? "" : v).replace(/"/g, '""')}"`;
    const rows = [["severity", "category", "collector", "title", "entity", "confidence", "breach_date", "exposed_data", "password_risk", "source_url"].join(",")];
    findings.forEach((f) => {
      const ev = f.evidence || {};
      rows.push([
        cell(f.severity),
        cell(f.category),
        cell(f.collector),
        cell(f.title),
        cell(f.normalized_value),
        cell(f.confidence),
        cell(ev.breach_date || ""),
        cell(Array.isArray(ev.exposed_data) ? ev.exposed_data.join("; ") : (Array.isArray(ev.breaches) ? ev.breaches.join("; ") : "")),
        cell(ev.password_risk || ""),
        cell(f.source_url || ""),
      ].join(","));
    });
    return rows.join("\n");
  }

  function downloadBlob(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  function bindLocalExport(id, ext, mime, builder) {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("click", (e) => {
      if (!latestScanPayload || !latestScanPayload.job) return;
      e.preventDefault();
      const jobId = String(latestScanPayload.job.id || "report").replace(/[^a-zA-Z0-9_-]/g, "_");
      downloadBlob(`oranfe_${jobId}.${ext}`, builder(latestScanPayload), mime);
    });
  }
  bindLocalExport("export-md", "md", "text/markdown;charset=utf-8", buildMarkdownReport);
  bindLocalExport("export-csv", "csv", "text/csv;charset=utf-8", buildCsvReport);
  bindLocalExport("export-json", "json", "application/json;charset=utf-8", (p) => JSON.stringify(p, null, 2));

  function setReportHeader(job) {
    const title = document.getElementById("scan-title");
    const meta = document.getElementById("scan-meta");
    if (title) title.textContent = job.target || job.id;
    if (meta) meta.textContent = `${TYPE_LABEL[job.scan_type] || job.scan_type} · ${job.status}`;
    // Sources that could not be reached add no findings, which looks like a clean result. Say so.
    const health = (job.summary && job.summary.source_health) || (job.ai_analysis && job.ai_analysis.source_health) || null;
    const unavailable = health && Array.isArray(health.unavailable) ? health.unavailable : [];
    reportIncomplete = unavailable.length > 0;
    const warn = document.getElementById("scan-warning");
    if (warn) {
      if (reportIncomplete) {
        const shown = unavailable.slice(0, 6).join(", ") + (unavailable.length > 6 ? ` and ${unavailable.length - 6} more` : "");
        warn.textContent = `Incomplete result: ${unavailable.length} of ${health.total || unavailable.length} data sources could not be reached from this server (${shown}). "No findings" here does not mean you are clear. Try again, or check the network, proxy or firewall settings of the machine running Oranfe.`;
      } else {
        warn.textContent = "";
      }
      warn.classList.toggle("hidden", !reportIncomplete);
    }
    // A phone-only search inspects the number itself; it is not looked up in breach data.
    const note = document.getElementById("scan-note");
    if (note) {
      const phoneOnly = job.scan_type === "individual" && classifyOmnibar(job.target || "").label === "PHONE";
      const isOrgDomain = job.scan_type === "organization";
      if (phoneOnly) {
        note.textContent =
          "Checked offline carrier, region & line type, searched the local leak index, and queried any configured dark-web feeds (IntelX / DeHashed). Use the passive pivots below or search your linked email for public breach dumps.";
        note.classList.remove("hidden");
      } else if (isOrgDomain) {
        note.textContent =
          "Domain scan includes staff email & password exposure checks (Hudson Rock infostealers, domain breaches, crawled @domain credential leaks, and configured DeHashed/LeakCheck feeds). Use Tool 03 for specific staff email audits or Tool 01 to test a password privately.";
        note.classList.remove("hidden");
      } else {
        note.textContent = "";
        note.classList.add("hidden");
      }
    }
  }

  // A sample report is local-only: no exports, and a banner makes clear it is simulated.
  function setReportMode(isSample) {
    const banner = document.getElementById("sample-banner");
    if (banner) banner.classList.toggle("hidden", !isSample);
    ["export-md", "export-csv", "export-json"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.classList.toggle("hidden", isSample);
    });
    if (isSample) {
      const note = document.getElementById("scan-note");
      if (note) note.classList.add("hidden");
    }
  }

  function renderSampleReport() {
    if (activeEventSource) {
      activeEventSource.close();
      activeEventSource = null;
    }
    const findings = [
      { severity: "critical", category: "infostealer_exposure", collector: "hudson_rock", confidence: "high",
        title: "Corporate employee credentials observed in RedLine infostealer telemetry",
        normalized_value: "fi***@acme-payments.example", source_url: "https://www.hudsonrock.com/threat-intelligence-cybercrime-tools" },
      { severity: "high", category: "brand_impersonation", collector: "brand_radar", confidence: "high",
        title: "Phishing-ready lookalike domain resolves with active MX mail servers",
        normalized_value: "acme-payments-login.example", source_url: "" },
      { severity: "medium", category: "email_security", collector: "domain_osint", confidence: "high",
        title: "DMARC policy is set to monitoring-only (p=none)",
        normalized_value: "v=DMARC1; p=none", source_url: "https://dmarc.org/overview/" },
      { severity: "low", category: "attack_surface", collector: "crt_sh", confidence: "medium",
        title: "Staging subdomain exposed in Certificate Transparency logs",
        normalized_value: "staging-admin.acme-payments.example", source_url: "https://crt.sh/" },
    ];
    const job = {
      id: "sample_report", scan_type: "organization", target: "acme-payments.example", status: "sample",
      risk_score: 82, severity: "critical",
      ai_analysis: {
        risk_score: 82, severity: "critical",
        executive_summary: "Observed 1 active infostealer credential exposure, 1 phishing-ready lookalike domain with live MX records, and a monitoring-only DMARC policy (p=none).",
        attack_path_summary: "Adversaries can replay stolen browser session cookies from infostealer logs or send spoofed invoices from acme-payments-login.example.",
        remediation_steps: [
          { priority: "P0", action: "Revoke active SSO sessions and rotate passwords for exposed staff accounts",
            rationale: "Infostealer malware captures session cookies alongside credentials; a password reset alone leaves stolen sessions active.",
            source_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" },
          { priority: "P1", action: "Enforce DMARC p=reject and start a registrar takedown for live lookalike MX domains",
            rationale: "A permissive DMARC policy allows exact-domain spoofing, and active MX lookalikes enable business-email-compromise reply threads.",
            source_url: "https://dmarc.org/overview/" },
        ],
        uncertainties: ["Sample demonstration report. Enter your own authorised email, domain or IP above to run a live scan."],
        ai_meta: { provider: "sample", model: "none", latency_ms: 0 },
      },
    };
    currentJobId = null;
    latestScanPayload = { sample: true, job, findings };
    document.getElementById("scan-workspace").classList.remove("hidden");
    setReportMode(true);
    setReportHeader(job);
    document.getElementById("scan-meta").textContent = "Sample · Organisation scan";
    updateRiskMeter(job.risk_score, job.severity, findings);
    renderFindings(findings);
    renderAiAnalysis(job.ai_analysis);
    const fbRow = document.getElementById("ai-feedback-row");
    if (fbRow) fbRow.classList.add("hidden");
    const log = document.getElementById("sse-log");
    if (log) {
      log.innerHTML = "";
      appendSseLine("sample_loaded", "Representative risk-ordered report loaded locally.");
    }
    document.getElementById("scan-workspace").scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
  }
  const sampleBtn = document.getElementById("btn-sample-report");
  if (sampleBtn) sampleBtn.addEventListener("click", renderSampleReport);

  async function loadScanDetails(jobId) {
    currentJobId = jobId;
    const ws = document.getElementById("scan-workspace");
    ws.classList.remove("hidden");
    setReportMode(false);
    document.getElementById("export-md").href = `/api/v1/scans/${encodeURIComponent(jobId)}/export?format=markdown`;
    document.getElementById("export-csv").href = `/api/v1/scans/${encodeURIComponent(jobId)}/export?format=csv`;
    document.getElementById("export-json").href = `/api/v1/scans/${encodeURIComponent(jobId)}/export?format=json`;
    let payloadData = null;
    try {
      const res = await apiJson(`/api/v1/scans/${encodeURIComponent(jobId)}`);
      payloadData = res.data;
    } catch (err) {
      const cached = loadSessionScans().find((item) => item.job && item.job.id === jobId);
      if (!cached) {
        notify(err.message);
        return;
      }
      payloadData = cached;
    }
    latestScanPayload = payloadData;
    saveScanToSession(payloadData);
    const job = payloadData.job;
    setReportHeader(job);
    updateRiskMeter(job.risk_score, job.severity, payloadData.findings || []);
    renderFindings(payloadData.findings);
    renderAiAnalysis(job.ai_analysis);
    ws.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
  }

  async function startScan(scanType, target, options = {}, attestation = null) {
    if (activeEventSource) {
      activeEventSource.close();
      activeEventSource = null;
    }
    const ws = document.getElementById("scan-workspace");
    ws.classList.remove("hidden");
    setReportMode(false);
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
    if (turnstileEnabled && !scanTurnstileToken) {
      const bar = document.getElementById("turnstile-bar");
      const st = document.getElementById("turnstile-status");
      if (st) st.textContent = "Please complete the Cloudflare Turnstile verification first.";
      if (bar) bar.scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }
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

    // Serverless mode completes inline — render immediately without waiting on cross-container SSE
    if (job.status === "completed") {
      latestScanPayload = res.data;
      saveScanToSession(res.data);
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
    const regionEl = document.getElementById("ind-region");
    const region = regionEl ? regionEl.value : "NG";
    const target = email || username || phone;
    if (!target) {
      notify("Enter at least an email, username, or phone number.");
      return;
    }
    try {
      await startScan("individual", target, { email: email || null, username: username || null, phone: phone || null, region, redact: true });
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

  // Domain TXT Challenge & Verify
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

  const brandPreset = document.getElementById("brand-ng-preset");
  if (brandPreset) {
    brandPreset.addEventListener("change", () => {
      const val = brandPreset.value.trim();
      const input = document.getElementById("brand-domain");
      if (val && input) input.value = val;
    });
  }

  const hrForm = document.getElementById("form-hudson-rock");
  const hrModeEl = document.getElementById("hr-mode");
  const hrQueryEl = document.getElementById("hr-query");
  if (hrModeEl && hrQueryEl) {
    const hrPlaceholders = {
      domain: "Enter domain name (e.g. company.com)",
      email: "Enter employee or user email (e.g. user@company.com)",
      username: "Enter username (e.g. admin_handle)",
      technology: "Enter technology (e.g. webmail, citrix, adfs, sso)",
      apk: "Enter APK package name or Google Play URL (e.g. com.whatsapp)",
      ip: "Enter public IP address (e.g. 1.1.1.1)",
    };
    hrModeEl.addEventListener("change", () => {
      hrQueryEl.placeholder = hrPlaceholders[hrModeEl.value] || "Enter query";
    });
    document.querySelectorAll(".hr-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        hrModeEl.value = btn.dataset.hrMode || "technology";
        hrModeEl.dispatchEvent(new Event("change"));
        hrQueryEl.value = btn.dataset.hrVal || "";
        hrQueryEl.focus();
      });
    });
  }
  if (hrForm && hrModeEl && hrQueryEl) {
    hrForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const q = hrQueryEl.value.trim();
      const mode = hrModeEl.value || "auto";
      if (!q) return;
      try {
        await startScan("infostealer", q, { mode, redact: true });
      } catch (err) {
        notify(err.message);
      }
    });
  }

  const cryptoCheckForm = document.getElementById("form-crypto-check");
  if (cryptoCheckForm) {
    cryptoCheckForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const addr = document.getElementById("crypto-address").value.trim();
      if (!addr) return;
      try {
        await startScan("crypto_wallet", addr, { fetch_live: true });
      } catch (err) {
        notify(err.message);
      }
    });
  }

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
      const findingsHtml = (d.findings || [])
        .map((f) => `<li>${badge(f.severity)} <strong>${esc(f.title)}</strong>${f.evidence && f.evidence.details ? ` — <span class="small muted">${esc(f.evidence.details)}</span>` : ""}</li>`)
        .join("");
      out.innerHTML = `
        <strong>${esc(d.filename)}</strong> (${esc(d.mime_type)}, ${d.size_bytes.toLocaleString()} bytes)
        <p class="small">SHA-256: <code>${esc(d.hashes.sha256)}</code></p>
        ${findingsHtml ? `<ul style="margin:8px 0;padding-left:18px;">${findingsHtml}</ul>` : ""}
        <p class="small"><strong>Metadata / Manifest Extracted:</strong></p>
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
      status.textContent = "Saved to AI eval feedback ledger.";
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
    let remoteJobs = [];
    try {
      const res = await apiJson("/api/v1/scans?limit=10");
      remoteJobs = res.data || [];
    } catch (_) {}
    const seen = new Set(remoteJobs.map((j) => j.id));
    const merged = [...remoteJobs];
    loadSessionScans().forEach((item) => {
      if (item && item.job && item.job.id && !seen.has(item.job.id)) {
        seen.add(item.job.id);
        merged.push(item.job);
      }
    });
    if (!merged.length) {
      box.innerHTML = '<div class="small muted">No scans in this session yet. Search any indicator above or open the sample report.</div>';
      return;
    }
    box.innerHTML = merged
      .slice(0, 10)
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
  }

  // --- Threat Feeds Hub, CISA KEV, Webhook Tester & 28-Feed Matrix ---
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
              `<span class="badge ${active ? "badge-ok" : "badge-info"}" style="margin:2px;">${esc(k)}: ${active ? "ACTIVE" : "KEY OPTIONAL"}</span>`
          )
          .join(" ");
        return `<div class="result-box" style="margin-top:4px;"><strong>${esc(title)}</strong><div style="margin-top:8px;display:flex;flex-wrap:wrap;gap:4px;">${badges}</div></div>`;
      };
      box.innerHTML =
        `<p class="small muted"><strong>${esc(d.active_total)} / ${esc(d.total_integrations)}</strong> integrations active · AI Engine: <code>${esc(d.ai_llm_provider)}</code></p>` +
        renderGroup("Free Zero-Key Feeds (Active Out of the Box)", d.free_zero_key_feeds) +
        renderGroup("Optional Enterprise Keyed Integrations (.env)", d.enterprise_keyed_feeds);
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
      out.textContent = "Querying multi-feed threat intelligence in parallel…";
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
          <ul style="margin:8px 0;padding-left:18px;">${rows || "<li>No malicious/infostealer/ransomware matches returned by queried feeds.</li>"}</ul>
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

  // First paint needs only two requests; the rest load when their section is opened.
  loadPublicConfig();
  refreshTelemetry();
  onFirstOpen("history", refreshRecentScans);
  onFirstOpen("tool-watch", refreshWatchlists);
  onFirstOpen("tool-threat", refreshFeedsMatrix);

  // Deep-link support from KòbòGuard (`/#tool-password` or `/?q=<email_or_domain>`)
  try {
    const params = new URLSearchParams(window.location.search);
    const q = (params.get("q") || "").trim();
    if (q && omnibarInput) {
      omnibarInput.value = q;
      omnibarInput.dispatchEvent(new Event("input"));
      omnibarInput.focus();
    }
    if (window.location.hash === "#tool-password") {
      const pwTool = document.getElementById("tool-password");
      const pwInput = document.getElementById("pw-input");
      if (pwTool) {
        pwTool.open = true;
        pwTool.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
      }
      if (pwInput) pwInput.focus();
    }
  } catch (_) {}
})();
