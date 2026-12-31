/* Neutral, factual Nigerian Banks & Fintechs Email-Security Posture Report client */
(function () {
  "use strict";

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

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

  function gradeBadge(grade) {
    const g = String(grade || "—");
    const cls = g === "A" || g === "B" ? "badge-ok" : g === "C" ? "badge-medium" : g === "D" || g === "F" ? "badge-high" : "badge-info";
    return `<span class="badge ${cls}">${esc(g)}</span>`;
  }

  async function loadReport() {
    const sector = document.getElementById("sector-filter").value;
    const summaryEl = document.getElementById("report-summary");
    const tbody = document.getElementById("posture-tbody");
    const tsEl = document.getElementById("report-timestamp");
    summaryEl.textContent = "Querying public DNS TXT, _dmarc, CAA and _mta-sts records…";
    tbody.innerHTML = '<tr><td colspan="8" style="padding:16px 8px;" class="muted">Running passive DNS lookups…</td></tr>';
    try {
      const qs = sector ? `?sector=${encodeURIComponent(sector)}` : "";
      const resp = await fetch(`/api/v1/reports/ng-email-posture${qs}`);
      const body = await resp.json();
      if (!resp.ok || !body.ok) {
        throw new Error((body.error && body.error.message) || `HTTP ${resp.status}`);
      }
      const d = body.data;
      const s = d.summary || {};
      if (tsEl) tsEl.textContent = `Observed ${d.generated_at} UTC${d.cache_hit ? " (cached)" : ""}`;
      summaryEl.innerHTML = `
        <strong>${esc(d.institution_count)} institutions observed:</strong>
        DMARC <code>p=reject</code>: <strong>${esc(s.dmarc_reject || 0)}</strong> ·
        <code>p=quarantine</code>: <strong>${esc(s.dmarc_quarantine || 0)}</strong> ·
        <code>p=none</code>: <strong>${esc(s.dmarc_none || 0)}</strong> ·
        missing: <strong>${esc(s.dmarc_missing || 0)}</strong>
      `;
      tbody.innerHTML = (d.institutions || [])
        .map(
          (r) => `
          <tr style="border-bottom:1px solid var(--border, #2a2826);">
            <td style="padding:10px 8px;"><strong>${esc(r.name)}</strong></td>
            <td style="padding:10px 8px;" class="small muted">${esc(r.sector)}</td>
            <td style="padding:10px 8px;"><a href="/?q=${encodeURIComponent(r.domain)}"><code>${esc(r.domain)}</code></a></td>
            <td style="padding:10px 8px;"><code>${esc(r.spf)}</code></td>
            <td style="padding:10px 8px;"><code>${esc(r.dmarc)}</code></td>
            <td style="padding:10px 8px;" class="small">${esc(r.caa)}</td>
            <td style="padding:10px 8px;" class="small">${esc(r.mta_sts)}</td>
            <td style="padding:10px 8px;">${gradeBadge(r.grade)}</td>
          </tr>`
        )
        .join("");
    } catch (err) {
      summaryEl.innerHTML = `<span class="badge badge-high">Error</span> ${esc(err.message)}`;
      tbody.innerHTML = "";
    }
  }

  document.getElementById("btn-run-report").addEventListener("click", loadReport);
  document.getElementById("sector-filter").addEventListener("change", loadReport);
  loadReport();
})();
