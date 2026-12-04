/** Paylaşılan UI yardımcıları — iş mantığı yok, yalnızca sunum. */
const UI = {
  /* API risk_level: critical > high > medium > low. info/whitelist extra states. */
  riskOrder: ["critical", "high", "medium", "low"],
  riskRank: {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
    info: 0,
    whitelist: -1,
    unscored: -2,
  },
  riskLabels: {
    critical: "Kritik",
    high: "Yüksek",
    medium: "Orta",
    low: "Düşük",
    info: "Bilgi",
    whitelist: "Whitelist",
    unscored: "Skorsuz",
  },

  normalizeRisk(level) {
    const key = String(level || "").trim().toLowerCase();
    if (key && Object.prototype.hasOwnProperty.call(this.riskLabels, key)) return key;
    return "unscored";
  },

  compareRisk(a, b) {
    const ra = this.riskRank[this.normalizeRisk(a)] ?? -2;
    const rb = this.riskRank[this.normalizeRisk(b)] ?? -2;
    return ra - rb;
  },

  bandRank: { P0: 0, P1: 1, P2: 2, P3: 3 },
  bandLabels: { P0: "P0", P1: "P1", P2: "P2", P3: "P3" },

  normalizeBand(band) {
    const key = String(band || "P2").trim().toUpperCase();
    if (Object.prototype.hasOwnProperty.call(this.bandLabels, key)) return key;
    return "P2";
  },

  bandBadge(band) {
    const key = this.normalizeBand(band);
    return `<span class="badge badge-band ${escapeAttr(key)}">${escapeHtml(key)}</span>`;
  },

  sortRowsByPriority(rows, dir = "asc") {
    const mul = dir === "asc" ? 1 : -1;
    return [...rows].sort((x, y) => {
      const ba = this.bandRank[this.normalizeBand(x.relevance_band)] ?? 2;
      const bb = this.bandRank[this.normalizeBand(y.relevance_band)] ?? 2;
      if (ba !== bb) return (ba - bb) * mul;
      const mx = Number(x.malice_score ?? x.total_score);
      const my = Number(y.malice_score ?? y.total_score);
      const nx = Number.isFinite(mx) ? mx : -1;
      const ny = Number.isFinite(my) ? my : -1;
      if (nx !== ny) return (ny - nx); // always higher malice first inside a band
      const rx = Number(x.relevance_score);
      const ry = Number(y.relevance_score);
      const rnx = Number.isFinite(rx) ? rx : -1;
      const rny = Number.isFinite(ry) ? ry : -1;
      if (rnx !== rny) return rny - rnx;
      return String(x.first_seen_at || "").localeCompare(String(y.first_seen_at || ""));
    });
  },

  sortRowsByRisk(rows, dir = "desc") {
    const mul = dir === "asc" ? 1 : -1;
    return [...rows].sort((x, y) => {
      const d = this.compareRisk(x.risk_level, y.risk_level);
      if (d) return d * mul;
      const sx = Number(x.malice_score ?? x.total_score);
      const sy = Number(y.malice_score ?? y.total_score);
      const nx = Number.isFinite(sx) ? sx : -1;
      const ny = Number.isFinite(sy) ? sy : -1;
      if (nx !== ny) return (nx - ny) * mul;
      return String(x.domain || "").localeCompare(String(y.domain || ""));
    });
  },

  sourceLabels: {
    urlscan_search: "URLScan",
    openphish: "OpenPhish",
    urlhaus: "URLhaus",
    ct_log: "crt.sh",
    dnstwist: "dnstwist",
  },

  sourceLabel(name) {
    const key = String(name || "").trim();
    return this.sourceLabels[key] || key || "—";
  },

  sourceChips(names) {
    const list = [...new Set((Array.isArray(names) ? names : []).filter(Boolean))];
    if (!list.length) return "—";
    return list
      .map((s) => `<span class="chip">${escapeHtml(this.sourceLabel(s))}</span>`)
      .join(" ");
  },

  dnsLabels: {
    resolving: "Aktif",
    nxdomain: "Pasif",
    unknown: "Bilinmiyor",
  },

  statusLabels: {
    queued: "Kuyrukta",
    running: "Çalışıyor",
    completed: "Tamamlandı",
    failed: "Başarısız",
    cancelled: "İptal",
    canceled: "İptal",
  },

  icon(name, size = 16) {
    const paths = {
      shield:
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
      "shield-check":
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
      list:
        '<path d="M8 6h13"/><path d="M8 12h13"/><path d="M8 18h13"/><path d="M3 6h.01"/><path d="M3 12h.01"/><path d="M3 18h.01"/>',
      activity:
        '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
      target:
        '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
      settings:
        '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>',
      search:
        '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
      download:
        '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>',
      refresh:
        '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
      play:
        '<polygon points="6 3 20 12 6 21 6 3"/>',
      x: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
      "chevron-left": '<path d="m15 18-6-6 6-6"/>',
      menu: '<path d="M4 6h16"/><path d="M4 12h16"/><path d="M4 18h16"/>',
      globe:
        '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
      image:
        '<rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/>',
      clock:
        '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
      "alert-triangle":
        '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
      inbox:
        '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
      "external-link":
        '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
      check: '<path d="M20 6 9 17l-5-5"/>',
      "plus": '<path d="M5 12h14"/><path d="M12 5v14"/>',
      "bar-chart":
        '<line x1="12" x2="12" y1="20" y2="10"/><line x1="18" x2="18" y1="20" y2="4"/><line x1="6" x2="6" y1="20" y2="14"/>',
      key: '<path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
      square:
        '<rect width="18" height="18" x="3" y="3" rx="2"/>',
    };
    const inner = paths[name] || paths.square;
    return `<svg class="icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
  },

  riskBadge(level) {
    const key = this.normalizeRisk(level);
    const label = this.riskLabels[key] || key;
    return `<span class="badge badge-risk ${escapeAttr(key)}">${escapeHtml(label)}</span>`;
  },

  dnsBadge(status) {
    const key = String(status || "unknown").toLowerCase();
    const label = this.dnsLabels[key] || status || "—";
    const tone = key === "resolving" ? "ok" : key === "nxdomain" ? "muted" : "info";
    return `<span class="status-inline ${tone}"><span class="status-dot ${tone}"></span>${escapeHtml(label)}</span>`;
  },

  runStatusBadge(status) {
    const key = String(status || "").toLowerCase();
    const label = this.statusLabels[key] || status || "—";
    const tone =
      key === "completed"
        ? "ok"
        : key === "failed"
          ? "critical"
          : key === "running" || key === "queued"
            ? "info"
            : "muted";
    return `<span class="badge badge-status ${tone}">${escapeHtml(label)}</span>`;
  },

  brandBadge(match) {
    if (match === true) return `<span class="badge badge-brand">Eşleşme</span>`;
    if (match === false) return `<span class="badge badge-status ok">Yok</span>`;
    return `<span class="muted">—</span>`;
  },

  elementLabels: {
    logo: "Logo",
    brand_name_in_title: "Başlıkta marka adı",
    login_form_similar: "Benzer giriş formu",
    color_scheme: "Renk paleti",
    brand_name_in_body: "Metinde marka adı",
    layout_clone: "Kopya sayfa düzeni",
  },

  elementLabel(name) {
    const key = String(name || "").trim();
    return this.elementLabels[key] || key || "—";
  },

  analysisStatusLabel(gemini) {
    const raw = String((gemini && gemini.status) || "").toLowerCase();
    const map = {
      completed: "Tamamlandı",
      error: "Hata",
      skipped: "Atlandı",
      pending: "Beklemede",
    };
    const status = map[raw] || (raw ? raw : "Yapılmadı");
    const err = this.analysisErrorLabel(gemini && gemini.error_message);
    if (err && raw !== "completed") return `${status} — ${err}`;
    return status;
  },

  analysisErrorLabel(message) {
    const raw = String(message || "").trim();
    if (!raw) return "";
    const lower = raw.toLowerCase();
    if (lower.includes("gemini_api_key") || lower.includes("tanımlı değil")) {
      return "LLM API anahtarı tanımlı değil";
    }
    if (lower.includes("json_parse")) return "Yanıt ayrıştırılamadı";
    if (lower.includes("quota") || lower.includes("rate-limit") || lower.includes("429")) {
      return "Kota aşıldı, daha sonra yeniden deneyin";
    }
    if (lower.includes("skipped") || lower.includes("atlandı")) return "Analiz atlandı";
    return raw;
  },

  analysisReasoning(gemini) {
    const text = String((gemini && gemini.reasoning) || "").trim();
    if (text) return text;
    const err = this.analysisErrorLabel(gemini && gemini.error_message);
    if (err) return err;
    const status = String((gemini && gemini.status) || "").toLowerCase();
    if (status === "skipped") return "Bu aday için LLM marka analizi çalıştırılmadı.";
    if (status === "pending") return "Analiz henüz tamamlanmadı.";
    if (!status) return "Bu aday için henüz LLM marka analizi yok. Analiz, mevcut bir URLScan sonucu olduğunda çalışır.";
    return "Ayrıntılı gerekçe bulunamadı.";
  },

  scoreCell(score, level) {
    if (score == null || Number.isNaN(Number(score))) {
      return `<span class="muted">—</span>`;
    }
    const n = Math.max(0, Math.min(100, Number(score)));
    const key = this.normalizeRisk(level);
    return `<div class="score-cell">
      <span class="mono">${n.toFixed(0)}</span>
      <span class="mini-bar ${escapeAttr(key)}" aria-hidden="true"><span style="width:${n}%"></span></span>
    </div>`;
  },

  factorBar(label, value) {
    const n = value == null ? 0 : Math.max(0, Math.min(100, Number(value)));
    const shown = value == null ? "—" : n.toFixed(0);
    return `<div class="factor-row">
      <span class="factor-label">${escapeHtml(label)}</span>
      <span class="factor-track" aria-hidden="true"><span class="factor-fill" style="width:${n}%"></span></span>
      <span class="mono factor-val">${shown}</span>
    </div>`;
  },

  severityMix(byRisk) {
    const keys = [...this.riskOrder, "info"];
    const counts = keys.map((k) => Number(byRisk?.[k]) || 0);
    const sum = counts.reduce((a, n) => a + n, 0) || 1;
    const segs = keys
      .map((k, i) => {
        const v = counts[i];
        if (!v) return "";
        return `<span class="${k}" style="width:${(v / sum) * 100}%" title="${this.riskLabels[k]}: ${v}"></span>`;
      })
      .join("");
    return `<div class="severity-mix" role="img" aria-label="Risk dağılımı, kritikten düşüğe">${segs || '<span class="empty-seg"></span>'}</div>`;
  },

  severityLegend(byRisk) {
    const keys = [...this.riskOrder, "info"];
    return keys
      .map((k) => {
        const n = Number(byRisk?.[k]) || 0;
        return `<span class="legend-${k}">${this.riskLabels[k]} <b data-risk-count="${k}">${n}</b></span>`;
      })
      .join("");
  },

  emptyState({ icon = "inbox", title, body, actionHtml = "" }) {
    return `<div class="empty-state">
      <div class="empty-icon">${this.icon(icon, 22)}</div>
      <p class="empty-title">${escapeHtml(title)}</p>
      <p class="empty-body">${escapeHtml(body)}</p>
      ${actionHtml}
    </div>`;
  },

  errorState(message, retryId) {
    const retry = retryId
      ? `<button type="button" class="btn" id="${escapeAttr(retryId)}">${this.icon("refresh", 14)} Yeniden dene</button>`
      : "";
    return `<div class="empty-state">
      <div class="empty-icon warn">${this.icon("alert-triangle", 22)}</div>
      <p class="empty-title">İşlem tamamlanamadı</p>
      <p class="empty-body">${escapeHtml(message)}</p>
      ${retry}
    </div>`;
  },

  skeletonTable(cols, rows = 8) {
    const head = Array.from({ length: cols }, () => "<th><span class='sk sk-th'></span></th>").join("");
    const body = Array.from({ length: rows }, () => {
      const tds = Array.from({ length: cols }, () => "<td><span class='sk'></span></td>").join("");
      return `<tr>${tds}</tr>`;
    }).join("");
    return `<thead><tr>${head}</tr></thead><tbody>${body}</tbody>`;
  },

  skeletonPanel() {
    return `<div class="panel"><div class="sk-stack">
      <span class="sk sk-lg"></span>
      <span class="sk"></span>
      <span class="sk"></span>
      <span class="sk sk-md"></span>
    </div></div>`;
  },

  friendlyError(err) {
    const raw = err?.message || String(err || "Bilinmeyen hata");
    if (/failed to fetch|networkerror|load failed/i.test(raw)) {
      return "Sunucuya bağlanılamadı. Uygulamanın çalıştığından emin olun, ardından yeniden deneyin.";
    }
    if (raw.length > 280) return `${raw.slice(0, 280)}…`;
    return raw;
  },

  confirm({ title, body, confirmLabel = "Onayla", danger = false }) {
    const dlg = document.getElementById("app-dialog");
    document.getElementById("dialog-title").textContent = title;
    document.getElementById("dialog-body").textContent = body;
    const ok = document.getElementById("dialog-confirm");
    ok.textContent = confirmLabel;
    ok.className = danger ? "btn btn-danger" : "btn btn-primary";
    return new Promise((resolve) => {
      const onClose = () => {
        dlg.removeEventListener("close", onClose);
        resolve(dlg.returnValue === "confirm");
      };
      dlg.addEventListener("close", onClose);
      dlg.returnValue = "cancel";
      dlg.showModal();
    });
  },
};
