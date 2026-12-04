/** SPA yönlendirme ve ortak yardımcılar */
const App = {
  page: "results",
  detailId: null,
  pollTimer: null,
  activeScanId: null,
  scanLogCollapsed: false,
  _hashLock: false,

  pages: {
    results: { title: "Sonuçlar", subtitle: "Kötü niyet skoruna göre aday domain’ler", crumb: "Operasyon" },
    scans: { title: "Tarama", subtitle: "Manuel tarama, canlı ilerleme ve geçmiş", crumb: "Operasyon" },
    targets: { title: "Hedef & Marka", subtitle: "Domain, keyword ve marka profili", crumb: "Yapılandırma" },
    whitelist: { title: "Whitelist", subtitle: "False-positive yönetimi", crumb: "Yapılandırma" },
    settings: { title: "Ayarlar", subtitle: "API anahtarları ve uyarılar", crumb: "Yapılandırma" },
    detail: { title: "Domain detayı", subtitle: "", crumb: "Operasyon" },
  },

  toast(msg, isError = false) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.toggle("error", isError);
    el.classList.remove("hidden");
    clearTimeout(this._toastTimer);
    this._toastTimer = setTimeout(() => el.classList.add("hidden"), 3500);
  },
  toastError(err) {
    this.toast(UI.friendlyError(err), true);
  },

  setTitle(title, subtitle, crumb) {
    document.getElementById("page-title").textContent = title;
    document.getElementById("page-subtitle").textContent = subtitle || "";
    document.getElementById("page-subtitle").classList.toggle("hidden", !subtitle);
    const crumbEl = document.getElementById("page-crumb");
    if (this.page === "detail") {
      crumbEl.innerHTML = `<button type="button" id="crumb-back">${escapeHtml(crumb || "Operasyon")}</button><span class="sep">/</span><button type="button" id="crumb-results">Sonuçlar</button><span class="sep">/</span><span>Detay</span>`;
      document.getElementById("crumb-back")?.addEventListener("click", () => this.navigate("results"));
      document.getElementById("crumb-results")?.addEventListener("click", () => this.navigate("results"));
    } else {
      crumbEl.innerHTML = `${escapeHtml(crumb || "")}<span class="sep">/</span><span>${escapeHtml(title)}</span>`;
    }
    document.title = `${title} · PhishFind`;
  },

  closeNav() {
    document.getElementById("app-shell").classList.remove("nav-open");
    document.getElementById("btn-nav").setAttribute("aria-expanded", "false");
    document.getElementById("sidebar-overlay").hidden = true;
  },

  toggleNav() {
    const shell = document.getElementById("app-shell");
    const open = !shell.classList.contains("nav-open");
    shell.classList.toggle("nav-open", open);
    document.getElementById("btn-nav").setAttribute("aria-expanded", String(open));
    document.getElementById("sidebar-overlay").hidden = !open;
  },

  _pageFromHash() {
    const raw = (location.hash || "").replace(/^#/, "");
    if (!raw) return { page: "results", id: null };
    const [page, id] = raw.split("/");
    if (page === "detail" && id) return { page: "detail", id: Number(id) };
    const known = ["results", "targets", "whitelist", "scans", "settings"];
    if (known.includes(page)) return { page, id: null };
    return { page: "results", id: null };
  },

  _setHash(page, detailId) {
    const next = page === "detail" && detailId ? `#detail/${detailId}` : `#${page}`;
    if (location.hash === next) return;
    this._hashLock = true;
    location.hash = next;
  },

  async navigate(page, detailId = null) {
    this.page = page;
    this.detailId = detailId;
    this.closeNav();
    this._setHash(page, detailId);
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const on = btn.dataset.page === page && page !== "detail";
      btn.classList.toggle("active", on);
      if (on) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
    const meta = this.pages[page] || this.pages.results;
    this.setTitle(meta.title, meta.subtitle, meta.crumb);
    const root = document.getElementById("view");
    root.setAttribute("aria-busy", "true");
    try {
      if (page === "results") {
        await ResultsPage.render(root, {
          onOpenDetail: (id) => this.navigate("detail", id),
        });
      } else if (page === "detail") {
        await DetailPage.render(root, detailId, {
          onBack: () => this.navigate("results"),
        });
      } else if (page === "targets") {
        await TargetsPage.render(root);
      } else if (page === "whitelist") {
        await WhitelistPage.render(root);
      } else if (page === "scans") {
        await ScansPage.render(root);
      } else if (page === "settings") {
        await SettingsPage.render(root);
      }
    } catch (err) {
      root.innerHTML = `<div class="panel">${UI.errorState(UI.friendlyError(err), "btn-retry-view")}</div>`;
      document.getElementById("btn-retry-view")?.addEventListener("click", () => this.navigate(page, detailId));
      this.toastError(err);
    } finally {
      root.setAttribute("aria-busy", "false");
    }
  },

  async startScan() {
    const btn = document.getElementById("btn-scan-now");
    try {
      btn.disabled = true;
      const res = await api.post("/api/scans/start");
      this.toast(`Tarama başladı (#${res.scan_run_id})`);
      this.showProgress(true);
      this.openScanLog(res.scan_run_id);
      this.pollScan(res.scan_run_id);
    } catch (err) {
      this.toastError(err);
      btn.disabled = false;
    }
  },

  showProgress(visible) {
    document.getElementById("scan-progress").classList.toggle("hidden", !visible);
  },

  openScanLog(scanId) {
    this.activeScanId = scanId;
    this.scanLogCollapsed = false;
    this._applyScanLogVisibility();
    document.getElementById("scan-log-title").textContent = `Tarama #${scanId}`;
    document.getElementById("scan-log-body").innerHTML =
      `<div class="scan-log-line info"><span class="lvl">info</span><span class="stg">ui</span><span class="msg">Günlük dinleniyor…</span></div>`;
  },

  toggleScanLog() {
    this.scanLogCollapsed = !this.scanLogCollapsed;
    this._applyScanLogVisibility();
  },

  _applyScanLogVisibility() {
    const panel = document.getElementById("scan-log-panel");
    const btn = document.getElementById("btn-scan-log-toggle");
    panel.classList.remove("hidden");
    panel.classList.toggle("is-collapsed", this.scanLogCollapsed);
    if (btn) {
      btn.textContent = this.scanLogCollapsed ? "Göster" : "Gizle";
      btn.title = this.scanLogCollapsed ? "Detayları aç" : "Küçült";
    }
  },

  renderScanLog(run) {
    const panel = document.getElementById("scan-log-panel");
    panel.classList.remove("hidden");
    panel.classList.toggle("is-collapsed", this.scanLogCollapsed);
    document.getElementById("scan-log-title").textContent = `Tarama #${run.id}`;
    document.getElementById("scan-log-meta").textContent =
      `${run.status} · ${run.progress_pct || 0}%`;
    document.getElementById("scan-log-fill").style.width = `${run.progress_pct || 0}%`;
    document.getElementById("scan-log-stage").textContent =
      run.current_stage || "—";

    const body = document.getElementById("scan-log-body");
    const logs = run.logs || [];
    if (!logs.length) {
      body.innerHTML =
        `<div class="scan-log-line info"><span class="lvl">info</span><span class="stg">—</span><span class="msg">${escapeHtml(run.message || "Bekleniyor…")}</span></div>`;
    } else {
      body.innerHTML = logs
        .map((l) => {
          const level = l.level || "info";
          const time = formatTime(l.ts);
          return `<div class="scan-log-line ${escapeAttr(level)}">
          <span class="lvl" title="${escapeAttr(time)}">${escapeHtml(level)}</span>
          <span class="stg">${escapeHtml(l.stage || "—")}</span>
          <span class="msg">${escapeHtml(l.message || "")}</span>
        </div>`;
        })
        .join("");
      if (!this.scanLogCollapsed) {
        body.scrollTop = body.scrollHeight;
      }
    }

    if (run.error_message && run.status === "failed") {
      document.getElementById("scan-log-meta").textContent =
        `failed · ${run.error_message.slice(0, 80)}`;
    }

    const btn = document.getElementById("btn-scan-log-toggle");
    if (btn) {
      btn.textContent = this.scanLogCollapsed ? "Göster" : "Gizle";
    }
  },

  pollScan(id) {
    clearInterval(this.pollTimer);
    this.pollTimer = setInterval(async () => {
      try {
        const run = await api.get(`/api/scans/${id}`);
        document.getElementById("progress-fill").style.width = `${run.progress_pct || 0}%`;
        document.getElementById("progress-label").textContent =
          run.message || run.current_stage || run.status;
        this.renderScanLog(run);
        if (typeof ScansPage !== "undefined" && this.page === "scans") {
          ScansPage.renderLive(run);
        }

        if (run.status === "completed" || run.status === "failed") {
          clearInterval(this.pollTimer);
          this.showProgress(false);
          document.getElementById("btn-scan-now").disabled = false;
          if (run.status === "completed") {
            this.toast("Tarama tamamlandı");
            if (this.page === "results") this.navigate("results");
            if (this.page === "scans") this.navigate("scans");
          } else {
            this.toastError(new Error(run.error_message || "Tarama başarısız"));
            if (this.page === "scans") this.navigate("scans");
          }
        }
      } catch (err) {
        clearInterval(this.pollTimer);
        this.showProgress(false);
        document.getElementById("btn-scan-now").disabled = false;
        this.toastError(err);
      }
    }, 1000);
  },

  async refreshKeyStatus() {
    try {
      const s = await api.get("/api/settings");
      const keys = [
        ["VirusTotal", s.has_virustotal_key],
        ["AbuseIPDB", s.has_abuseipdb_key],
        ["urlscan", s.has_urlscan_key],
        ["Gemini", s.has_gemini_key],
      ];
      document.getElementById("api-key-status").innerHTML = keys
        .map(
          ([n, ok]) =>
            `<div class="status-row"><span class="status-dot ${ok ? "ok" : "off"}"></span>${escapeHtml(n)}</div>`
        )
        .join("");
    } catch {
      /* ignore */
    }
  },

  async resumeActiveScanIfAny() {
    try {
      const latest = await api.get("/api/scans/latest");
      if (latest && ["queued", "running"].includes(latest.status)) {
        this.showProgress(true);
        this.openScanLog(latest.id);
        this.pollScan(latest.id);
        document.getElementById("btn-scan-now").disabled = true;
      }
    } catch {
      /* ignore */
    }
  },

  init() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => this.navigate(btn.dataset.page));
    });
    document.getElementById("btn-scan-now").addEventListener("click", () => this.startScan());
    document.getElementById("btn-scan-log-toggle").addEventListener("click", (ev) => {
      ev.stopPropagation();
      this.toggleScanLog();
    });
    document.querySelector(".scan-log-header-text")?.addEventListener("click", () => {
      if (this.scanLogCollapsed) this.toggleScanLog();
    });
    document.getElementById("btn-nav").addEventListener("click", () => this.toggleNav());
    document.getElementById("sidebar-overlay").addEventListener("click", () => this.closeNav());
    window.addEventListener("hashchange", () => {
      if (this._hashLock) {
        this._hashLock = false;
        return;
      }
      const { page, id } = this._pageFromHash();
      this.navigate(page, id);
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") this.closeNav();
      if (ev.key === "/" && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
        const tag = document.activeElement?.tagName;
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
        const search = document.getElementById("filter-q");
        if (search) {
          ev.preventDefault();
          search.focus();
        }
      }
    });
    this.refreshKeyStatus();
    const start = this._pageFromHash();
    this.navigate(start.page, start.id);
    this.resumeActiveScanIfAny();
  },
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function escapeAttr(str) {
  return escapeHtml(str).replace(/'/g, "&#39;");
}

function formatDate(iso) {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return d.toLocaleString("tr-TR", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return String(iso);
  }
}

function formatTime(iso) {
  if (!iso) return "";
  try {
    return new Date(iso).toLocaleTimeString("tr-TR", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "";
  }
}

document.addEventListener("DOMContentLoaded", () => App.init());
