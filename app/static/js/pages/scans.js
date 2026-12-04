/** Tarama sayfası — Şimdi Tara, canlı ilerleme, geçmiş */
const ScansPage = {
  pollTimer: null,

  async render(root) {
    root.innerHTML = `
      <div class="panel" id="live-scan-panel">
        <div class="panel-header">
          <div>
            <h2>İlerleme</h2>
            <p class="panel-lede">Keşif adımları canlı günlüğe düşer. İptal, çalışan taramayı durdurur.</p>
          </div>
          <div class="toolbar flush">
            <button type="button" class="btn btn-primary" id="btn-page-scan">${UI.icon("play", 14)} Şimdi Tara</button>
            <button type="button" class="btn btn-danger" id="btn-page-cancel">İptal et</button>
          </div>
        </div>
        <div class="scan-log-progress flush-progress">
          <div class="progress-track"><div class="progress-fill" id="page-scan-fill"></div></div>
          <span id="page-scan-meta" class="mono">Hazır</span>
        </div>
        <p id="page-scan-message" class="muted scan-msg">Henüz aktif tarama yok.</p>
        <div id="page-scan-log" class="scan-log-body live-log"></div>
      </div>

      <div class="panel">
        <div class="panel-header">
          <div>
            <h2>Son tarama çalıştırmaları</h2>
            <p class="panel-lede">Satıra tıklayınca o taramanın günlüğünü yükler.</p>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ID</th><th>Durum</th><th>Tetik</th><th>Yeni</th><th>İlerleme</th><th>Mesaj</th><th>Süre</th>
              </tr>
            </thead>
            <tbody id="page-runs-body"></tbody>
          </table>
        </div>
      </div>
    `;

    document.getElementById("btn-page-scan").onclick = () => App.startScan();
    document.getElementById("btn-page-cancel").onclick = async () => {
      try {
        const latest = await api.get("/api/scans/latest");
        if (!latest || !["queued", "running"].includes(latest.status)) {
          App.toast("İptal edilecek aktif tarama yok");
          return;
        }
        await api.post(`/api/scans/${latest.id}/cancel`);
        App.toast(`Tarama #${latest.id} iptal edildi`);
        await this.loadRuns();
        this.renderLive(await api.get(`/api/scans/${latest.id}`));
      } catch (err) {
        App.toastError(err);
      }
    };

    await this.loadRuns();
    try {
      const latest = await api.get("/api/scans/latest");
      if (latest) this.renderLive(latest);
      if (latest && ["queued", "running"].includes(latest.status)) {
        App.pollScan(latest.id);
      }
    } catch {
      /* ignore */
    }
  },

  async loadRuns() {
    const runs = await api.get("/api/scans?limit=15");
    const body = document.getElementById("page-runs-body");
    if (!body) return;
    if (!runs.length) {
      body.innerHTML = `<tr><td colspan="7">${UI.emptyState({
        icon: "activity",
        title: "Henüz tarama yok",
        body: "Şimdi Tara ile pipeline’ı başlatın. Tamamlanan çalıştırmalar burada listelenir.",
      })}</td></tr>`;
      return;
    }
    body.innerHTML = runs
      .map(
        (r) => `
        <tr class="clickable" data-run="${r.id}" tabindex="0">
          <td class="mono">${r.id}</td>
          <td>${UI.runStatusBadge(r.status)}</td>
          <td>${escapeHtml(r.trigger)}</td>
          <td class="mono">${r.new_candidates_count}</td>
          <td class="mono">${r.progress_pct}% ${escapeHtml(r.current_stage || "")}</td>
          <td>${escapeHtml(r.message || r.error_message || "—")}</td>
          <td class="mono">${r.duration_seconds != null ? r.duration_seconds.toFixed(1) + "s" : "—"}</td>
        </tr>`
      )
      .join("");
    body.querySelectorAll("tr[data-run]").forEach((tr) => {
      const open = async () => {
        try {
          const run = await api.get(`/api/scans/${tr.dataset.run}`);
          this.renderLive(run);
          App.renderScanLog(run);
        } catch (err) {
          App.toastError(err);
        }
      };
      tr.onclick = open;
      tr.onkeydown = (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          open();
        }
      };
    });
  },

  renderLive(run) {
    const fill = document.getElementById("page-scan-fill");
    const meta = document.getElementById("page-scan-meta");
    const msg = document.getElementById("page-scan-message");
    const log = document.getElementById("page-scan-log");
    if (!fill) return;

    fill.style.width = `${run.progress_pct || 0}%`;
    meta.textContent = `#${run.id} · ${run.status} · ${run.progress_pct || 0}% · ${run.current_stage || "—"}`;
    msg.textContent = run.message || run.error_message || "—";

    const logs = run.logs || [];
    if (!logs.length) {
      log.innerHTML = `<div class="scan-log-line info"><span class="lvl">info</span><span class="stg">—</span><span class="msg">Günlük boş</span></div>`;
      return;
    }
    log.innerHTML = logs
      .map(
        (l) => `<div class="scan-log-line ${escapeAttr(l.level || "info")}">
        <span class="lvl">${escapeHtml(l.level || "info")}</span>
        <span class="stg">${escapeHtml(l.stage || "—")}</span>
        <span class="msg">${escapeHtml(l.message || "")}</span>
      </div>`
      )
      .join("");
    log.scrollTop = log.scrollHeight;
  },
};
