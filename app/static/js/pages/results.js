/** Sonuç listesi — özet, filtre, sıralama, screenshot, export */
const ResultsPage = {
  sortBy: "malice",
  sortDir: "desc",
  _searchTimer: null,

  async render(root, { onOpenDetail }) {
    root.innerHTML = `
      <div class="stats-row stats-row-4" id="stats-row">
        <div class="stat tone-critical"><span class="stat-val critical" id="st-crit">—</span><span class="stat-lbl">Kritik</span></div>
        <div class="stat tone-high"><span class="stat-val high" id="st-high">—</span><span class="stat-lbl">Yüksek</span></div>
        <div class="stat"><span class="stat-val" id="st-total">—</span><span class="stat-lbl">Toplam</span></div>
        <div class="stat"><span class="stat-val" id="st-new">—</span><span class="stat-lbl">Son 24s</span></div>
      </div>
      <div class="severity-mix-wrap" id="severity-wrap" hidden>
        <div id="severity-bar"></div>
        <div class="severity-legend" id="severity-legend"></div>
      </div>
      <div class="panel">
        <div class="filter-bar">
          <div class="filter-search">
            ${UI.icon("search", 14)}
            <input class="input" id="filter-q" type="search" placeholder="Domain ara…" aria-label="Domain ara" />
          </div>
          <select class="input" id="filter-dns" aria-label="DNS durumu">
            <option value="">DNS: tümü</option>
            <option value="resolving">Aktif (resolving)</option>
            <option value="nxdomain">Pasif (nxdomain)</option>
            <option value="unknown">Bilinmiyor</option>
          </select>
          <select class="input" id="filter-risk" aria-label="Kötü niyet seviyesi">
            <option value="">Kötü niyet: tümü</option>
            <option value="critical">Kritik</option>
            <option value="high">Yüksek</option>
            <option value="medium">Orta</option>
            <option value="low">Düşük</option>
            <option value="info">Bilgi</option>
            <option value="whitelist">Whitelist</option>
          </select>
          <select class="input" id="filter-source" aria-label="Kaynak">
            <option value="">Kaynak: tümü</option>
            <option value="urlscan_search">URLScan</option>
            <option value="openphish">OpenPhish</option>
            <option value="urlhaus">URLhaus</option>
            <option value="ct_log">crt.sh</option>
            <option value="dnstwist">dnstwist</option>
          </select>
          <button type="button" class="btn" id="btn-refresh">${UI.icon("refresh", 14)} Yenile</button>
          <a class="btn" id="btn-export" href="/api/candidates/export">${UI.icon("download", 14)} CSV indir</a>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th class="sortable" data-sort="risk" scope="col">Kötü niyet</th>
                <th class="sortable" data-sort="malice" scope="col">Skor</th>
                <th scope="col">Önizleme</th>
                <th class="sortable" data-sort="domain" scope="col">Domain</th>
                <th class="sortable" data-sort="source" scope="col">Kaynaklar</th>
                <th class="sortable" data-sort="dns" scope="col">DNS</th>
                <th class="sortable" data-sort="first_seen" scope="col">Görülme</th>
              </tr>
            </thead>
            <tbody id="results-body"></tbody>
          </table>
        </div>
      </div>
    `;

    const body = document.getElementById("results-body");
    body.innerHTML = Array.from({ length: 8 }, () =>
      `<tr>${"<td><span class='sk'></span></td>".repeat(7)}</tr>`
    ).join("");

    const loadStats = async () => {
      try {
        const s = await api.get("/api/candidates/stats");
        const by = s.by_risk || {};
        document.getElementById("st-crit").textContent = by.critical ?? 0;
        document.getElementById("st-high").textContent = by.high ?? 0;
        document.getElementById("st-total").textContent = s.total;
        document.getElementById("st-new").textContent = s.new_24h;
        const wrap = document.getElementById("severity-wrap");
        wrap.hidden = !s.total;
        document.getElementById("severity-bar").innerHTML = UI.severityMix(by);
        document.getElementById("severity-legend").innerHTML = UI.severityLegend(by);
      } catch {
        /* ignore */
      }
    };

    const load = async () => {
      const q = document.getElementById("filter-q").value.trim();
      const dns = document.getElementById("filter-dns").value;
      const risk = document.getElementById("filter-risk").value;
      const source = document.getElementById("filter-source").value;
      const params = new URLSearchParams();
      if (q) params.set("q", q);
      if (dns) params.set("dns_status", dns);
      if (risk) params.set("risk_level", risk);
      if (source) params.set("source", source);
      params.set("sort_by", this.sortBy);
      params.set("sort_dir", this.sortDir);
      params.set("limit", "200");

      const exportParams = new URLSearchParams();
      if (dns) exportParams.set("dns_status", dns);
      if (risk) exportParams.set("risk_level", risk);
      document.getElementById("btn-export").href =
        `/api/candidates/export${exportParams.toString() ? "?" + exportParams : ""}`;

      let rows = await api.get(`/api/candidates?${params}`);
      if (this.sortBy === "risk") {
        rows = UI.sortRowsByRisk(rows, this.sortDir);
      }
      const tbody = document.getElementById("results-body");
      this._paintSortHeaders();
      if (!rows.length) {
        const filtered = Boolean(q || dns || risk || source);
        tbody.innerHTML = `<tr><td colspan="7">${UI.emptyState({
          icon: filtered ? "search" : "inbox",
          title: filtered ? "Bu filtrelere uyan kayıt yok" : "Henüz aday domain yok",
          body: filtered
            ? "Filtreleri temizleyin veya farklı bir domain arayın."
            : "Hedef & Marka profilini kaydedin, ardından Şimdi Tara ile keşfi başlatın.",
        })}</td></tr>`;
        return;
      }
      tbody.innerHTML = rows
        .map((r) => {
          const level = UI.normalizeRisk(r.risk_level);
          const sources = Array.isArray(r.sources) && r.sources.length ? r.sources : [r.source].filter(Boolean);
          const thumb = r.screenshot_url
            ? `<img class="thumb" src="${escapeAttr(r.screenshot_url)}" alt="" loading="lazy" onerror="this.replaceWith(Object.assign(document.createElement('span'),{className:'muted',textContent:'—'}))" />`
            : `<span class="muted">—</span>`;
          return `
            <tr class="clickable risk-${escapeAttr(level)}" data-id="${r.id}">
              <td>${UI.riskBadge(level)}</td>
              <td>${UI.scoreCell(r.malice_score ?? r.total_score, level)}</td>
              <td class="thumb-cell">${thumb}</td>
              <td class="mono">${escapeHtml(r.domain)}</td>
              <td>${UI.sourceChips(sources)}</td>
              <td>${UI.dnsBadge(r.dns_status)}</td>
              <td>
                <div class="cell-stack">
                  <span>${formatDate(r.first_seen_at)}</span>
                  <span class="sub">Son: ${formatDate(r.last_seen_at || r.last_checked_at)}</span>
                </div>
              </td>
            </tr>`;
        })
        .join("");

      tbody.querySelectorAll("tr.clickable").forEach((tr) => {
        tr.addEventListener("click", () => onOpenDetail(Number(tr.dataset.id)));
        tr.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            onOpenDetail(Number(tr.dataset.id));
          }
        });
        tr.tabIndex = 0;
      });
    };

    this._paintSortHeaders = () => {
      document.querySelectorAll("th.sortable").forEach((th) => {
        const key = th.dataset.sort;
        const on = key === this.sortBy;
        th.classList.toggle("sorted", on);
        th.setAttribute("aria-sort", on ? (this.sortDir === "asc" ? "ascending" : "descending") : "none");
        const label = th.textContent.replace(/[↑↓]\s*$/, "").trim();
        th.textContent =
          on ? `${label} ${this.sortDir === "asc" ? "↑" : "↓"}` : label;
      });
    };

    document.querySelectorAll("th.sortable").forEach((th) => {
      th.style.cursor = "pointer";
      th.onclick = () => {
        const key = th.dataset.sort;
        if (this.sortBy === key) {
          this.sortDir = this.sortDir === "asc" ? "desc" : "asc";
        } else {
          this.sortBy = key;
          this.sortDir = key === "risk" || key === "score" || key === "malice" ? "desc" : "asc";
        }
        load().catch(App.toastError);
      };
    });

    document.getElementById("btn-refresh").onclick = () => {
      loadStats().catch(() => {});
      load().catch(App.toastError);
    };
    document.getElementById("filter-q").addEventListener("input", () => {
      clearTimeout(this._searchTimer);
      this._searchTimer = setTimeout(() => load().catch(App.toastError), 250);
    });
    document.getElementById("filter-q").onchange = () => load().catch(App.toastError);
    document.getElementById("filter-dns").onchange = () => load().catch(App.toastError);
    document.getElementById("filter-risk").onchange = () => load().catch(App.toastError);
    document.getElementById("filter-source").onchange = () => load().catch(App.toastError);
    await loadStats();
    await load();
  },
};
