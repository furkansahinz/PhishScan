/** Domain detay sayfası */
const DetailPage = {
  async render(root, candidateId, { onBack }) {
    root.innerHTML = UI.skeletonPanel();
    const c = await api.get(`/api/candidates/${candidateId}`);
    const risk = c.risk || {};
    const gemini = c.gemini || {};
    const enrich = c.enrichment || {};
    const urlscan = c.urlscan || {};
    const urlscanStatus = urlscanStatusLabel(urlscan);
    const explanations = (risk.explanation || []).filter(Boolean).slice(0, 6);
    const level = UI.normalizeRisk(risk.risk_level);
    const sourceRecords = Array.isArray(c.sources) ? c.sources : [];
    const sourceNames = sourceRecords
      .map((s) => (typeof s === "string" ? s : s.source))
      .filter(Boolean);
    const uniqueSources = [...new Set(sourceNames.length ? sourceNames : [c.source].filter(Boolean))];

    App.setTitle("Domain detayı", c.domain, "Operasyon");
    document.title = `${c.domain} · PhishFind`;

    root.innerHTML = `
      <div class="toolbar">
        <button type="button" class="btn btn-ghost" id="btn-back">${UI.icon("chevron-left", 14)} Sonuçlara dön</button>
        <button type="button" class="btn" id="btn-whitelist">${UI.icon("shield-check", 14)} Zararsız işaretle</button>
        ${urlscan.result_url ? `<a class="btn" href="${escapeAttr(urlscan.result_url)}" target="_blank" rel="noopener">${UI.icon("external-link", 14)} urlscan sonucu</a>` : ""}
      </div>

      <div class="detail-grid">
        <div class="panel">
          <h2 class="domain-title">${escapeHtml(c.domain)}</h2>
          <div class="score-hero">
            ${UI.riskBadge(level)}
            <span class="score-num risk-${escapeAttr(level)}">${risk.total_score != null ? Number(risk.total_score).toFixed(0) : "—"}</span>
            <span class="muted">Kötü niyet</span>
          </div>
          ${UI.factorBar("Yaş", risk.age_score)}
          ${UI.factorBar("Tehdit kanıtı", risk.threat_score ?? risk.match_score)}
          ${UI.factorBar("Reputasyon", risk.reputation_score)}
          ${UI.factorBar("LLM (destek)", risk.gemini_score)}
          <dl class="kv mt-5">
            <dt>Kaynaklar</dt><dd>${UI.sourceChips(uniqueSources)}</dd>
            <dt>DNS</dt><dd>${UI.dnsBadge(c.dns_status)}</dd>
            <dt>IP adresi</dt><dd class="mono">${escapeHtml(c.ip_address || "—")}</dd>
            <dt>Ülke</dt><dd>${escapeHtml(enrich.geo_country || enrich.abuse_country_code || "—")}</dd>
            <dt>Kayıt tarihi</dt><dd>${c.whois_created_at ? formatDate(c.whois_created_at) : "—"}</dd>
            <dt>İlk görülme</dt><dd>${formatDate(c.first_seen_at)}</dd>
            <dt>Son görülme</dt><dd>${formatDate(c.last_seen_at || c.last_checked_at)}</dd>
            <dt>Son kontrol</dt><dd>${c.last_checked_at ? formatDate(c.last_checked_at) : "—"}</dd>
            <dt>Pipeline</dt><dd><span class="badge badge-status muted">${escapeHtml(c.pipeline_status)}</span></dd>
          </dl>
          ${
            explanations.length
              ? `<h2 class="mt-5">Kötü niyet gerekçesi</h2>
                 <ul class="explain-list">${explanations.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}</ul>`
              : ""
          }
        </div>

        <div class="panel">
          <div class="panel-header">
            <div>
              <h2>Kanıt</h2>
              <p class="panel-lede">Mevcut URLScan sonucu (pasif — yeni tarama yok)</p>
            </div>
          </div>
          ${
            urlscan.screenshot_url
              ? `<img class="screenshot" src="${escapeAttr(urlscan.screenshot_url)}" alt="${escapeAttr(c.domain)} ekran görüntüsü" />`
              : UI.emptyState({
                  icon: "image",
                  title: "Mevcut URLScan sonucu yok",
                  body: "Bu aday için yeni tarama gönderilmez. Yalnızca keşifte bulunan mevcut public sonuçlar gösterilir.",
                })
          }
          <dl class="kv mt-4">
            <dt>HTTP</dt><dd>${urlscan.http_status ?? "—"}</dd>
            <dt>Final URL</dt><dd class="mono">${escapeHtml(urlscan.final_url || "—")}</dd>
            <dt>Başlık</dt><dd>${escapeHtml(urlscan.page_title || "—")}</dd>
            <dt>Durum</dt><dd>${escapeHtml(urlscanStatus)}</dd>
          </dl>
        </div>
      </div>

      <div class="grid-2 mt-4">
        <div class="panel">
          <h2>Reputasyon</h2>
          <dl class="kv">
            <dt>VT malicious</dt><dd class="mono">${enrich.vt_malicious ?? "—"}</dd>
            <dt>VT suspicious</dt><dd class="mono">${enrich.vt_suspicious ?? "—"}</dd>
            <dt>VT harmless</dt><dd class="mono">${enrich.vt_harmless ?? "—"}</dd>
            <dt>AbuseIPDB</dt><dd class="mono">${enrich.abuse_score ?? "—"}</dd>
            <dt>Rapor sayısı</dt><dd class="mono">${enrich.abuse_total_reports ?? "—"}</dd>
            <dt>Ülke</dt><dd>${escapeHtml(enrich.geo_country || enrich.abuse_country_code || "—")}</dd>
          </dl>
        </div>
        <div class="panel">
          <h2>LLM Marka Analizi</h2>
          <dl class="kv">
            <dt>Eşleşme</dt><dd>${UI.brandBadge(gemini.brand_match)}</dd>
            <dt>Güven</dt><dd class="mono">${gemini.confidence ?? "—"}</dd>
            <dt>Öğeler</dt><dd>${(gemini.matched_elements || []).map((x) => `<span class="chip">${escapeHtml(UI.elementLabel(x))}</span>`).join(" ") || "—"}</dd>
            <dt>Durum</dt><dd>${escapeHtml(UI.analysisStatusLabel(gemini))}</dd>
            <dt>Model</dt><dd class="mono">${escapeHtml(gemini.model_name || "—")}</dd>
          </dl>
          <h3 class="analysis-heading">Gerekçe</h3>
          <p class="analysis-reasoning">${escapeHtml(UI.analysisReasoning(gemini))}</p>
        </div>
      </div>
    `;

    document.getElementById("btn-back").onclick = onBack;
    document.getElementById("btn-whitelist").onclick = async () => {
      const btn = document.getElementById("btn-whitelist");
      const ok = await UI.confirm({
        title: "Zararsız işaretle",
        body: `${c.domain} whitelist’e eklenecek ve risk seviyesi whitelist olarak güncellenecek.`,
        confirmLabel: "İşaretle",
        danger: false,
      });
      if (!ok) return;
      btn.disabled = true;
      try {
        await api.post(`/api/whitelist/from-candidate/${candidateId}`);
        App.toast("Zararsız işaretlendi — risk: whitelist");
        onBack();
      } catch (err) {
        btn.disabled = false;
        App.toastError(err);
      }
    };
  },
};

function urlscanStatusLabel(urlscan) {
  const raw = (urlscan && urlscan.status) || "";
  if (!raw || raw === "not_checked" || raw === "pending" || raw === "scanning") {
    return "Kontrol edilmedi";
  }
  if (raw === "skipped") return "Kontrol edilmedi";
  if (raw === "completed") return "Mevcut sonuç";
  if (raw === "error") return "Sonuç alınamadı";
  return raw;
}
