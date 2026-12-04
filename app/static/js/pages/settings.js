/** Ayarlar — API anahtarları + uyarı webhook */
const SettingsPage = {
  async render(root) {
    root.innerHTML = `
      <div class="grid-2">
      <div class="panel">
        <div class="panel-header">
          <div>
            <h2>API anahtarları</h2>
            <p class="panel-lede">Anahtarlar <span class="mono">.env</span> dosyasına yazılır. Boş bırakılan alanlar değişmez; silmek için <span class="mono">CLEAR</span> yazın.</p>
          </div>
        </div>
        <form id="keys-form">
          <div class="field">
            <label for="key-vt">VirusTotal <span class="muted" id="mask-vt"></span></label>
            <input id="key-vt" class="input" type="password" autocomplete="off" placeholder="Yeni anahtar (opsiyonel)" />
          </div>
          <div class="field">
            <label for="key-abuse">AbuseIPDB <span class="muted" id="mask-abuse"></span></label>
            <input id="key-abuse" class="input" type="password" autocomplete="off" placeholder="Yeni anahtar (opsiyonel)" />
          </div>
          <div class="field">
            <label for="key-urlscan">urlscan.io <span class="muted" id="mask-urlscan"></span></label>
            <input id="key-urlscan" class="input" type="password" autocomplete="off" placeholder="Yeni anahtar (opsiyonel)" />
          </div>
          <div class="field">
            <label for="key-gemini">Gemini <span class="muted" id="mask-gemini"></span></label>
            <input id="key-gemini" class="input" type="password" autocomplete="off" placeholder="Yeni anahtar (opsiyonel)" />
          </div>
          <div class="field">
            <label for="key-model">Gemini model</label>
            <input id="key-model" class="input" placeholder="gemini-3.6-flash" />
          </div>
          <h2>Uyarılar</h2>
          <p class="panel-lede lede-gap">
            Slack / Discord / Teams uyumlu webhook. Critical/high skorlarda POST atılır.
          </p>
          <div class="field">
            <label for="key-webhook">Webhook URL</label>
            <input id="key-webhook" class="input" type="url" placeholder="https://hooks.slack.com/services/…" />
          </div>
          <div class="field">
            <label for="key-alert-level">Minimum seviye</label>
            <select id="key-alert-level" class="input">
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
            </select>
          </div>
          <div class="toolbar flush">
            <button type="submit" class="btn btn-primary">Kaydet</button>
          </div>
        </form>
      </div>
      <div class="panel">
        <h2>Durum</h2>
        <dl class="kv" id="settings-status"></dl>
      </div>
      </div>
    `;

    const s = await api.get("/api/settings");
    document.getElementById("mask-vt").textContent = s.has_virustotal_key
      ? `(kayıtlı: ${s.virustotal_api_key_masked || "••••"})`
      : "(yok)";
    document.getElementById("mask-abuse").textContent = s.has_abuseipdb_key
      ? `(kayıtlı: ${s.abuseipdb_api_key_masked || "••••"})`
      : "(yok)";
    document.getElementById("mask-urlscan").textContent = s.has_urlscan_key
      ? `(kayıtlı: ${s.urlscan_api_key_masked || "••••"})`
      : "(yok)";
    document.getElementById("mask-gemini").textContent = s.has_gemini_key
      ? `(kayıtlı: ${s.gemini_api_key_masked || "••••"})`
      : "(yok)";
    document.getElementById("key-model").value = s.gemini_model || "";
    document.getElementById("key-alert-level").value = s.alert_min_level || "high";

    document.getElementById("settings-status").innerHTML = `
      <dt>Tarama sıklığı</dt><dd>${s.scan_interval_hours} saat (hedef ayarından)</dd>
      <dt>VirusTotal</dt><dd>${s.has_virustotal_key ? '<span class="badge ok">var</span>' : '<span class="badge badge-status muted">yok</span>'}</dd>
      <dt>AbuseIPDB</dt><dd>${s.has_abuseipdb_key ? '<span class="badge ok">var</span>' : '<span class="badge badge-status muted">yok</span>'}</dd>
      <dt>urlscan</dt><dd>${s.has_urlscan_key ? '<span class="badge ok">var</span>' : '<span class="badge badge-status muted">yok</span>'}</dd>
      <dt>Gemini</dt><dd>${s.has_gemini_key ? '<span class="badge ok">var</span>' : '<span class="badge badge-status muted">yok</span>'} · ${escapeHtml(s.gemini_model)}</dd>
      <dt>Alert webhook</dt><dd>${s.has_alert_webhook ? '<span class="badge ok">var</span>' : '<span class="badge badge-status muted">yok</span>'} · min=${escapeHtml(s.alert_min_level || "high")}</dd>
    `;

    document.getElementById("keys-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const payload = {};
      const vt = document.getElementById("key-vt").value.trim();
      const abuse = document.getElementById("key-abuse").value.trim();
      const urlscan = document.getElementById("key-urlscan").value.trim();
      const gemini = document.getElementById("key-gemini").value.trim();
      const model = document.getElementById("key-model").value.trim();
      const webhook = document.getElementById("key-webhook").value.trim();
      const alertLevel = document.getElementById("key-alert-level").value;
      if (vt) payload.virustotal_api_key = vt;
      if (abuse) payload.abuseipdb_api_key = abuse;
      if (urlscan) payload.urlscan_api_key = urlscan;
      if (gemini) payload.gemini_api_key = gemini;
      if (model) payload.gemini_model = model;
      if (webhook) payload.alert_webhook_url = webhook;
      if (alertLevel) payload.alert_min_level = alertLevel;
      if (!Object.keys(payload).length) {
        App.toast("Değişiklik yok");
        return;
      }
      try {
        await api.put("/api/settings/keys", payload);
        App.toast("Ayarlar kaydedildi");
        App.refreshKeyStatus();
        await SettingsPage.render(root);
      } catch (err) {
        App.toastError(err);
      }
    };
  },
};
