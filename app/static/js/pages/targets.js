/** Hedef domain, keyword ve marka profili yönetimi */
const TargetsPage = {
  async render(root) {
    root.innerHTML = `
      <div class="panel">
        <div class="panel-header">
          <div>
            <h2>Hedef &amp; marka profili</h2>
            <p class="panel-lede">Tek müşteri için birincil hedef. Keyword ve marka metinlerini virgülle ayırın.</p>
          </div>
        </div>
        <form id="target-form">
          <input type="hidden" id="target-id" />
          <div class="grid-2">
            <div class="field">
              <label for="target-domain">Hedef domain</label>
              <input id="target-domain" required placeholder="ornekbank.com.tr" autocomplete="off" />
            </div>
            <div class="field">
              <label for="scan-interval">Tarama sıklığı (saat)</label>
              <input id="scan-interval" type="number" min="1" max="168" value="12" />
            </div>
          </div>
          <div class="field">
            <label for="keywords">Keyword’ler (en az 4 karakter — “ex” gibi kısa olanlar CT’de atlanır)</label>
            <input id="keywords" placeholder="examplebrand, samplebrand, examplebrandturkiye" />
          </div>
          <div class="field">
            <label for="brand-texts">Marka metinleri (Gemini için)</label>
            <input id="brand-texts" placeholder="ÖRNEK BANK, OrnekBank" />
          </div>
          <div class="field">
            <label for="logo-path">Logo referansı (opsiyonel yerel yol)</label>
            <input id="logo-path" placeholder="data/logos/brand.png" />
          </div>
          <div class="field">
            <label for="notes">Notlar</label>
            <textarea id="notes" rows="2"></textarea>
          </div>
          <div class="toolbar flush">
            <button type="submit" class="btn btn-primary" id="btn-save-target">Kaydet</button>
            <button type="button" class="btn btn-danger hidden" id="btn-delete-target">Sil</button>
          </div>
        </form>
      </div>
      <div class="panel">
        <h2>Kayıtlı hedefler</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>ID</th><th>Domain</th><th>Keywords</th><th>Sıklık</th><th></th></tr>
            </thead>
            <tbody id="targets-body"></tbody>
          </table>
        </div>
      </div>
    `;

    const form = document.getElementById("target-form");
    const load = async () => {
      const targets = await api.get("/api/targets");
      const body = document.getElementById("targets-body");
      if (!targets.length) {
        body.innerHTML = `<tr><td colspan="5">${UI.emptyState({
          title: "Henüz hedef yok",
          body: "Yukarıdaki formu doldurup kaydedin. Taramalar bu profile göre keşif yapar.",
        })}</td></tr>`;
        return;
      }
      body.innerHTML = targets
        .map(
          (t) => `
          <tr>
            <td class="mono">${t.id}</td>
            <td class="mono">${escapeHtml(t.domain)}</td>
            <td><div class="chip-row">${(t.keywords || [])
              .map((k) => `<span class="chip">${escapeHtml(k)}</span>`)
              .join("")}</div></td>
            <td>${t.scan_interval_hours}s</td>
            <td><button type="button" class="btn btn-sm" data-edit="${t.id}">Düzenle</button></td>
          </tr>`
        )
        .join("");

      body.querySelectorAll("[data-edit]").forEach((btn) => {
        btn.onclick = () => {
          const t = targets.find((x) => x.id === Number(btn.dataset.edit));
          if (!t) return;
          fillForm(t);
        };
      });

      if (targets[0] && !document.getElementById("target-id").value) {
        fillForm(targets[0]);
      }
    };

    function fillForm(t) {
      document.getElementById("target-id").value = t.id;
      document.getElementById("target-domain").value = t.domain;
      document.getElementById("keywords").value = (t.keywords || []).join(", ");
      document.getElementById("brand-texts").value = (t.brand_texts || []).join(", ");
      document.getElementById("logo-path").value = t.logo_reference_path || "";
      document.getElementById("scan-interval").value = t.scan_interval_hours;
      document.getElementById("notes").value = t.notes || "";
      document.getElementById("btn-delete-target").classList.remove("hidden");
    }

    function splitList(raw) {
      return raw
        .split(/[,;\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
    }

    form.onsubmit = async (ev) => {
      ev.preventDefault();
      const payload = {
        domain: document.getElementById("target-domain").value.trim(),
        keywords: splitList(document.getElementById("keywords").value),
        brand_texts: splitList(document.getElementById("brand-texts").value),
        logo_reference_path: document.getElementById("logo-path").value.trim() || null,
        scan_interval_hours: Number(document.getElementById("scan-interval").value) || 12,
        notes: document.getElementById("notes").value.trim() || null,
      };
      try {
        const id = document.getElementById("target-id").value;
        if (id) {
          await api.put(`/api/targets/${id}`, payload);
          App.toast("Hedef güncellendi");
        } else {
          await api.post("/api/targets", payload);
          App.toast("Hedef oluşturuldu");
        }
        await load();
      } catch (err) {
        App.toastError(err);
      }
    };

    document.getElementById("btn-delete-target").onclick = async () => {
      const id = document.getElementById("target-id").value;
      if (!id) return;
      const ok = await UI.confirm({
        title: "Hedefi sil",
        body: "Bu hedef silinecek. Devam etmek istiyor musunuz?",
        confirmLabel: "Sil",
        danger: true,
      });
      if (!ok) return;
      try {
        await api.delete(`/api/targets/${id}`);
        form.reset();
        document.getElementById("target-id").value = "";
        document.getElementById("btn-delete-target").classList.add("hidden");
        App.toast("Hedef silindi");
        await load();
      } catch (err) {
        App.toastError(err);
      }
    };

    await load();
  },
};
