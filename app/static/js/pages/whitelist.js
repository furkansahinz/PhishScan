/** Whitelist yönetimi */
const WhitelistPage = {
  async render(root) {
    root.innerHTML = `
      <div class="panel">
        <div class="panel-header">
          <div>
            <p class="panel-lede">Zararsız işaretlenen domain’ler gelecekteki taramalarda elenir.</p>
          </div>
        </div>
        <form id="wl-form" class="filter-bar">
          <input class="input input-md" id="wl-domain" required placeholder="guvenilir.ornek.com" autocomplete="off" />
          <input class="input input-md" id="wl-reason" placeholder="Sebep (opsiyonel)" />
          <button type="submit" class="btn btn-primary">${UI.icon("plus", 14)} Ekle</button>
        </form>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Domain</th><th>Sebep</th><th>Tarih</th><th></th></tr>
            </thead>
            <tbody id="wl-body"></tbody>
          </table>
        </div>
      </div>
    `;

    const load = async () => {
      const rows = await api.get("/api/whitelist");
      const body = document.getElementById("wl-body");
      if (!rows.length) {
        body.innerHTML = `<tr><td colspan="4">${UI.emptyState({
          icon: "shield-check",
          title: "Whitelist boş",
          body: "Yanlış pozitifleri buradan ekleyebilir veya aday detayında Zararsız işaretle kullanabilirsiniz.",
        })}</td></tr>`;
        return;
      }
      body.innerHTML = rows
        .map(
          (r) => `
          <tr>
            <td class="mono">${escapeHtml(r.domain)}</td>
            <td>${escapeHtml(r.reason || "—")}</td>
            <td>${formatDate(r.created_at)}</td>
            <td><button type="button" class="btn btn-danger btn-sm" data-del="${r.id}">Kaldır</button></td>
          </tr>`
        )
        .join("");
      body.querySelectorAll("[data-del]").forEach((btn) => {
        btn.onclick = async () => {
          const ok = await UI.confirm({
            title: "Whitelist’ten kaldır",
            body: "Bu domain tekrar taramalarda aday olarak görünebilir.",
            confirmLabel: "Kaldır",
            danger: true,
          });
          if (!ok) return;
          try {
            await api.delete(`/api/whitelist/${btn.dataset.del}`);
            App.toast("Whitelist’ten kaldırıldı");
            await load();
          } catch (err) {
            App.toastError(err);
          }
        };
      });
    };

    document.getElementById("wl-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const domain = document.getElementById("wl-domain").value.trim();
      const reason = document.getElementById("wl-reason").value.trim() || null;
      try {
        await api.post("/api/whitelist", {
          domain,
          reason,
          added_by: "dashboard",
        });
        document.getElementById("wl-form").reset();
        App.toast("Whitelist’e eklendi");
        await load();
      } catch (err) {
        App.toastError(err);
      }
    };

    await load();
  },
};
