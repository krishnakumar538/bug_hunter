cat > static/js/settings.js <<'EOF'
(function () {
  "use strict";
  const csrfToken = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";
  const alertBox = document.getElementById("settings-alert");
  function showAlert(msg, isErr) {
    if (!alertBox) return;
    alertBox.textContent = msg; alertBox.classList.remove("is-hidden", "is-error", "is-success"); alertBox.classList.add(isErr ? "is-error" : "is-success");
  }
  async function loadSettings() {
    const resp = await fetch("/api/settings", { credentials: "same-origin" });
    if (!resp.ok) return;
    const data = await resp.json();
    document.getElementById("set-name").value = data.profile.name || "";
    document.getElementById("set-email").value = data.profile.email || "";
    const list = document.getElementById("integrations-list");
    if (list) {
      list.replaceChildren();
      Object.entries(data.integrations || {}).forEach(([k, v]) => { const li = document.createElement("li"); li.textContent = `${k}: ${v}`; list.appendChild(li); });
      const zapLi = document.createElement("li"); zapLi.textContent = `ZAP connection: ${(data.zap_health && data.zap_health.status) || "unknown"}`; list.appendChild(zapLi);
      const aiLi = document.createElement("li"); aiLi.textContent = `AI assistant: ${data.ai && data.ai.enabled ? "Enabled" : "Disabled (default)"}`; list.appendChild(aiLi);
    }
    const usersEl = document.getElementById("admin-users-list");
    if (usersEl) {
      const r = await fetch("/api/admin/users", { credentials: "same-origin" });
      if (r.ok) { const d = await r.json(); usersEl.replaceChildren(); (d.items || []).forEach((u) => { const li = document.createElement("li"); li.textContent = `${u.name} (${u.email}) — ${u.role}`; usersEl.appendChild(li); }); }
    }
    const logsEl = document.getElementById("admin-logs-list");
    if (logsEl) {
      const r = await fetch("/api/admin/activity-logs", { credentials: "same-origin" });
      if (r.ok) { const d = await r.json(); logsEl.replaceChildren(); (d.items || []).forEach((ev) => { const li = document.createElement("li"); li.textContent = `${ev.created_at} · ${ev.action} · ${ev.user_email || "anonymous"}`; logsEl.appendChild(li); }); }
    }
  }
  async function patch(payload) {
    const resp = await fetch("/api/settings", { method: "PATCH", headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken }, credentials: "same-origin", body: JSON.stringify(payload) });
    const data = await resp.json().catch(() => ({}));
    showAlert(resp.ok ? `Saved: ${(data.updated || []).join(", ")}.` : ((data.error && data.error.message) || "Update failed."), !resp.ok);
  }
  const pf = document.getElementById("profile-form");
  if (pf) pf.addEventListener("submit", (e) => { e.preventDefault(); patch({ name: document.getElementById("set-name").value.trim() }); });
  const pwf = document.getElementById("password-form");
  if (pwf) pwf.addEventListener("submit", (e) => { e.preventDefault(); patch({ current_password: document.getElementById("pw-current").value, new_password: document.getElementById("pw-new").value, confirm_password: document.getElementById("pw-confirm").value }); });
  loadSettings();
})();
EOF
