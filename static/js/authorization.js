cat > static/js/authorization.js <<'EOF'
(function () {
  "use strict";
  const csrfToken = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";
  const form = document.getElementById("verify-form");
  const verdictBox = document.getElementById("verdict-box");
  const btn = document.getElementById("btn-verify-target");
  if (!form) return;
  form.addEventListener("submit", async (e) => {
    e.preventDefault(); btn.disabled = true;
    try {
      const resp = await fetch("/api/authorizations/verify", {
        method: "POST", headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken }, credentials: "same-origin",
        body: JSON.stringify({ program_id: document.getElementById("authz-program").value, target_url: document.getElementById("authz-url").value.trim(), policy_accepted: document.getElementById("authz-policy-accepted").checked }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) { verdictBox.textContent = (data.error && data.error.message) || "Verification failed."; verdictBox.classList.remove("is-hidden", "is-success"); verdictBox.classList.add("is-error"); return; }
      (data.checkpoints || []).forEach((cp) => {
        const node = document.querySelector(`[data-cp="${cp.key}"]`);
        if (!node) return;
        node.replaceChildren();
        const st = document.createElement("strong"); st.textContent = `${cp.label} (${cp.status})`;
        const sp = document.createElement("span"); sp.textContent = cp.detail;
        node.appendChild(st); node.appendChild(sp);
      });
      verdictBox.textContent = `${(data.display_status || data.status).toUpperCase()} (${data.code}): ${data.message}`;
      verdictBox.classList.remove("is-hidden", "is-error", "is-success");
      verdictBox.classList.add(data.status === "blocked" || data.status === "expired" ? "is-error" : "is-success");
    } catch (_err) { verdictBox.textContent = "Network error."; verdictBox.classList.remove("is-hidden", "is-success"); verdictBox.classList.add("is-error"); } finally { btn.disabled = false; }
  });
})();
EOF
