cat > static/js/findings.js <<'EOF'
(function () {
  "use strict";
  const csrfToken = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";
  const root = document.querySelector("[data-finding-id]");
  const copyBtn = document.getElementById("btn-copy-evidence");
  const evEl = document.getElementById("finding-evidence");
  if (copyBtn && evEl) {
    copyBtn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(evEl.textContent || ""); copyBtn.textContent = "Copied"; window.setTimeout(() => { copyBtn.textContent = "Copy evidence"; }, 1200); } catch (_e) { copyBtn.textContent = "Select manually"; }
    });
  }
  if (!root) return;
  const fid = root.getAttribute("data-finding-id");
  const form = document.getElementById("finding-status-form");
  const alertBox = document.getElementById("status-alert");
  if (form) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault(); const btn = document.getElementById("btn-save-status"); btn.disabled = true; alertBox.classList.add("is-hidden");
      try {
        const resp = await fetch(`/api/findings/${encodeURIComponent(fid)}/status`, {
          method: "PATCH", headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken }, credentials: "same-origin",
          body: JSON.stringify({ validation_status: document.getElementById("val-status").value, validation_note: document.getElementById("val-note").value.trim() }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) { alertBox.textContent = (data.error && data.error.message) || "Update failed."; alertBox.classList.remove("is-hidden", "is-success"); alertBox.classList.add("is-error"); return; }
        document.getElementById("current-val-status").textContent = data.validation_status;
        alertBox.textContent = "Status updated."; alertBox.classList.remove("is-hidden", "is-error"); alertBox.classList.add("is-success");
      } catch (_err) { alertBox.textContent = "Network error."; alertBox.classList.remove("is-hidden", "is-success"); alertBox.classList.add("is-error"); } finally { btn.disabled = false; }
    });
  }
  const aiBtn = document.getElementById("btn-explain-ai");
  const aiOut = document.getElementById("ai-explanation-output");
  if (aiBtn && aiOut) {
    aiBtn.addEventListener("click", async () => {
      if (!window.confirm("Send minimal redacted finding data to the configured AI provider? AI output is NOT validation.")) return;
      aiBtn.disabled = true; aiOut.textContent = "Requesting explanation...";
      try {
        const resp = await fetch(`/api/findings/${encodeURIComponent(fid)}/explain`, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken }, credentials: "same-origin", body: JSON.stringify({ confirm_send: true }) });
        const data = await resp.json().catch(() => ({}));
        aiOut.textContent = resp.ok ? `${data.disclaimer}: ${data.explanation}` : ((data.error && data.error.message) || "AI unavailable.");
      } catch (_e) { aiOut.textContent = "Network error."; } finally { aiBtn.disabled = false; }
    });
  }
})();
EOF
