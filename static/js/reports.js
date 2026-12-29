cat > static/js/reports.js <<'EOF'
(function () {
  "use strict";
  const csrfToken = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";
  const form = document.getElementById("generate-report-form");
  const alertBox = document.getElementById("reports-alert");
  if (!form) return;
  form.addEventListener("submit", async (e) => {
    e.preventDefault(); const btn = document.getElementById("btn-generate-report");
    btn.disabled = true; btn.textContent = "Generating..."; alertBox.classList.add("is-hidden");
    try {
      const scanId = document.getElementById("report-scan-id").value;
      const resp = await fetch(`/api/scans/${encodeURIComponent(scanId)}/report`, { method: "POST", headers: { "X-CSRFToken": csrfToken }, credentials: "same-origin" });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) { alertBox.textContent = (data.error && data.error.message) || "Generation failed."; alertBox.classList.remove("is-hidden", "is-success"); alertBox.classList.add("is-error"); return; }
      window.location.reload();
    } catch (_e) { alertBox.textContent = "Network error."; alertBox.classList.remove("is-hidden", "is-success"); alertBox.classList.add("is-error"); } finally { btn.disabled = false; btn.textContent = "Generate PDF"; }
  });
})();
EOF
