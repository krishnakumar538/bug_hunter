/* BugHunter M15/M17 — Finding status update, evidence copy, and optional AI explain. */
(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  const root = document.querySelector("[data-finding-id]");
  const copyBtn = document.getElementById("btn-copy-evidence");
  const evidenceEl = document.getElementById("finding-evidence");
  const statusForm = document.getElementById("finding-status-form");
  const alertBox = document.getElementById("status-alert");
  const aiBtn = document.getElementById("btn-explain-ai");
  const aiOutput = document.getElementById("ai-explanation-output");

  if (copyBtn && evidenceEl) {
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(evidenceEl.textContent || "");
        copyBtn.textContent = "Copied";
        window.setTimeout(() => {
          copyBtn.textContent = "Copy evidence";
        }, 1200);
      } catch (_err) {
        copyBtn.textContent = "Select manually";
      }
    });
  }

  if (!root) return;
  const findingId = root.getAttribute("data-finding-id");

  if (statusForm) {
    statusForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const btn = document.getElementById("btn-save-status");
      btn.disabled = true;
      alertBox.classList.add("is-hidden");
      try {
        const resp = await fetch(`/api/findings/${encodeURIComponent(findingId)}/status`, {
          method: "PATCH",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": csrfToken,
          },
          credentials: "same-origin",
          body: JSON.stringify({
            validation_status: document.getElementById("val-status").value,
            validation_note: document.getElementById("val-note").value.trim(),
          }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          alertBox.textContent = (data.error && data.error.message) || "Status update failed.";
          alertBox.classList.remove("is-hidden", "is-success");
          alertBox.classList.add("is-error");
          return;
        }
        document.getElementById("current-val-status").textContent = data.validation_status;
        alertBox.textContent = "Status updated.";
        alertBox.classList.remove("is-hidden", "is-error");
        alertBox.classList.add("is-success");
      } catch (_err) {
        alertBox.textContent = "Network error updating status.";
        alertBox.classList.remove("is-hidden", "is-success");
        alertBox.classList.add("is-error");
      } finally {
        btn.disabled = false;
      }
    });
  }

  if (aiBtn && aiOutput) {
    aiBtn.addEventListener("click", async () => {
      const ok = window.confirm(
        "Send minimal redacted finding data (title, severity, type, module, description, masked evidence, solution hint) to the configured AI provider? AI output is NOT validation."
      );
      if (!ok) return;
      aiBtn.disabled = true;
      aiOutput.textContent = "Requesting AI explanation...";
      try {
        const resp = await fetch(`/api/findings/${encodeURIComponent(findingId)}/explain`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": csrfToken,
          },
          credentials: "same-origin",
          body: JSON.stringify({ confirm_send: true }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          aiOutput.textContent = (data.error && data.error.message) || "AI explanation unavailable.";
          return;
        }
        aiOutput.textContent = `${data.disclaimer}: ${data.explanation}`;
      } catch (_err) {
        aiOutput.textContent = "Network error contacting AI endpoint.";
      } finally {
        aiBtn.disabled = false;
      }
    });
  }
})();
