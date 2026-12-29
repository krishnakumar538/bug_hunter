/* BugHunter M6 — Scope Gate verification UI (strict CSP, safe DOM rendering). */
(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  const form = document.getElementById("verify-form");
  const verdictBox = document.getElementById("verdict-box");
  const btn = document.getElementById("btn-verify-target");

  function renderCheckpoint(cp) {
    const node = document.querySelector(`[data-cp="${cp.key}"]`);
    if (!node) return;
    node.replaceChildren();
    const strong = document.createElement("strong");
    strong.textContent = `${cp.label} (${cp.status})`;
    const span = document.createElement("span");
    span.textContent = cp.detail;
    node.appendChild(strong);
    node.appendChild(span);
  }

  function showVerdict(message, isError) {
    if (!verdictBox) return;
    verdictBox.textContent = message;
    verdictBox.classList.remove("is-hidden", "is-error", "is-success");
    verdictBox.classList.add(isError ? "is-error" : "is-success");
  }

  if (form) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      btn.disabled = true;
      try {
        const resp = await fetch("/api/authorizations/verify", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": csrfToken,
          },
          credentials: "same-origin",
          body: JSON.stringify({
            program_id: document.getElementById("authz-program").value,
            target_url: document.getElementById("authz-url").value.trim(),
            policy_accepted: document.getElementById("authz-policy-accepted").checked,
          }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          showVerdict((data.error && data.error.message) || "Verification failed.", true);
          return;
        }
        (data.checkpoints || []).forEach(renderCheckpoint);
        const summary = `${data.status.toUpperCase()} (${data.code}): ${data.message}`;
        showVerdict(summary, data.status === "blocked" || data.status === "expired");
      } catch (_err) {
        showVerdict("Network error while verifying target.", true);
      } finally {
        btn.disabled = false;
      }
    });
  }
})();
