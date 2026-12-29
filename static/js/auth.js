cat > static/js/auth.js <<'EOF'
(function () {
  "use strict";
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  const alertBox = document.getElementById("auth-alert");
  const tabButtons = document.querySelectorAll(".auth-tab");
  const loginForm = document.getElementById("panel-login");
  const registerForm = document.getElementById("panel-register");
  const regPassword = document.getElementById("reg-password");
  function showAlert(msg, isErr) {
    if (!alertBox) return;
    alertBox.textContent = msg;
    alertBox.classList.remove("is-hidden", "is-error", "is-success");
    alertBox.classList.add(isErr ? "is-error" : "is-success");
  }
  function clearAlert() {
    if (!alertBox) return;
    alertBox.textContent = "";
    alertBox.classList.add("is-hidden");
    alertBox.classList.remove("is-error", "is-success");
  }
  tabButtons.forEach((btn) => btn.addEventListener("click", () => {
    clearAlert();
    const target = btn.getAttribute("data-tab");
    tabButtons.forEach((b) => { const a = b.getAttribute("data-tab") === target; b.classList.toggle("is-active", a); b.setAttribute("aria-selected", a ? "true" : "false"); });
    if (loginForm && registerForm) { loginForm.classList.toggle("is-hidden", target !== "login"); registerForm.classList.toggle("is-hidden", target !== "register"); }
  }));
  document.querySelectorAll(".toggle-pw").forEach((btn) => btn.addEventListener("click", () => {
    const inp = document.getElementById(btn.getAttribute("data-target"));
    if (!inp) return;
    const rev = inp.type === "password";
    inp.type = rev ? "text" : "password";
    btn.textContent = rev ? "Hide" : "Show";
  }));
  if (regPassword) {
    regPassword.addEventListener("input", () => {
      const v = regPassword.value || "";
      Object.entries({ length: v.length >= 12, upper: /[A-Z]/.test(v), lower: /[a-z]/.test(v), digit: /\d/.test(v), symbol: /[^A-Za-z0-9]/.test(v) }).forEach(([k, ok]) => {
        const el = document.querySelector(`[data-rule="${k}"]`);
        if (el) el.classList.toggle("is-met", ok);
      });
    });
  }
  async function submitJson(url, payload, button) {
    clearAlert(); const orig = button.textContent; button.disabled = true; button.textContent = "Working...";
    try {
      const resp = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken }, credentials: "same-origin", body: JSON.stringify(payload) });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) { showAlert((data.error && data.error.message) || "Request failed.", true); return; }
      window.location.assign("/dashboard");
    } catch (_e) { showAlert("Network error. Please try again.", true); } finally { button.disabled = false; button.textContent = orig; }
  }
  if (loginForm) loginForm.addEventListener("submit", (e) => { e.preventDefault(); submitJson("/api/auth/login", { email: document.getElementById("login-email").value.trim(), password: document.getElementById("login-password").value }, document.getElementById("btn-login")); });
  if (registerForm) registerForm.addEventListener("submit", (e) => { e.preventDefault(); submitJson("/api/auth/register", { name: document.getElementById("reg-name").value.trim(), email: document.getElementById("reg-email").value.trim(), password: document.getElementById("reg-password").value, confirm_password: document.getElementById("reg-confirm").value, authorized_use_accepted: document.getElementById("reg-agree").checked }, document.getElementById("btn-register")); });
})();
EOF
