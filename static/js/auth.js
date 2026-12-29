/* BugHunter M3/M15 — Authentication page interactions (strict CSP). */
(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  const alertBox = document.getElementById("auth-alert");
  const tabButtons = document.querySelectorAll(".auth-tab");
  const loginForm = document.getElementById("panel-login");
  const registerForm = document.getElementById("panel-register");
  const regPassword = document.getElementById("reg-password");

  function showAlert(message, isError) {
    if (!alertBox) return;
    alertBox.textContent = message;
    alertBox.classList.remove("is-hidden", "is-error", "is-success");
    alertBox.classList.add(isError ? "is-error" : "is-success");
  }

  function clearAlert() {
    if (!alertBox) return;
    alertBox.textContent = "";
    alertBox.classList.add("is-hidden");
    alertBox.classList.remove("is-error", "is-success");
  }

  function switchTab(target) {
    clearAlert();
    tabButtons.forEach((btn) => {
      const active = btn.getAttribute("data-tab") === target;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    if (loginForm && registerForm) {
      loginForm.classList.toggle("is-hidden", target !== "login");
      registerForm.classList.toggle("is-hidden", target !== "register");
    }
  }

  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
  });

  document.querySelectorAll(".toggle-pw").forEach((btn) => {
    btn.addEventListener("click", () => {
      const inputId = btn.getAttribute("data-target");
      const input = inputId ? document.getElementById(inputId) : null;
      if (!input) return;
      const revealing = input.type === "password";
      input.type = revealing ? "text" : "password";
      btn.textContent = revealing ? "Hide" : "Show";
      btn.setAttribute("aria-label", revealing ? "Hide password" : "Show password");
    });
  });

  function updatePasswordRules() {
    if (!regPassword) return;
    const value = regPassword.value || "";
    const checks = {
      length: value.length >= 12,
      upper: /[A-Z]/.test(value),
      lower: /[a-z]/.test(value),
      digit: /\d/.test(value),
      symbol: /[^A-Za-z0-9]/.test(value),
    };
    Object.keys(checks).forEach((key) => {
      const item = document.querySelector(`[data-rule="${key}"]`);
      if (item) item.classList.toggle("is-met", checks[key]);
    });
  }

  if (regPassword) {
    regPassword.addEventListener("input", updatePasswordRules);
  }

  async function submitJson(url, payload, button) {
    clearAlert();
    const originalText = button.textContent;
    button.disabled = true;
    button.textContent = "Working...";
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": csrfToken,
        },
        credentials: "same-origin",
        body: JSON.stringify(payload),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        const msg =
          (data.error && data.error.message) ||
          "Request failed. Please check your details and try again.";
        showAlert(msg, true);
        return;
      }
      showAlert("Success. Redirecting...", false);
      window.location.assign("/dashboard");
    } catch (_err) {
      showAlert("Network error. Please try again.", true);
    } finally {
      button.disabled = false;
      button.textContent = originalText;
    }
  }

  if (loginForm) {
    loginForm.addEventListener("submit", (event) => {
      event.preventDefault();
      const btn = document.getElementById("btn-login");
      submitJson(
        "/api/auth/login",
        {
          email: document.getElementById("login-email").value.trim(),
          password: document.getElementById("login-password").value,
        },
        btn
      );
    });
  }

  if (registerForm) {
    registerForm.addEventListener("submit", (event) => {
      event.preventDefault();
      const btn = document.getElementById("btn-register");
      submitJson(
        "/api/auth/register",
        {
          name: document.getElementById("reg-name").value.trim(),
          email: document.getElementById("reg-email").value.trim(),
          password: document.getElementById("reg-password").value,
          confirm_password: document.getElementById("reg-confirm").value,
          authorized_use_accepted: document.getElementById("reg-agree").checked,
        },
        btn
      );
    });
  }
})();
