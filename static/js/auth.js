cat > static/js/auth.js <<'EOF'
(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  const alertBox = document.getElementById("auth-alert");
  const tabsWrap = document.getElementById("auth-tabs");
  const tabButtons = document.querySelectorAll(".auth-tab");

  const panels = {
    login: document.getElementById("panel-login"),
    register: document.getElementById("panel-register"),
    forgot: document.getElementById("panel-forgot"),
    reset: document.getElementById("panel-reset"),
  };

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

  function switchPanel(name) {
    clearAlert();
    Object.entries(panels).forEach(([key, el]) => {
      if (el) el.classList.toggle("is-hidden", key !== name);
    });
    if (tabsWrap) {
      tabsWrap.classList.toggle("is-hidden", name === "forgot" || name === "reset");
    }
    tabButtons.forEach((btn) => {
      const active = btn.getAttribute("data-tab") === name;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
  }

  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => switchPanel(btn.getAttribute("data-tab")));
  });

  document.querySelectorAll("[data-switch-panel]").forEach((btn) => {
    btn.addEventListener("click", () => switchPanel(btn.getAttribute("data-switch-panel")));
  });

  document.querySelectorAll(".toggle-pw").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.getAttribute("data-target"));
      if (!target) return;
      const reveal = target.type === "password";
      target.type = reveal ? "text" : "password";
      btn.textContent = reveal ? "Hide" : "Show";
      btn.setAttribute("aria-label", reveal ? "Hide password" : "Show password");
    });
  });

  function bindPasswordRules(inputId, rulesGroup) {
    const input = document.getElementById(inputId);
    const list = document.querySelector(`[data-rules-for="${rulesGroup}"]`);
    if (!input || !list) return;
    input.addEventListener("input", () => {
      const v = input.value || "";
      const checks = {
        length: v.length >= 12,
        upper: /[A-Z]/.test(v),
        lower: /[a-z]/.test(v),
        digit: /\d/.test(v),
        symbol: /[^A-Za-z0-9]/.test(v),
      };
      Object.entries(checks).forEach(([rule, ok]) => {
        const item = list.querySelector(`[data-rule="${rule}"]`);
        if (item) item.classList.toggle("is-met", ok);
      });
    });
  }

  bindPasswordRules("reg-password", "reg");
  bindPasswordRules("reset-password", "reset");

  async function postJson(url, payload, button, workingLabel) {
    clearAlert();
    const originalLabel = button ? button.textContent : "";
    if (button) {
      button.disabled = true;
      button.textContent = workingLabel || "Working...";
    }
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": csrfToken,
        },
        credentials: "same-origin",
        body: JSON.stringify(payload),
      });
      const text = await resp.text();
      let data = {};
      try {
        data = text ? JSON.parse(text) : {};
      } catch (_parseErr) {
        data = {};
      }
      if (!resp.ok) {
        const msg =
          (data.error && data.error.message) ||
          `Request failed (HTTP ${resp.status}). Please refresh and try again.`;
        showAlert(msg, true);
        return null;
      }
      return data;
    } catch (_err) {
      showAlert("Network error. Check your connection and try again.", true);
      return null;
    } finally {
      if (button) {
        button.disabled = false;
        button.textContent = originalLabel;
      }
    }
  }

  if (panels.login) {
    panels.login.addEventListener("submit", async (e) => {
      e.preventDefault();
      const data = await postJson(
        "/api/auth/login",
        {
          email: document.getElementById("login-email").value.trim(),
          password: document.getElementById("login-password").value,
        },
        document.getElementById("btn-login"),
        "Signing in..."
      );
      if (data) {
        window.location.assign(data.redirect || "/dashboard");
      }
    });
  }

  if (panels.register) {
    panels.register.addEventListener("submit", async (e) => {
      e.preventDefault();
      const data = await postJson(
        "/api/auth/register",
        {
          name: document.getElementById("reg-name").value.trim(),
          email: document.getElementById("reg-email").value.trim(),
          password: document.getElementById("reg-password").value,
          confirm_password: document.getElementById("reg-confirm").value,
          authorized_use_accepted: document.getElementById("reg-agree").checked,
        },
        document.getElementById("btn-register"),
        "Creating account..."
      );
      if (data) {
        window.location.assign(data.redirect || "/dashboard");
      }
    });
  }

  if (panels.forgot) {
    panels.forgot.addEventListener("submit", async (e) => {
      e.preventDefault();
      const data = await postJson(
        "/api/auth/forgot-password",
        { email: document.getElementById("forgot-email").value.trim() },
        document.getElementById("btn-forgot"),
        "Sending..."
      );
      if (data) {
        showAlert(data.message || "If the account exists, reset instructions were prepared.", false);
      }
    });
  }

  if (panels.reset) {
    panels.reset.addEventListener("submit", async (e) => {
      e.preventDefault();
      const data = await postJson(
        "/api/auth/reset-password",
        {
          token: document.getElementById("reset-token").value.trim(),
          new_password: document.getElementById("reset-password").value,
          confirm_password: document.getElementById("reset-confirm").value,
        },
        document.getElementById("btn-reset"),
        "Updating..."
      );
      if (data) {
        switchPanel("login");
        showAlert(data.message || "Password updated. You can now log in.", false);
      }
    });
  }
})();
EOF
