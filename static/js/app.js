cat > static/js/app.js <<'EOF'
(function () {
  "use strict";
  const logoutBtn = document.getElementById("btn-logout");
  if (!logoutBtn) return;
  const csrfToken = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";
  logoutBtn.addEventListener("click", async () => {
    logoutBtn.disabled = true;
    try {
      await fetch("/api/auth/logout", {
        method: "POST",
        headers: { "X-CSRFToken": csrfToken },
        credentials: "same-origin",
      });
    } finally {
      window.location.assign("/login");
    }
  });
})();
EOF
