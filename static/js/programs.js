mkdir -p static/js
cat > static/js/programs.js <<'EOF'
(function () {
  "use strict";

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function showAlert(el, message, kind) {
    if (!el) return;
    el.textContent = message || "";
    el.className = "alert" + (kind ? " alert-" + kind : "");
    el.hidden = !message;
  }

  function clearChildren(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    var el = document.createElement(tag);
    if (className) el.className = className;
    if (typeof text === "string") el.textContent = text;
    return el;
  }

  function parseError(data, fallback) {
    if (data && data.error && data.error.message) {
      return data.error.message;
    }
    return fallback;
  }

  function parsePatterns(raw) {
    if (!raw) return [];
    return String(raw)
      .split(/\r?\n|,/)
      .map(function (item) {
        return item.trim();
      })
      .filter(Boolean);
  }

  function buildProgramCard(program) {
    var card = makeEl("article", "card program-card glass-card");

    var header = makeEl("div", "program-card-header");
    var titleWrap = makeEl("div", "program-card-title-wrap");
    var title = makeEl("h3", "program-card-title", program.name || "Untitled program");
    titleWrap.appendChild(title);

    var badges = makeEl("div", "program-badges");
    if (program.platform) {
      badges.appendChild(makeEl("span", "badge badge-platform", String(program.platform)));
    }
    if (program.is_sample || program.sample_data || program.source === "sample") {
      badges.appendChild(makeEl("span", "badge badge-sample", "Sample data"));
    }
    if (program.automation_allowed) {
      badges.appendChild(makeEl("span", "badge badge-verified", "Active permitted"));
    } else {
      badges.appendChild(makeEl("span", "badge badge-passive", "Passive only"));
    }
    if (program.is_stale || program.stale) {
      badges.appendChild(makeEl("span", "badge badge-warning", "STALE"));
    }

    header.appendChild(titleWrap);
    header.appendChild(badges);
    card.appendChild(header);

    var meta = makeEl("div", "program-meta");
    var scopeCount =
      typeof program.scope_count === "number"
        ? program.scope_count
        : Array.isArray(program.scopes)
        ? program.scopes.length
        : 0;
    meta.appendChild(makeEl("span", "meta-item", "Scopes: " + scopeCount));

    var rateLimit =
      program.rate_limit !== null && program.rate_limit !== undefined && program.rate_limit !== ""
        ? String(program.rate_limit) + " req/s"
        : "Not set";
    meta.appendChild(makeEl("span", "meta-item", "Rate limit: " + rateLimit));
    card.appendChild(meta);

    var actions = makeEl("div", "program-card-actions");
    var detailsLink = makeEl("a", "btn btn-sm btn-secondary", "View program");
    detailsLink.href = "/programs/" + encodeURIComponent(String(program.id));
    actions.appendChild(detailsLink);
    card.appendChild(actions);

    return card;
  }

  function initProgramsPage() {
    var container = document.getElementById("programs-container");
    var alertEl = document.getElementById("programs-alert");
    var searchInput = document.getElementById("program-search");
    var wildcardCheckbox = document.getElementById("filter-wildcard");
    var refreshBtn = document.getElementById("btn-refresh-programs");
    var addForm = document.getElementById("add-program-form");
    var addBtn = document.getElementById("btn-add-program");
    var addAlert = document.getElementById("add-program-alert");

    var debounceTimer = null;

    function loadPrograms() {
      if (!container) return;

      var params = new URLSearchParams();
      if (searchInput && searchInput.value.trim()) {
        params.set("q", searchInput.value.trim());
      }
      if (wildcardCheckbox && wildcardCheckbox.checked) {
        params.set("wildcard", "true");
      }

      var queryString = params.toString();
      var url = "/api/programs" + (queryString ? "?" + queryString : "");

      showAlert(alertEl, "", "");
      clearChildren(container);
      container.appendChild(makeEl("p", "empty-state", "Loading programs..."));

      fetch(url, {
        method: "GET",
        credentials: "same-origin",
        headers: { Accept: "application/json" }
      })
        .then(function (resp) {
          return resp.json().then(function (data) {
            return { ok: resp.ok, data: data };
          });
        })
        .then(function (res) {
          if (!res.ok) {
            clearChildren(container);
            showAlert(alertEl, parseError(res.data, "Failed to load programs."), "error");
            return;
          }

          var items = Array.isArray(res.data)
            ? res.data
            : Array.isArray(res.data && res.data.programs)
            ? res.data.programs
            : Array.isArray(res.data && res.data.items)
            ? res.data.items
            : [];

          clearChildren(container);
          if (items.length === 0) {
            container.appendChild(
              makeEl("p", "empty-state", "No programs matched your filters.")
            );
            return;
          }

          items.forEach(function (program) {
            container.appendChild(buildProgramCard(program));
          });
        })
        .catch(function () {
          clearChildren(container);
          showAlert(alertEl, "Network error while loading programs.", "error");
        });
    }

    if (searchInput) {
      searchInput.addEventListener("input", function () {
        if (debounceTimer) window.clearTimeout(debounceTimer);
        debounceTimer = window.setTimeout(loadPrograms, 300);
      });
    }

    if (wildcardCheckbox) {
      wildcardCheckbox.addEventListener("change", loadPrograms);
    }

    if (refreshBtn) {
      refreshBtn.addEventListener("click", function () {
        refreshBtn.disabled = true;
        showAlert(alertEl, "Refreshing program catalog...", "info");

        fetch("/api/programs/refresh", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            "X-CSRFToken": getCsrfToken()
          },
          body: JSON.stringify({})
        })
          .then(function (resp) {
            return resp.json().then(function (data) {
              return { ok: resp.ok, data: data };
            });
          })
          .then(function (res) {
            if (!res.ok) {
              showAlert(alertEl, parseError(res.data, "Could not refresh programs."), "error");
              return;
            }
            var msg =
              (res.data && res.data.message) || "Program catalog refreshed.";
            showAlert(alertEl, msg, "success");
            loadPrograms();
          })
          .catch(function () {
            showAlert(alertEl, "Network error while refreshing programs.", "error");
          })
          .finally(function () {
            refreshBtn.disabled = false;
          });
      });
    }

    if (addForm) {
      addForm.addEventListener("submit", function (event) {
        event.preventDefault();
        if (addBtn) addBtn.disabled = true;
        showAlert(addAlert, "", "");

        var formData = new FormData(addForm);
        var rateRaw = String(formData.get("rate_limit") || "").trim();
        var rateVal = rateRaw === "" ? null : parseFloat(rateRaw);
        if (rateRaw !== "" && Number.isNaN(rateVal)) {
          showAlert(addAlert, "Rate limit must be a valid number.", "error");
          if (addBtn) addBtn.disabled = false;
          return;
        }

        var autoInput = addForm.querySelector('[name="automation_allowed"]');
        var payload = {
          name: String(formData.get("name") || "").trim(),
          platform: String(formData.get("platform") || "").trim(),
          program_url: String(formData.get("program_url") || "").trim(),
          policy_url: String(formData.get("policy_url") || "").trim(),
          rate_limit: rateVal,
          in_scope_patterns: parsePatterns(formData.get("in_scope_patterns")),
          excluded_patterns: parsePatterns(formData.get("excluded_patterns")),
          restrictions: String(formData.get("restrictions") || "").trim(),
          policy_text: String(formData.get("policy_text") || "").trim(),
          automation_allowed: Boolean(autoInput && autoInput.checked)
        };

        fetch("/api/admin/programs", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            "X-CSRFToken": getCsrfToken()
          },
          body: JSON.stringify(payload)
        })
          .then(function (resp) {
            return resp.json().then(function (data) {
              return { ok: resp.ok, data: data };
            });
          })
          .then(function (res) {
            if (!res.ok) {
              showAlert(addAlert, parseError(res.data, "Could not add program."), "error");
              return;
            }
            showAlert(
              addAlert,
              (res.data && res.data.message) || "Verified program added.",
              "success"
            );
            addForm.reset();
            loadPrograms();
          })
          .catch(function () {
            showAlert(addAlert, "Network error while saving program.", "error");
          })
          .finally(function () {
            if (addBtn) addBtn.disabled = false;
          });
      });
    }

    document.addEventListener("click", function (event) {
      var btn = event.target.closest(".copy-domain-btn[data-copy]");
      if (!btn) return;

      var value = btn.getAttribute("data-copy") || "";
      if (!value || !navigator.clipboard || !navigator.clipboard.writeText) {
        showAlert(alertEl, "Clipboard copy is not available in this browser.", "warning");
        return;
      }

      var originalLabel = btn.getAttribute("data-original-label") || btn.textContent || "Copy";
      btn.setAttribute("data-original-label", originalLabel);

      navigator.clipboard
        .writeText(value)
        .then(function () {
          btn.textContent = "Copied";
          window.setTimeout(function () {
            btn.textContent = originalLabel;
          }, 1500);
        })
        .catch(function () {
          showAlert(alertEl, "Failed to copy value to clipboard.", "error");
        });
    });

    if (container) {
      loadPrograms();
    }
  }

  document.addEventListener("DOMContentLoaded", initProgramsPage);
})();
EOF
