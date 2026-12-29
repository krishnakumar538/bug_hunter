mkdir -p static/js
cat > static/js/scanner.js <<'EOF'
(function () {
  "use strict";

  var TERMINAL_STATES = new Set([
    "completed",
    "partial",
    "blocked",
    "failed",
    "cancelled"
  ]);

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

  function isSafeHttpUrl(raw) {
    if (!raw) return false;
    try {
      var parsed = new URL(raw, window.location.origin);
      return parsed.protocol === "http:" || parsed.protocol === "https:";
    } catch (_err) {
      return false;
    }
  }

  function initScannerControls() {
    var alertEl = document.getElementById("scanner-alert");
    var modeButtons = document.querySelectorAll('.mode-btn[data-mode="lab"], .mode-btn[data-mode="public"]');
    var panelLab = document.getElementById("panel-lab-mode");
    var panelPublic = document.getElementById("panel-public-mode");

    function setMode(mode) {
      modeButtons.forEach(function (btn) {
        var active = btn.getAttribute("data-mode") === mode;
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-selected", active ? "true" : "false");
      });
      if (panelLab) panelLab.hidden = mode !== "lab";
      if (panelPublic) panelPublic.hidden = mode !== "public";
      showAlert(alertEl, "", "");
    }

    modeButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        setMode(btn.getAttribute("data-mode") === "public" ? "public" : "lab");
      });
    });

    // Own Lab Mode
    var labForm = document.getElementById("start-scan-form");
    var labAuthSelect = document.getElementById("scan-auth-id");
    var labUrlInput = document.getElementById("scan-url");
    var labStartBtn = document.getElementById("btn-start-scan");
    var labConfirmPassive = document.getElementById("scan-confirm-passive");

    if (labAuthSelect && labUrlInput) {
      labAuthSelect.addEventListener("change", function () {
        var selected = labAuthSelect.options[labAuthSelect.selectedIndex];
        var dataUrl = selected ? selected.getAttribute("data-url") || "" : "";
        if (dataUrl) {
          labUrlInput.value = dataUrl;
        }
      });
    }

    if (labForm) {
      labForm.addEventListener("submit", function (event) {
        event.preventDefault();
        showAlert(alertEl, "", "");

        var targetUrl = labUrlInput ? labUrlInput.value.trim() : "";
        var authIdRaw = labAuthSelect ? labAuthSelect.value.trim() : "";
        var confirmPassive = Boolean(labConfirmPassive && labConfirmPassive.checked);

        if (!targetUrl) {
          showAlert(alertEl, "Please enter a target URL.", "error");
          return;
        }

        var payload = {
          target_url: targetUrl,
          authorization_id: authIdRaw ? Number(authIdRaw) : null,
          confirm_passive_only: confirmPassive
        };

        if (labStartBtn) labStartBtn.disabled = true;

        fetch("/api/scans", {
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
            if (!res.ok || !res.data || !res.data.scan_id) {
              showAlert(alertEl, parseError(res.data, "Could not start scan."), "error");
              return;
            }
            window.location.href = "/scans/" + encodeURIComponent(String(res.data.scan_id));
          })
          .catch(function () {
            showAlert(alertEl, "Network error while starting scan.", "error");
          })
          .finally(function () {
            if (labStartBtn) labStartBtn.disabled = false;
          });
      });
    }

    // Public Bug Bounty Mode
    var pubForm = document.getElementById("public-verify-form");
    var pubUrlInput = document.getElementById("public-url");
    var pubPlatformSelect = document.getElementById("public-platform");
    var pubPolicyAccepted = document.getElementById("public-policy-accepted");
    var pubVerifyBtn = document.getElementById("btn-verify-public");
    var pubStartBtn = document.getElementById("btn-start-public-scan");
    var pubVerdictCard = document.getElementById("public-verdict-card");
    var pubVerdictBadge = document.getElementById("public-verdict-badge");
    var pubVerdictMsg = document.getElementById("public-verdict-message");
    var pubVerdictMeta = document.getElementById("public-verdict-meta");
    var pubPolicyLinkWrap = document.getElementById("public-policy-link-wrap");
    var pubPolicyLink = document.getElementById("public-policy-link");
    var pubPassiveWrap = document.getElementById("public-passive-confirm-wrap");
    var pubConfirmPassive = document.getElementById("public-confirm-passive");

    var verifiedPublicState = null;

    function updatePublicStartButton() {
      if (!pubStartBtn) return;
      if (!verifiedPublicState) {
        pubStartBtn.disabled = true;
        return;
      }
      var status = verifiedPublicState.display_status;
      var canRunVerified = status === "Verified";
      var canRunPassive =
        status === "Passive Only" && Boolean(pubConfirmPassive && pubConfirmPassive.checked);
      pubStartBtn.disabled = !(canRunVerified || canRunPassive);
    }

    function resetCheckpoints() {
      var nodes = document.querySelectorAll("[data-pub-cp]");
      nodes.forEach(function (node) {
        node.classList.remove("cp-pass", "cp-fail", "cp-warn", "is-pass", "is-fail", "is-warn");
        node.setAttribute("data-state", "pending");
      });
    }

    function applyCheckpoints(checkpoints) {
      resetCheckpoints();
      if (!Array.isArray(checkpoints)) return;
      checkpoints.forEach(function (cp) {
        if (!cp || !cp.key) return;
        var el = document.querySelector('[data-pub-cp="' + String(cp.key) + '"]');
        if (!el) return;
        var state = String(cp.status || (cp.passed ? "pass" : "fail")).toLowerCase();
        if (state === "pass" || state === "passed" || state === "ok" || state === "true") {
          el.classList.add("cp-pass", "is-pass");
          el.setAttribute("data-state", "pass");
        } else if (state === "warn" || state === "warning" || state === "passive") {
          el.classList.add("cp-warn", "is-warn");
          el.setAttribute("data-state", "warn");
        } else {
          el.classList.add("cp-fail", "is-fail");
          el.setAttribute("data-state", "fail");
        }
        if (cp.label || cp.message) {
          el.title = String(cp.label || cp.message);
        }
      });
    }

    function resetPublicVerification() {
      verifiedPublicState = null;
      resetCheckpoints();
      if (pubVerdictCard) {
        pubVerdictCard.hidden = true;
        pubVerdictCard.classList.remove("verdict-verified", "verdict-passive", "verdict-blocked");
      }
      if (pubVerdictBadge) {
        pubVerdictBadge.textContent = "";
        pubVerdictBadge.className = "badge";
      }
      if (pubVerdictMsg) pubVerdictMsg.textContent = "";
      if (pubVerdictMeta) pubVerdictMeta.textContent = "";
      if (pubPolicyLinkWrap) pubPolicyLinkWrap.hidden = true;
      if (pubPolicyLink) pubPolicyLink.removeAttribute("href");
      if (pubPassiveWrap) pubPassiveWrap.hidden = true;
      if (pubConfirmPassive) pubConfirmPassive.checked = false;
      updatePublicStartButton();
    }

    [pubUrlInput, pubPlatformSelect, pubPolicyAccepted].forEach(function (el) {
      if (!el) return;
      el.addEventListener("input", resetPublicVerification);
      el.addEventListener("change", resetPublicVerification);
    });

    if (pubConfirmPassive) {
      pubConfirmPassive.addEventListener("change", updatePublicStartButton);
    }

    if (pubForm) {
      pubForm.addEventListener("submit", function (event) {
        event.preventDefault();
        showAlert(alertEl, "", "");
        resetPublicVerification();

        var targetUrl = pubUrlInput ? pubUrlInput.value.trim() : "";
        var platform = pubPlatformSelect ? pubPlatformSelect.value.trim() : "";
        var policyAccepted = Boolean(pubPolicyAccepted && pubPolicyAccepted.checked);

        if (!targetUrl) {
          showAlert(alertEl, "Please enter a Target Website URL.", "error");
          return;
        }
        if (!platform) {
          showAlert(alertEl, "Please select a bug bounty platform.", "error");
          return;
        }

        if (pubVerifyBtn) pubVerifyBtn.disabled = true;

        fetch("/api/authorizations/verify-public", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            "X-CSRFToken": getCsrfToken()
          },
          body: JSON.stringify({
            target_url: targetUrl,
            platform: platform,
            policy_accepted: policyAccepted
          })
        })
          .then(function (resp) {
            return resp.json().then(function (data) {
              return { ok: resp.ok, data: data };
            });
          })
          .then(function (res) {
            if (!res.ok) {
              showAlert(alertEl, parseError(res.data, "Could not verify URL and scope."), "error");
              return;
            }

            var data = res.data || {};
            var displayStatus = data.display_status || "Blocked";
            verifiedPublicState = {
              target_url: data.target_url || targetUrl,
              authorization_id: data.authorization_id || null,
              display_status: displayStatus
            };

            applyCheckpoints(data.checkpoints);

            if (pubVerdictCard) {
              pubVerdictCard.hidden = false;
              pubVerdictCard.classList.remove("verdict-verified", "verdict-passive", "verdict-blocked");
            }
            if (pubVerdictBadge) {
              pubVerdictBadge.textContent = displayStatus;
              pubVerdictBadge.className = "badge";
            }

            if (displayStatus === "Verified") {
              if (pubVerdictCard) pubVerdictCard.classList.add("verdict-verified");
              if (pubVerdictBadge) pubVerdictBadge.classList.add("badge-verified");
              if (pubPassiveWrap) pubPassiveWrap.hidden = true;
            } else if (displayStatus === "Passive Only") {
              if (pubVerdictCard) pubVerdictCard.classList.add("verdict-passive");
              if (pubVerdictBadge) pubVerdictBadge.classList.add("badge-passive");
              if (pubPassiveWrap) pubPassiveWrap.hidden = false;
            } else {
              if (pubVerdictCard) pubVerdictCard.classList.add("verdict-blocked");
              if (pubVerdictBadge) pubVerdictBadge.classList.add("badge-blocked");
              if (pubPassiveWrap) pubPassiveWrap.hidden = true;
            }

            if (pubVerdictMsg) {
              pubVerdictMsg.textContent = data.message || "";
            }

            if (pubVerdictMeta) {
              var metaParts = [];
              if (data.platform_label || data.platform) {
                metaParts.push("Platform: " + String(data.platform_label || data.platform));
              }
              if (data.program_name) {
                metaParts.push("Program: " + String(data.program_name));
              }
              if (data.matched_scope) {
                metaParts.push("Scope: " + String(data.matched_scope));
              }
              if (data.rate_limit !== undefined && data.rate_limit !== null) {
                metaParts.push("Rate limit: " + String(data.rate_limit) + " req/s");
              }
              pubVerdictMeta.textContent = metaParts.join(" · ");
            }

            if (pubPolicyLinkWrap && pubPolicyLink) {
              if (data.policy_url && isSafeHttpUrl(data.policy_url)) {
                pubPolicyLink.href = data.policy_url;
                pubPolicyLinkWrap.hidden = false;
              } else {
                pubPolicyLink.removeAttribute("href");
                pubPolicyLinkWrap.hidden = true;
              }
            }

            updatePublicStartButton();
          })
          .catch(function () {
            showAlert(alertEl, "Network error while verifying target URL.", "error");
          })
          .finally(function () {
            if (pubVerifyBtn) pubVerifyBtn.disabled = false;
          });
      });
    }

    if (pubStartBtn) {
      pubStartBtn.addEventListener("click", function () {
        if (!verifiedPublicState || pubStartBtn.disabled) return;
        showAlert(alertEl, "", "");
        pubStartBtn.disabled = true;

        var payload = {
          target_url: verifiedPublicState.target_url,
          authorization_id: verifiedPublicState.authorization_id,
          confirm_passive_only:
            verifiedPublicState.display_status === "Passive Only" &&
            Boolean(pubConfirmPassive && pubConfirmPassive.checked)
        };

        fetch("/api/scans", {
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
            if (!res.ok || !res.data || !res.data.scan_id) {
              showAlert(alertEl, parseError(res.data, "Could not start bug hunt."), "error");
              updatePublicStartButton();
              return;
            }
            window.location.href = "/scans/" + encodeURIComponent(String(res.data.scan_id));
          })
          .catch(function () {
            showAlert(alertEl, "Network error while starting bug hunt.", "error");
            updatePublicStartButton();
          });
      });
    }

    resetPublicVerification();
  }

  function renderTimeline(container, results) {
    if (!container) return;
    clearChildren(container);

    if (!Array.isArray(results) || results.length === 0) {
      container.appendChild(
        makeEl("p", "empty-state", "Queued — waiting for worker to start.")
      );
      return;
    }

    var list = makeEl("ul", "module-timeline-list");
    results.forEach(function (item) {
      var status = String(item.status || "pending").toLowerCase();
      var li = makeEl("li", "module-timeline-item status-" + status);
      var label = makeEl("strong", "module-name", String(item.module || "module") + " [" + status + "]");
      li.appendChild(label);
      if (item.message) {
        li.appendChild(document.createTextNode(" — " + String(item.message)));
      }
      list.appendChild(li);
    });
    container.appendChild(list);
  }

  function initProgressPolling() {
    var root = document.getElementById("scan-progress-root");
    if (!root) return;

    var scanId = root.getAttribute("data-scan-id");
    if (!scanId) return;

    var statusEl = document.getElementById("scan-status");
    var percentEl = document.getElementById("scan-percent");
    var findingsCountEl = document.getElementById("scan-findings-count");
    var progressBar = document.getElementById("scan-progressbar");
    var timelineEl = document.getElementById("module-timeline");
    var reconnectBanner = document.getElementById("reconnect-banner");
    var stopBtn = document.getElementById("btn-stop-scan");
    var alertEl = document.getElementById("scanner-alert");

    var pollTimer = null;

    function stopPolling() {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    }

    function fetchStatus() {
      fetch("/api/scans/" + encodeURIComponent(scanId), {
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
          if (reconnectBanner) reconnectBanner.hidden = true;

          if (!res.ok) {
            showAlert(alertEl, parseError(res.data, "Could not fetch scan progress."), "error");
            return;
          }

          var data = res.data || {};
          var status = String(data.status || "queued").toLowerCase();
          var progress =
            typeof data.progress === "number"
              ? Math.max(0, Math.min(100, Math.round(data.progress)))
              : 0;
          var findingsCount =
            typeof data.findings_count === "number"
              ? data.findings_count
              : typeof data.vulnerabilities_count === "number"
              ? data.vulnerabilities_count
              : 0;

          if (statusEl) statusEl.textContent = status;
          if (percentEl) percentEl.textContent = String(progress) + "%";
          if (findingsCountEl) findingsCountEl.textContent = String(findingsCount);
          if (progressBar) {
            progressBar.value = progress;
            progressBar.setAttribute("aria-valuenow", String(progress));
          }

          renderTimeline(timelineEl, data.results || data.modules || []);

          if (TERMINAL_STATES.has(status)) {
            if (stopBtn) stopBtn.disabled = true;
            stopPolling();
          }
        })
        .catch(function () {
          if (reconnectBanner) reconnectBanner.hidden = false;
        });
    }

    if (stopBtn) {
      stopBtn.addEventListener("click", function () {
        if (stopBtn.disabled) return;
        if (!window.confirm("Stop this scan? Already-recorded results will be kept.")) {
          return;
        }
        stopBtn.disabled = true;

        fetch("/api/scans/" + encodeURIComponent(scanId) + "/cancel", {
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
              showAlert(alertEl, parseError(res.data, "Could not cancel scan."), "error");
              stopBtn.disabled = false;
              return;
            }
            fetchStatus();
          })
          .catch(function () {
            showAlert(alertEl, "Network error while cancelling scan.", "error");
            stopBtn.disabled = false;
          });
      });
    }

    fetchStatus();
    pollTimer = window.setInterval(fetchStatus, 2000);
  }

  document.addEventListener("DOMContentLoaded", function () {
    initScannerControls();
    initProgressPolling();
  });
})();
EOF
