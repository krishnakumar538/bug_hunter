/* BugHunter — Shell A logout, live pill, animated counts, and interactive SVG charts. */
(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  const signOutBtn = document.getElementById("btn-sign-out");
  const scanPill = document.getElementById("live-scan-pill");
  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  if (signOutBtn) {
    signOutBtn.addEventListener("click", async () => {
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
  }

  const root = document.getElementById("dashboard-root");

  function animateCount(el, target) {
    if (!el) return;
    const goal = Math.max(0, Number(target) || 0);
    if (reducedMotion || goal === 0) {
      el.textContent = String(goal);
      return;
    }
    const start = performance.now();
    const duration = 550;
    function step(now) {
      const p = Math.min(1, (now - start) / duration);
      el.textContent = String(Math.round(goal * p));
      if (p < 1) window.requestAnimationFrame(step);
    }
    window.requestAnimationFrame(step);
  }

  function updatePill(activeScan) {
    if (!scanPill) return;
    if (!activeScan) {
      scanPill.classList.add("is-hidden");
      return;
    }
    scanPill.href = `/scans/${encodeURIComponent(activeScan.id)}`;
    scanPill.textContent = `Scan running ${activeScan.progress || 0}%`;
    scanPill.classList.remove("is-hidden");
  }

  function renderDonut(counts, total) {
    const box = document.getElementById("donut-chart-box");
    if (!box) return;
    box.replaceChildren();

    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 120 120");
    svg.setAttribute("class", "donut-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", `Total vulnerabilities: ${total}`);

    const colors = {
      Critical: "#FF3B6B",
      High: "#FF8C32",
      Medium: "#FFD43B",
      Low: "#38BDF8",
      Informational: "#94A3B8",
    };
    const r = 46;
    const circ = 2 * Math.PI * r;

    const bgCircle = document.createElementNS(svgNS, "circle");
    bgCircle.setAttribute("cx", "60");
    bgCircle.setAttribute("cy", "60");
    bgCircle.setAttribute("r", String(r));
    bgCircle.setAttribute("fill", "none");
    bgCircle.setAttribute("stroke", "rgba(148,163,184,0.18)");
    bgCircle.setAttribute("stroke-width", "14");
    svg.appendChild(bgCircle);

    if (total > 0) {
      let offset = 0;
      ["Critical", "High", "Medium", "Low", "Informational"].forEach((sev) => {
        const val = counts[sev] || 0;
        if (val <= 0) return;
        const dash = (val / total) * circ;
        const seg = document.createElementNS(svgNS, "circle");
        seg.setAttribute("cx", "60");
        seg.setAttribute("cy", "60");
        seg.setAttribute("r", String(r));
        seg.setAttribute("fill", "none");
        seg.setAttribute("stroke", colors[sev]);
        seg.setAttribute("stroke-width", "14");
        seg.setAttribute("stroke-dasharray", `${dash} ${circ}`);
        seg.setAttribute("stroke-dashoffset", String(-offset));
        seg.setAttribute("transform", "rotate(-90 60 60)");
        const title = document.createElementNS(svgNS, "title");
        title.textContent = `${sev}: ${val}`;
        seg.appendChild(title);
        svg.appendChild(seg);
        offset += dash;
      });
    }

    const label = document.createElementNS(svgNS, "text");
    label.setAttribute("x", "60");
    label.setAttribute("y", "65");
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("fill", "#ECFDF3");
    label.setAttribute("font-size", "22");
    label.setAttribute("font-weight", "700");
    label.textContent = String(total);
    svg.appendChild(label);

    box.appendChild(svg);
  }

  function renderTrend(series) {
    const trendBox = document.getElementById("trend-container");
    if (!trendBox) return;
    trendBox.replaceChildren();
    if (!series || series.length === 0) {
      const p = document.createElement("p");
      p.className = "text-secondary";
      p.textContent = "No findings recorded in the last 14 days.";
      trendBox.appendChild(p);
      return;
    }

    const svgNS = "http://www.w3.org/2000/svg";
    const width = 420;
    const height = 140;
    const pad = 20;
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.setAttribute("class", "trend-svg");

    const maxVal = Math.max(1, ...series.map((d) => d.count));
    const barW = Math.max(12, Math.floor((width - pad * 2) / Math.max(series.length, 1)) - 8);

    series.forEach((pt, idx) => {
      const barH = Math.max(4, Math.round((pt.count / maxVal) * (height - pad * 2)));
      const x = pad + idx * (barW + 8);
      const y = height - pad - barH;
      const rect = document.createElementNS(svgNS, "rect");
      rect.setAttribute("x", String(x));
      rect.setAttribute("y", String(y));
      rect.setAttribute("width", String(barW));
      rect.setAttribute("height", String(barH));
      rect.setAttribute("rx", "4");
      rect.setAttribute("fill", "#39FF14");
      rect.setAttribute("opacity", "0.82");
      const title = document.createElementNS(svgNS, "title");
      title.textContent = `${pt.date}: ${pt.count} finding(s)`;
      rect.appendChild(title);
      svg.appendChild(rect);
    });
    trendBox.appendChild(svg);

    const ul = document.createElement("ul");
    ul.className = "simple-list text-muted";
    series.slice(-5).forEach((pt) => {
      const li = document.createElement("li");
      li.textContent = `${pt.date}: ${pt.count} finding(s)`;
      ul.appendChild(li);
    });
    trendBox.appendChild(ul);
  }

  async function loadDashboard() {
    if (!root) return;
    try {
      const resp = await fetch("/api/dashboard", { credentials: "same-origin" });
      if (!resp.ok) return;
      const data = await resp.json();

      animateCount(document.getElementById("metric-total-scans"), data.total_scans || 0);
      animateCount(document.getElementById("metric-completed-scans"), data.completed_scans || 0);
      animateCount(document.getElementById("metric-total-vulns"), data.total_vulnerabilities || 0);
      const crit = (data.severity_counts && data.severity_counts.Critical) || 0;
      animateCount(document.getElementById("metric-critical"), crit);
      const critCard = document.getElementById("metric-critical-card");
      if (critCard) critCard.classList.toggle("has-critical", crit > 0);

      updatePill(data.active_scan);
      renderDonut(data.severity_counts || {}, data.total_vulnerabilities || 0);
      renderTrend(data.findings_over_time || []);

      const sevList = document.getElementById("severity-bars");
      if (sevList) {
        sevList.replaceChildren();
        const total = Math.max(1, data.total_vulnerabilities || 0);
        ["Critical", "High", "Medium", "Low", "Informational"].forEach((sev) => {
          const count = (data.severity_counts && data.severity_counts[sev]) || 0;
          const li = document.createElement("li");
          const link = document.createElement("a");
          link.href = `/vulnerabilities?severity=${encodeURIComponent(sev)}`;
          link.textContent = `${sev}: ${count} (${Math.round((count / total) * 100)}%)`;
          li.appendChild(link);
          sevList.appendChild(li);
        });
      }

      const recentEl = document.getElementById("recent-scans-list");
      if (recentEl) {
        recentEl.replaceChildren();
        const scans = data.recent_scans || [];
        if (scans.length === 0) {
          const li = document.createElement("li");
          li.className = "text-secondary";
          li.textContent = "No scans yet. Verify a target to start your first bug hunt.";
          recentEl.appendChild(li);
        } else {
          scans.forEach((s) => {
            const li = document.createElement("li");
            const a = document.createElement("a");
            a.className = "mono";
            a.href = `/scans/${encodeURIComponent(s.id)}`;
            a.textContent = `#${s.id} ${s.target_url}`;
            li.appendChild(a);
            const span = document.createElement("span");
            span.className = "text-secondary";
            span.textContent = ` — ${s.status} (${s.progress}%)`;
            li.appendChild(span);
            recentEl.appendChild(li);
          });
        }
      }

      const actEl = document.getElementById("latest-activity-list");
      if (actEl) {
        actEl.replaceChildren();
        const items = data.latest_activity || [];
        if (items.length === 0) {
          const li = document.createElement("li");
          li.className = "text-secondary";
          li.textContent = "No recent activity.";
          actEl.appendChild(li);
        } else {
          items.forEach((ev) => {
            const li = document.createElement("li");
            li.textContent = `${ev.action} — ${ev.created_at}`;
            actEl.appendChild(li);
          });
        }
      }
    } catch (_err) {
      // Keep UI intact on transient failure.
    }
  }

  if (root) loadDashboard();
})();
