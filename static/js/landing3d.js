/* BugHunter Holographic Landing Page — Three.js 3D models & animations. */
(function () {
  "use strict";

  const CYAN = 0x00d4ff;
  const BLUE = 0x2589ff;
  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const loops = [];

  function canUseWebGL() {
    if (!window.THREE || reducedMotion) return false;
    try {
      const c = document.createElement("canvas");
      return Boolean(window.WebGLRenderingContext && (c.getContext("webgl") || c.getContext("experimental-webgl")));
    } catch (_err) {
      return false;
    }
  }

  const webglOK = canUseWebGL();

  function mountRenderer(container) {
    const w = Math.max(120, container.clientWidth || 400);
    const h = Math.max(120, container.clientHeight || 300);
    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(w, h);
    container.replaceChildren(renderer.domElement);
    return { renderer, w, h };
  }

  function addLoop(container, renderer, camera, draw) {
    const entry = { draw };
    loops.push(entry);
    if (typeof ResizeObserver !== "undefined") {
      new ResizeObserver(() => {
        const w = Math.max(120, container.clientWidth || 400);
        const h = Math.max(120, container.clientHeight || 300);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h);
      }).observe(container);
    }
  }

  /* 1. Ambient holographic particles */
  function initBgParticles() {
    const el = document.getElementById("landing-bg-canvas");
    if (!el || !webglOK) return;
    const { renderer, w, h } = mountRenderer(el);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(60, w / h, 0.1, 100);
    camera.position.z = 9;

    const count = 190;
    const pos = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      pos[i * 3] = (Math.random() - 0.5) * 22;
      pos[i * 3 + 1] = (Math.random() - 0.5) * 14;
      pos[i * 3 + 2] = (Math.random() - 0.5) * 10;
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute("position", new THREE.BufferAttribute(pos, 3));
    const mat = new THREE.PointsMaterial({ color: CYAN, size: 0.055, transparent: true, opacity: 0.48 });
    const pts = new THREE.Points(geo, mat);
    scene.add(pts);

    addLoop(el, renderer, camera, (t) => {
      pts.rotation.y = t * 0.025;
      pts.position.y = Math.sin(t * 0.25) * 0.18;
      renderer.render(scene, camera);
    });
  }

  /* 2. Hero: Isometric 3D Motherboard Circuit + Glowing Core Cube + Data Streams */
  function initHeroCircuit() {
    const el = document.getElementById("hero-3d-stage");
    if (!el) return;
    if (!webglOK) {
      el.classList.add("is-fallback");
      return;
    }
    const { renderer, w, h } = mountRenderer(el);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, w / h, 0.1, 80);
    camera.position.set(0, 3.8, 6.2);
    camera.lookAt(0, 0.15, 0);

    const world = new THREE.Group();
    scene.add(world);

    // Subtle isometric grid base
    const grid = new THREE.GridHelper(10, 14, CYAN, 0x0b3358);
    grid.position.y = -0.6;
    world.add(grid);

    // Central stacked glowing processor cube (Scope Gate core)
    const coreMat = new THREE.MeshBasicMaterial({ color: CYAN, wireframe: true, transparent: true, opacity: 0.85 });
    const coreOuter = new THREE.Mesh(new THREE.BoxGeometry(1.35, 0.55, 1.35), coreMat);
    coreOuter.position.y = 0.05;
    const coreInner = new THREE.Mesh(
      new THREE.BoxGeometry(0.85, 0.28, 0.85),
      new THREE.MeshBasicMaterial({ color: BLUE, transparent: true, opacity: 0.55 })
    );
    coreInner.position.y = 0.05;
    const coreRing = new THREE.Mesh(
      new THREE.TorusGeometry(1.45, 0.018, 8, 64),
      new THREE.MeshBasicMaterial({ color: CYAN, transparent: true, opacity: 0.72 })
    );
    coreRing.rotation.x = Math.PI / 2;
    coreRing.position.y = -0.25;
    world.add(coreOuter, coreInner, coreRing);

    // Circuit arms + travelling glowing data packets
    const arms = [
      [new THREE.Vector3(0.68, -0.5, 0), new THREE.Vector3(2.8, -0.5, 0), new THREE.Vector3(3.4, -0.5, -1.1)],
      [new THREE.Vector3(-0.68, -0.5, 0), new THREE.Vector3(-2.6, -0.5, 0), new THREE.Vector3(-3.3, -0.5, 1.0)],
      [new THREE.Vector3(0, -0.5, 0.68), new THREE.Vector3(0, -0.5, 2.3), new THREE.Vector3(1.5, -0.5, 3.0)],
      [new THREE.Vector3(0, -0.5, -0.68), new THREE.Vector3(0, -0.5, -2.4), new THREE.Vector3(-1.4, -0.5, -3.1)],
      [new THREE.Vector3(0.68, -0.5, 0.45), new THREE.Vector3(2.1, -0.5, 1.9), new THREE.Vector3(3.1, -0.5, 2.2)],
      [new THREE.Vector3(-0.68, -0.5, -0.45), new THREE.Vector3(-2.1, -0.5, -1.9), new THREE.Vector3(-3.0, -0.5, -2.1)],
    ];
    const lineMat = new THREE.LineBasicMaterial({ color: CYAN, transparent: true, opacity: 0.65 });
    const packets = [];

    arms.forEach((pts, idx) => {
      const curve = new THREE.CatmullRomCurve3(pts);
      const geo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(36));
      world.add(new THREE.Line(geo, lineMat));

      const pkt = new THREE.Mesh(
        new THREE.SphereGeometry(0.065, 10, 10),
        new THREE.MeshBasicMaterial({ color: 0xffffff })
      );
      world.add(pkt);
      packets.push({ curve, pkt, offset: idx * 0.19 });

      // Small tower node at endpoint
      const tip = pts[pts.length - 1];
      const pillar = new THREE.Mesh(
        new THREE.BoxGeometry(0.28, 0.52, 0.28),
        new THREE.MeshBasicMaterial({ color: BLUE, wireframe: true, transparent: true, opacity: 0.85 })
      );
      pillar.position.set(tip.x, -0.34, tip.z);
      world.add(pillar);
    });

    // Subtle mouse parallax
    const pointer = { x: 0, y: 0 };
    el.addEventListener("mousemove", (e) => {
      const rect = el.getBoundingClientRect();
      pointer.x = ((e.clientX - rect.left) / rect.width - 0.5) * 0.55;
      pointer.y = ((e.clientY - rect.top) / rect.height - 0.5) * 0.22;
    }, { passive: true });

    addLoop(el, renderer, camera, (t) => {
      world.rotation.y = t * 0.18 + pointer.x;
      world.rotation.x = pointer.y;
      coreOuter.position.y = 0.08 + Math.sin(t * 1.6) * 0.12;
      coreInner.position.y = coreOuter.position.y;
      coreOuter.rotation.y = -t * 0.45;
      coreRing.rotation.z = t * 0.4;
      packets.forEach((p) => {
        const u = (t * 0.34 + p.offset) % 1;
        p.pkt.position.copy(p.curve.getPoint(u));
      });
      renderer.render(scene, camera);
    });
  }

  /* 3. Frame 00:08 — Audit Complete Orbiting Hologram & Floating Report Stack */
  function initAuditHologram() {
    const el = document.getElementById("audit-3d-stage");
    if (!el || !webglOK) return;
    const { renderer, w, h } = mountRenderer(el);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, w / h, 0.1, 60);
    camera.position.set(0, 1.4, 5.2);
    camera.lookAt(0, 0, 0);

    const group = new THREE.Group();
    scene.add(group);

    // Floating tilted translucent report sheets
    const sheets = [];
    for (let i = 0; i < 3; i++) {
      const sheet = new THREE.Mesh(
        new THREE.BoxGeometry(2.6, 0.04, 1.65),
        new THREE.MeshBasicMaterial({
          color: i === 2 ? CYAN : BLUE,
          transparent: true,
          opacity: 0.18 + i * 0.09,
        })
      );
      const border = new THREE.LineSegments(
        new THREE.EdgesGeometry(new THREE.BoxGeometry(2.6, 0.04, 1.65)),
        new THREE.LineBasicMaterial({ color: CYAN, transparent: true, opacity: 0.72 })
      );
      sheet.add(border);
      sheet.position.y = -0.85 + i * 0.24;
      sheet.rotation.x = 0.08;
      group.add(sheet);
      sheets.push(sheet);
    }

    // Orbiting hologram rings
    const ring1 = new THREE.Mesh(
      new THREE.TorusGeometry(1.9, 0.015, 8, 80),
      new THREE.MeshBasicMaterial({ color: CYAN, transparent: true, opacity: 0.68 })
    );
    ring1.rotation.x = Math.PI * 0.44;
    const ring2 = new THREE.Mesh(
      new THREE.TorusGeometry(1.5, 0.012, 8, 72),
      new THREE.MeshBasicMaterial({ color: BLUE, transparent: true, opacity: 0.52 })
    );
    ring2.rotation.x = -Math.PI * 0.36;
    group.add(ring1, ring2);

    // Sparkle orbit particles
    const count = 90;
    const pos = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const ang = Math.random() * Math.PI * 2;
      const rad = 1.35 + Math.random() * 0.9;
      pos[i * 3] = Math.cos(ang) * rad;
      pos[i * 3 + 1] = (Math.random() - 0.35) * 1.4;
      pos[i * 3 + 2] = Math.sin(ang) * rad;
    }
    const pGeo = new THREE.BufferGeometry();
    pGeo.setAttribute("position", new THREE.BufferAttribute(pos, 3));
    const orbitPts = new THREE.Points(
      pGeo,
      new THREE.PointsMaterial({ color: CYAN, size: 0.05, transparent: true, opacity: 0.85 })
    );
    group.add(orbitPts);

    addLoop(el, renderer, camera, (t) => {
      group.rotation.y = Math.sin(t * 0.35) * 0.35;
      ring1.rotation.z = t * 0.42;
      ring2.rotation.z = -t * 0.32;
      orbitPts.rotation.y = t * 0.25;
      sheets.forEach((s, i) => {
        s.position.y = -0.85 + i * 0.24 + Math.sin(t * 1.2 + i * 0.6) * 0.05;
      });
      renderer.render(scene, camera);
    });
  }

  /* Animation loop (auto-pauses when tab is hidden) */
  let rafId = null;
  function tick(ms) {
    if (document.hidden) {
      rafId = null;
      return;
    }
    const t = ms * 0.001;
    loops.forEach((l) => l.draw(t));
    rafId = window.requestAnimationFrame(tick);
  }
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && loops.length && rafId === null) {
      rafId = window.requestAnimationFrame(tick);
    }
  });

  /* Interactive Scope Gate Passive / Active toggle */
  function initScopeGateToggle() {
    const pills = document.querySelectorAll(".scope-pill");
    const rail = document.getElementById("scope-rail-fill");
    const step4 = document.getElementById("scope-step-4");
    const note = document.getElementById("scope-mode-note");
    if (!pills.length || !rail || !step4 || !note) return;

    pills.forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.getAttribute("data-scope-mode");
        pills.forEach((p) => p.classList.toggle("is-active", p === btn));
        if (mode === "passive") {
          rail.classList.add("is-passive");
          step4.classList.remove("is-active");
          step4.classList.add("is-paused");
          note.textContent = "Passive mode: DNS, TLS, headers, cookies, and passive indicators only — active checks stay blocked.";
        } else {
          rail.classList.remove("is-passive");
          step4.classList.remove("is-paused");
          step4.classList.add("is-active");
          note.textContent = "Active mode: runs ONLY when scope matches, policy is accepted, and automation is explicitly permitted.";
        }
      });
    });
  }

  /* Subtle 3D tilt on How It Works cards */
  function initCardTilt() {
    if (reducedMotion) return;
    document.querySelectorAll(".how-card").forEach((card) => {
      card.addEventListener("mousemove", (e) => {
        const rect = card.getBoundingClientRect();
        const x = (e.clientX - rect.left) / rect.width - 0.5;
        const y = (e.clientY - rect.top) / rect.height - 0.5;
        card.style.transform = `perspective(700px) rotateX(${(-y * 7).toFixed(2)}deg) rotateY(${(x * 7).toFixed(2)}deg) translateY(-4px)`;
      });
      card.addEventListener("mouseleave", () => {
        card.style.transform = "";
      });
    });
  }

  /* Scroll reveal */
  function initReveal() {
    const items = document.querySelectorAll(".vl-reveal");
    if (!items.length || reducedMotion || typeof IntersectionObserver === "undefined") {
      items.forEach((el) => el.classList.add("is-visible"));
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((e) => {
          if (e.isIntersecting) {
            e.target.classList.add("is-visible");
            io.unobserve(e.target);
          }
        });
      },
      { threshold: 0.12 }
    );
    items.forEach((el) => io.observe(el));
  }

  function boot() {
    initBgParticles();
    initHeroCircuit();
    initAuditHologram();
    initScopeGateToggle();
    initCardTilt();
    initReveal();
    if (loops.length && rafId === null) {
      rafId = window.requestAnimationFrame(tick);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
