/* BugHunter 3D Engine — Three.js (r128 UMD), lazy-loaded with WebGL fallback. */
(function () {
  "use strict";

  const NEON = 0x39ff14;
  const NEON_DIM = 0x1a7a0c;
  const SLATE = 0x1e293b;
  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const activeContexts = [];

  function hasWebGL() {
    if (!window.THREE) return false;
    try {
      const canvas = document.createElement("canvas");
      return Boolean(window.WebGLRenderingContext && (canvas.getContext("webgl") || canvas.getContext("experimental-webgl")));
    } catch (_err) {
      return false;
    }
  }

  const webglReady = hasWebGL() && !reducedMotion;

  function createRenderer(container, alpha) {
    const width = Math.max(120, container.clientWidth || 320);
    const height = Math.max(120, container.clientHeight || 260);
    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: alpha !== false,
      powerPreference: "low-power",
    });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    container.replaceChildren(renderer.domElement);
    return { renderer, width, height };
  }

  function registerLoop(container, renderer, camera, onFrame) {
    const ctx = { container, renderer, camera, onFrame, alive: true };
    activeContexts.push(ctx);
    const ro = typeof ResizeObserver !== "undefined"
      ? new ResizeObserver(() => {
          const w = Math.max(120, container.clientWidth || 320);
          const h = Math.max(120, container.clientHeight || 260);
          camera.aspect = w / h;
          camera.updateProjectionMatrix();
          renderer.setSize(w, h);
        })
      : null;
    if (ro) ro.observe(container);
    ctx.observer = ro;
    return ctx;
  }

  function latLonToVec3(lat, lon, radius) {
    const phi = ((90 - lat) * Math.PI) / 180;
    const theta = ((lon + 180) * Math.PI) / 180;
    return new THREE.Vector3(
      -radius * Math.sin(phi) * Math.cos(theta),
      radius * Math.cos(phi),
      radius * Math.sin(phi) * Math.sin(theta)
    );
  }

  function addFallback(container, label) {
    container.classList.add("cyber-fallback");
    if (!container.querySelector(".fallback-badge")) {
      const span = document.createElement("span");
      span.className = "fallback-badge mono";
      span.textContent = label;
      container.appendChild(span);
    }
  }

  /* 1. Ambient Digital Data Particles (Shell A background) */
  function initParticles(container) {
    if (!webglReady) {
      container.classList.add("particles-fallback");
      return;
    }
    const { renderer, width, height } = createRenderer(container, true);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(60, width / height, 0.1, 100);
    camera.position.z = 8;

    const count = 220;
    const positions = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      positions[i * 3] = (Math.random() - 0.5) * 20;
      positions[i * 3 + 1] = (Math.random() - 0.5) * 14;
      positions[i * 3 + 2] = (Math.random() - 0.5) * 10;
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    const mat = new THREE.PointsMaterial({
      color: NEON,
      size: 0.06,
      transparent: true,
      opacity: 0.45,
    });
    const points = new THREE.Points(geo, mat);
    scene.add(points);

    const mouse = { x: 0, y: 0 };
    window.addEventListener("mousemove", (e) => {
      mouse.x = (e.clientX / window.innerWidth - 0.5) * 0.6;
      mouse.y = (e.clientY / window.innerHeight - 0.5) * 0.4;
    }, { passive: true });

    registerLoop(container, renderer, camera, (t) => {
      points.rotation.y = t * 0.03 + mouse.x * 0.3;
      points.rotation.x = Math.sin(t * 0.05) * 0.05 + mouse.y * 0.2;
      renderer.render(scene, camera);
    });
  }

  /* 2. Hero: Interactive 3D Earth + Network Arcs + Floating Shield & Lock */
  function initEarthHero(container) {
    if (!webglReady) {
      addFallback(container, "3D Globe · WebGL fallback");
      return;
    }
    const { renderer, width, height } = createRenderer(container, true);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 100);
    camera.position.set(0, 0.4, 5.4);

    const ambient = new THREE.AmbientLight(0xffffff, 0.45);
    const keyLight = new THREE.PointLight(NEON, 1.6, 20);
    keyLight.position.set(4, 3, 5);
    scene.add(ambient, keyLight);

    const group = new THREE.Group();
    scene.add(group);

    // Core dark globe
    const core = new THREE.Mesh(
      new THREE.SphereGeometry(1.45, 36, 36),
      new THREE.MeshPhongMaterial({
        color: 0x050a0f,
        emissive: 0x06190a,
        transparent: true,
        opacity: 0.92,
      })
    );
    group.add(core);

    // Neon wireframe lat/lon shell
    const wire = new THREE.Mesh(
      new THREE.SphereGeometry(1.48, 22, 16),
      new THREE.MeshBasicMaterial({
        color: NEON,
        wireframe: true,
        transparent: true,
        opacity: 0.22,
      })
    );
    group.add(wire);

    // Outer orbital ring
    const ring = new THREE.Mesh(
      new THREE.TorusGeometry(2.05, 0.012, 8, 96),
      new THREE.MeshBasicMaterial({ color: NEON, transparent: true, opacity: 0.5 })
    );
    ring.rotation.x = Math.PI * 0.38;
    group.add(ring);

    // Network nodes & curved arcs
    const coords = [
      [37.7, -122.4], [51.5, -0.1], [28.6, 77.2],
      [35.7, 139.7], [-33.9, 151.2], [1.3, 103.8],
      [-23.5, -46.6], [52.5, 13.4], [40.7, -74.0],
    ];
    const nodeGeo = new THREE.SphereGeometry(0.045, 10, 10);
    const nodeMat = new THREE.MeshBasicMaterial({ color: NEON });
    const nodeVectors = coords.map(([lat, lon]) => {
      const v = latLonToVec3(lat, lon, 1.5);
      const dot = new THREE.Mesh(nodeGeo, nodeMat);
      dot.position.copy(v);
      group.add(dot);
      return v;
    });

    const arcPairs = [[0, 1], [1, 7], [7, 2], [2, 5], [5, 3], [5, 4], [8, 0], [8, 6], [6, 1]];
    const packetData = [];
    arcPairs.forEach(([a, b], idx) => {
      const p0 = nodeVectors[a];
      const p2 = nodeVectors[b];
      const mid = p0.clone().add(p2).multiplyScalar(0.5).normalize().multiplyScalar(2.15);
      const curve = new THREE.QuadraticBezierCurve3(p0, mid, p2);
      const lineGeo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(32));
      const line = new THREE.Line(
        lineGeo,
        new THREE.LineBasicMaterial({ color: NEON, transparent: true, opacity: 0.55 })
      );
      group.add(line);

      const pkt = new THREE.Mesh(
        new THREE.SphereGeometry(0.032, 8, 8),
        new THREE.MeshBasicMaterial({ color: 0xffffff })
      );
      group.add(pkt);
      packetData.push({ curve, mesh: pkt, offset: idx * 0.14 });
    });

    // Floating holographic shield (orbiting right side)
    const shieldGroup = new THREE.Group();
    shieldGroup.position.set(2.15, 0.85, 0.3);
    const shieldShape = new THREE.Shape();
    shieldShape.moveTo(0, 0.36);
    shieldShape.lineTo(0.28, 0.22);
    shieldShape.lineTo(0.24, -0.14);
    shieldShape.lineTo(0, -0.36);
    shieldShape.lineTo(-0.24, -0.14);
    shieldShape.lineTo(-0.28, 0.22);
    shieldShape.closePath();
    const shieldGeo = new THREE.ExtrudeGeometry(shieldShape, { depth: 0.05, bevelEnabled: false });
    const shieldMesh = new THREE.Mesh(
      shieldGeo,
      new THREE.MeshBasicMaterial({ color: NEON, wireframe: true, transparent: true, opacity: 0.8 })
    );
    shieldGroup.add(shieldMesh);
    scene.add(shieldGroup);

    // Floating holographic lock (orbiting left side)
    const lockGroup = new THREE.Group();
    lockGroup.position.set(-2.1, -0.65, 0.35);
    const lockBody = new THREE.Mesh(
      new THREE.BoxGeometry(0.36, 0.3, 0.14),
      new THREE.MeshBasicMaterial({ color: NEON, wireframe: true, transparent: true, opacity: 0.8 })
    );
    const lockShackle = new THREE.Mesh(
      new THREE.TorusGeometry(0.11, 0.025, 8, 24, Math.PI),
      new THREE.MeshBasicMaterial({ color: NEON, transparent: true, opacity: 0.9 })
    );
    lockShackle.position.y = 0.16;
    lockGroup.add(lockBody, lockShackle);
    scene.add(lockGroup);

    // Mouse parallax
    const pointer = { x: 0, y: 0 };
    container.addEventListener("mousemove", (e) => {
      const rect = container.getBoundingClientRect();
      pointer.x = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
      pointer.y = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
    }, { passive: true });

    registerLoop(container, renderer, camera, (t) => {
      group.rotation.y = t * 0.18 + pointer.x * 0.35;
      group.rotation.x = pointer.y * 0.2;
      ring.rotation.z = t * 0.25;
      shieldGroup.position.y = 0.85 + Math.sin(t * 1.4) * 0.12;
      shieldGroup.rotation.y = t * 0.7;
      lockGroup.position.y = -0.65 + Math.cos(t * 1.2) * 0.12;
      lockGroup.rotation.y = -t * 0.6;
      packetData.forEach((p) => {
        const u = (t * 0.28 + p.offset) % 1;
        p.mesh.position.copy(p.curve.getPoint(u));
      });
      renderer.render(scene, camera);
    });
  }

  /* 3. Animated 3D Scanning Radar */
  function initRadar(container) {
    if (!webglReady) {
      addFallback(container, "Threat Radar · active");
      return;
    }
    const { renderer, width, height } = createRenderer(container, true);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 50);
    camera.position.set(0, 3.3, 3.1);
    camera.lookAt(0, 0, 0);

    const group = new THREE.Group();
    scene.add(group);

    [0.6, 1.15, 1.7].forEach((r) => {
      const ring = new THREE.Mesh(
        new THREE.RingGeometry(r - 0.02, r, 64),
        new THREE.MeshBasicMaterial({
          color: NEON,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.45,
        })
      );
      ring.rotation.x = -Math.PI / 2;
      group.add(ring);
    });

    // Crosshairs
    const lineMat = new THREE.LineBasicMaterial({ color: NEON_DIM, transparent: true, opacity: 0.6 });
    const axis1 = new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(-1.75, 0, 0), new THREE.Vector3(1.75, 0, 0),
    ]);
    const axis2 = new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(0, 0, -1.75), new THREE.Vector3(0, 0, 1.75),
    ]);
    group.add(new THREE.Line(axis1, lineMat), new THREE.Line(axis2, lineMat));

    // Rotating sweep wedge
    const sweepGeo = new THREE.CircleGeometry(1.7, 24, 0, Math.PI / 5);
    const sweep = new THREE.Mesh(
      sweepGeo,
      new THREE.MeshBasicMaterial({
        color: NEON,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.38,
      })
    );
    sweep.rotation.x = -Math.PI / 2;
    sweep.position.y = 0.02;
    group.add(sweep);

    // Pulsing blips (visual radar ambiance)
    const blips = [];
    for (let i = 0; i < 4; i++) {
      const angle = i * 1.65 + 0.4;
      const dist = 0.55 + (i % 3) * 0.4;
      const blip = new THREE.Mesh(
        new THREE.SphereGeometry(0.06, 8, 8),
        new THREE.MeshBasicMaterial({ color: NEON, transparent: true, opacity: 0.85 })
      );
      blip.position.set(Math.cos(angle) * dist, 0.05, Math.sin(angle) * dist);
      group.add(blip);
      blips.push(blip);
    }

    let speed = 1.6;
    const statusNode = document.getElementById("scan-status");
    if (statusNode && typeof MutationObserver !== "undefined") {
      const updateSpeed = () => {
        const st = (statusNode.textContent || "").trim().toLowerCase();
        speed = st === "running" || st === "validating" || st === "queued" ? 2.8 : 0.6;
      };
      updateSpeed();
      new MutationObserver(updateSpeed).observe(statusNode, { childList: true, characterData: true, subtree: true });
    }

    registerLoop(container, renderer, camera, (t) => {
      sweep.rotation.z = -t * speed;
      blips.forEach((b, i) => {
        b.scale.setScalar(0.8 + Math.sin(t * 3 + i) * 0.35);
      });
      renderer.render(scene, camera);
    });
  }

  /* 4. 3D Network Topology Visualization */
  function initTopology(container) {
    if (!webglReady) {
      addFallback(container, "Network Topology · WebGL fallback");
      return;
    }
    const { renderer, width, height } = createRenderer(container, true);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 50);
    camera.position.set(0, 0.8, 5.2);

    const group = new THREE.Group();
    scene.add(group);

    const hub = new THREE.Mesh(
      new THREE.OctahedronGeometry(0.38, 0),
      new THREE.MeshBasicMaterial({ color: NEON, wireframe: true })
    );
    group.add(hub);

    const nodePositions = [
      new THREE.Vector3(-1.8, 0.7, 0.4),
      new THREE.Vector3(1.8, 0.6, -0.3),
      new THREE.Vector3(-1.5, -0.8, -0.5),
      new THREE.Vector3(1.6, -0.85, 0.4),
      new THREE.Vector3(0, 1.35, -0.6),
      new THREE.Vector3(0, -1.35, 0.6),
    ];
    const lineMat = new THREE.LineBasicMaterial({ color: NEON, transparent: true, opacity: 0.45 });
    const nodeMat = new THREE.MeshBasicMaterial({ color: NEON });
    const satellites = nodePositions.map((pos) => {
      const m = new THREE.Mesh(new THREE.BoxGeometry(0.24, 0.24, 0.24), nodeMat);
      m.position.copy(pos);
      group.add(m);
      const geo = new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(0, 0, 0), pos]);
      group.add(new THREE.Line(geo, lineMat));
      return m;
    });

    registerLoop(container, renderer, camera, (t) => {
      group.rotation.y = t * 0.22;
      hub.rotation.x = t * 0.5;
      satellites.forEach((s, i) => {
        s.rotation.x = t * 0.7 + i;
        s.rotation.y = t * 0.5;
      });
      renderer.render(scene, camera);
    });
  }

  /* 5. 3D Server Infrastructure Rack */
  function initServerRack(container) {
    if (!webglReady) {
      addFallback(container, "3D Server Infrastructure");
      return;
    }
    const { renderer, width, height } = createRenderer(container, true);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 50);
    camera.position.set(2.4, 1.4, 3.8);
    camera.lookAt(0, 0.1, 0);

    const group = new THREE.Group();
    scene.add(group);

    const leds = [];
    for (let i = 0; i < 5; i++) {
      const y = -0.85 + i * 0.44;
      const blade = new THREE.Mesh(
        new THREE.BoxGeometry(1.7, 0.3, 1.1),
        new THREE.MeshBasicMaterial({ color: SLATE, wireframe: true })
      );
      blade.position.y = y;
      group.add(blade);

      for (let j = 0; j < 3; j++) {
        const led = new THREE.Mesh(
          new THREE.BoxGeometry(0.08, 0.08, 0.04),
          new THREE.MeshBasicMaterial({ color: NEON })
        );
        led.position.set(-0.6 + j * 0.18, y, 0.57);
        group.add(led);
        leds.push(led);
      }
    }

    registerLoop(container, renderer, camera, (t) => {
      group.rotation.y = Math.sin(t * 0.35) * 0.35;
      leds.forEach((led, idx) => {
        led.visible = Math.sin(t * 4.2 + idx * 1.1) > -0.25;
      });
      renderer.render(scene, camera);
    });
  }

  /* Global Animation Loop (pauses when tab hidden) */
  let rafId = null;
  function tick(ms) {
    if (document.hidden) {
      rafId = null;
      return;
    }
    const t = ms * 0.001;
    for (let i = 0; i < activeContexts.length; i++) {
      const ctx = activeContexts[i];
      if (ctx.alive) ctx.onFrame(t);
    }
    rafId = window.requestAnimationFrame(tick);
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && activeContexts.length > 0 && rafId === null) {
      rafId = window.requestAnimationFrame(tick);
    }
  });

  /* Typing animation helper */
  function initTyping() {
    document.querySelectorAll("[data-typing]").forEach((el) => {
      const fullText = el.getAttribute("data-typing") || el.textContent || "";
      if (reducedMotion) {
        el.textContent = fullText;
        return;
      }
      el.textContent = "";
      let idx = 0;
      const timer = window.setInterval(() => {
        el.textContent += fullText[idx] || "";
        idx++;
        if (idx >= fullText.length) window.clearInterval(timer);
      }, 28);
    });
  }

  /* Mouse-following subtle glow on glass cards */
  function initCardGlow() {
    if (reducedMotion) return;
    document.addEventListener("mousemove", (e) => {
      document.querySelectorAll(".glass-hover").forEach((card) => {
        const rect = card.getBoundingClientRect();
        card.style.setProperty("--mx", `${e.clientX - rect.left}px`);
        card.style.setProperty("--my", `${e.clientY - rect.top}px`);
      });
    }, { passive: true });
  }

  /* Scroll reveal */
  function initScrollReveal() {
    const items = document.querySelectorAll(".reveal");
    if (!items.length || reducedMotion || typeof IntersectionObserver === "undefined") {
      items.forEach((el) => el.classList.add("is-visible"));
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            io.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12 }
    );
    items.forEach((el) => io.observe(el));
  }

  /* Lazy-initialize all 3D mounts */
  function boot() {
    const bgParticles = document.getElementById("cyber-bg-particles");
    if (bgParticles) initParticles(bgParticles);

    const mountMap = {
      earth: initEarthHero,
      radar: initRadar,
      topology: initTopology,
      server: initServerRack,
    };
    document.querySelectorAll("[data-cyber-scene]").forEach((el) => {
      const kind = el.getAttribute("data-cyber-scene");
      const fn = mountMap[kind];
      if (fn) fn(el);
    });

    initTyping();
    initCardGlow();
    initScrollReveal();

    if (activeContexts.length > 0 && rafId === null) {
      rafId = window.requestAnimationFrame(tick);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();

