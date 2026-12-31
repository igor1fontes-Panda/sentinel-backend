import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";

let scene, camera, renderer, controls, globe, group;
let attackers = [], quakes = [], breaches = [], ransoms = [], spikes = [], events = [], tors = [], disasters = [], attacks = [];
let filters = { attackers: true, quakes: true, breaches: true, ransom: true, events: true, tors: true, disasters: true, arcs: true, minMag: 0 };
let selected = null;
let onInspect = null;
let autoRotate = false;
let satellites = [];
let satMeshes = [];
let showSats = true;
let satUpdateTimer = 0;
let resizeHandler = null;
let mapGroup = null, bordersMesh = null, labelGroup = null, textureLoader = null;
let countryFeatures = null, countryIndex = [], textures = {};
let basemapMode = "blue", showBorders = true, showLabels = true;
const BASEMAPS = { blue: "earth-blue-marble.jpg", day: "earth-day.jpg", night: "earth-night.jpg", dark: "earth-dark.jpg", topology: "earth-topology.png" };
let spaceGroup = null, planetGroup = null, orbitGroup = null, starPoints = null;
let planetObjs = new Map();
let showSpace = true, lastSpaceUpdate = 0, spaceStars = 0, spaceStarSource = "";

export function initGlobe(container, inspectCb) {
  if (renderer || running) disposeGlobe();
  onInspect = inspectCb;
  container.innerHTML = "";
  // WebGL fallback
  const testCanvas = document.createElement("canvas");
  const gl = testCanvas.getContext("webgl") || testCanvas.getContext("experimental-webgl");
  if (!gl) {
    container.innerHTML = `<div style="display:flex;align-items:center;justify-content:center;height:100%;color:var(--text-dim);font-size:13px;text-align:center;padding:20px">WebGL is not available in this browser. The 3D globe cannot render. Use a WebGL-capable browser (Chrome, Firefox, Edge, Safari) to view the globe.</div>`;
    return;
  }
  const w = container.clientWidth || 800;
  const h = container.clientHeight || 500;
  scene = new THREE.Scene();
  camera = new THREE.PerspectiveCamera(45, w / h, 0.1, 300);
  camera.position.set(0, 0, 3.2);
  renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
  renderer.setSize(w, h);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  container.appendChild(renderer.domElement);
  controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = true;
  controls.autoRotate = false;
  controls.dampingFactor = 0.08;
  controls.minDistance = 1.6;
  controls.maxDistance = 45;
  // lights
  scene.add(new THREE.AmbientLight(0x404040, 1.2));
  const dir = new THREE.DirectionalLight(0x00ff9d, 1.4);
  dir.position.set(5, 3, 5);
  scene.add(dir);
  // earth
  const geo = new THREE.SphereGeometry(1, 64, 64);
  const mat = new THREE.MeshPhongMaterial({ color: 0x0a1a22, emissive: 0x001a12, shininess: 12 });
  globe = new THREE.Mesh(geo, mat);
  scene.add(globe);
  mapGroup = new THREE.Group();
  scene.add(mapGroup);
  setupMapLayers();
  // grid lines
  const grid = new THREE.WireframeGeometry(new THREE.SphereGeometry(1.001, 24, 24));
  scene.add(new THREE.LineSegments(grid, new THREE.LineBasicMaterial({ color: 0x00ff9d, opacity: 0.08, transparent: true })));
  group = new THREE.Group();
  scene.add(group);
  spaceGroup = new THREE.Group();
  spaceGroup.visible = showSpace;
  scene.add(spaceGroup);
  setupSpace();
  // raycaster
  const rc = new THREE.Raycaster();
  const mouse = new THREE.Vector2();
  renderer.domElement.addEventListener("click", (e) => {
    const rect = renderer.domElement.getBoundingClientRect();
    mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    rc.setFromCamera(mouse, camera);
    const hits = group ? rc.intersectObjects(group.children, true) : [];
    if (hits.length) {
      const obj = hits[0].object;
      const data = obj.userData;
      if (data && onInspect) onInspect(data);
      return;
    }
    if (globe) {
      const gh = rc.intersectObject(globe, false);
      if (gh.length) {
        const p = gh[0].point.clone().normalize();
        const lat = 90 - Math.acos(Math.max(-1, Math.min(1, p.y))) * 180 / Math.PI;
        let lon = Math.atan2(p.z, -p.x) * 180 / Math.PI - 180;
        while (lon < -180) lon += 360;
        while (lon > 180) lon -= 360;
        const c = countryAt(lat, lon);
        if (c && onInspect) onInspect(countryPayload(c, lat, lon));
      }
    }
  });
  const onResize = () => {
    if (!camera || !renderer) return;
    const w2 = container.clientWidth, h2 = container.clientHeight;
    if (!w2 || !h2) return;
    camera.aspect = w2 / h2;
    camera.updateProjectionMatrix();
    renderer.setSize(w2, h2);
  };
  if (resizeHandler) window.removeEventListener("resize", resizeHandler);
  resizeHandler = onResize;
  window.addEventListener("resize", onResize);
  running = true;
  animate();
}

let lastSatUpdate = 0;
let lastFrame = 0;
let rafId = 0;
let running = false;
function animate() {
  if (!running || !globe || !renderer || !scene || !camera) return;
  rafId = requestAnimationFrame(animate);
  if (autoRotate) globe.rotation.y += 0.002;
  const now = performance.now();
  const dt = lastFrame ? Math.min(0.05, (now - lastFrame) / 1000) : 0;
  lastFrame = now;
  // move attack pulses along their arcs
  if (filters.arcs && attacks.length) {
    for (const a of attacks) {
      a.t += dt * a.speed;
      if (a.t > 1) a.t -= 1;
      a.pulse.position.copy(a.curve.getPoint(a.t));
    }
  }
  // satellite positions every 2s
  if (now - lastSatUpdate > 2000) { lastSatUpdate = now; updateSatellitePositions(); }
  // Moon and planet positions every 30s (real positions from orbital elements)
  if (showSpace && now - lastSpaceUpdate > 30000) { lastSpaceUpdate = now; updateSpacePositions(new Date()); }
  if (showSpace) updateSpaceScale();
  controls.update();
  renderer.render(scene, camera);
}

export function disposeGlobe() {
  running = false;
  if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
  if (resizeHandler) { window.removeEventListener("resize", resizeHandler); resizeHandler = null; }
  if (controls) { try { controls.dispose(); } catch (e) {} }
  if (scene) {
    scene.traverse((o) => {
      if (o.geometry) { try { o.geometry.dispose(); } catch (e) {} }
      if (o.material) { if (Array.isArray(o.material)) o.material.forEach((mm) => { try { mm.dispose(); } catch (e) {} }); else { try { o.material.dispose(); } catch (e) {} } }
    });
  }
  if (renderer) {
    try { renderer.dispose(); } catch (e) {}
    const el = renderer.domElement;
    if (el && el.parentNode) el.parentNode.removeChild(el);
  }
  Object.values(textures).forEach((t) => { try { t.dispose(); } catch (e) {} });
  textures = {}; textureLoader = null;
  scene = camera = renderer = controls = globe = group = null;
  mapGroup = null; bordersMesh = null; labelGroup = null;
  spaceGroup = null; planetGroup = null; orbitGroup = null; starPoints = null; planetObjs = new Map(); spaceStars = 0; spaceStarSource = ""; lastSpaceUpdate = 0;
  attackers = []; quakes = []; breaches = []; ransoms = []; spikes = []; events = []; tors = []; disasters = []; attacks = []; satellites = []; satMeshes = [];
  lastFrame = 0;
  onInspect = null;
}

function latLonToVec3(lat, lon, r = 1.01) {
  const phi = (90 - lat) * Math.PI / 180;
  const theta = (lon + 180) * Math.PI / 180;
  return new THREE.Vector3(
    -r * Math.sin(phi) * Math.cos(theta),
    r * Math.cos(phi),
    r * Math.sin(phi) * Math.sin(theta)
  );
}

function dropMesh(m) {
  if (!m) return;
  if (m.parent) m.parent.remove(m);
  if (m.geometry) { try { m.geometry.dispose(); } catch (e) {} }
  if (m.material) { try { m.material.dispose(); } catch (e) {} }
}

export function clearMarkers() {
  while (group && group.children.length) dropMesh(group.children[0]);
  attackers = []; quakes = []; breaches = []; ransoms = []; spikes = []; events = []; tors = []; disasters = []; attacks = [];
}

export function clearThreats() {
  if (group) {
    [...attackers, ...spikes, ...quakes, ...breaches, ...ransoms, ...events, ...tors, ...disasters].forEach(dropMesh);
    attacks.forEach((a) => { dropMesh(a.tube); dropMesh(a.pulse); });
  }
  attackers = []; quakes = []; breaches = []; ransoms = []; spikes = []; events = []; tors = []; disasters = []; attacks = [];
}

export function addEvent(title, category, lat, lon, date, link) {
  if (!group) return;
  const v = latLonToVec3(lat, lon, 1.012);
  const color = category === "Wildfires" ? 0xff7a1a : category === "Severe Storms" ? 0x33c9ff : category === "Volcanoes" ? 0xff4d4d : 0xffd24d;
  const m = new THREE.Mesh(new THREE.TetrahedronGeometry(0.012, 0), new THREE.MeshBasicMaterial({ color }));
  m.position.copy(v);
  m.userData = { type: "event", title, category, lat, lon, date, link };
  group.add(m);
  events.push(m);
  applyFilters();
}

export function addDisaster(title, eventtype, lat, lon, alertlevel, date, link, extra) {
  if (!group) return;
  const v = latLonToVec3(lat, lon, 1.018);
  const color = alertlevel === "Red" ? 0xff2d2d : alertlevel === "Orange" ? 0xff8c1a : 0x3ddc84;
  const size = alertlevel === "Red" ? 0.017 : alertlevel === "Orange" ? 0.014 : 0.011;
  const m = new THREE.Mesh(new THREE.OctahedronGeometry(size, 0), new THREE.MeshBasicMaterial({ color }));
  m.position.copy(v);
  m.userData = { type: "disaster", title, eventtype, lat, lon, alertlevel, date, link, ...(extra || {}) };
  group.add(m);
  disasters.push(m);
  applyFilters();
}

const ATTACK_COLORS = { critical: 0xff2d2d, high: 0xff6b35, medium: 0xffb347, low: 0x00e5ff, info: 0x00ff9d };
export function addAttackArc(srcLat, srcLon, dstLat, dstLon, data) {
  if (!group) return;
  const color = ATTACK_COLORS[data.severity] || 0xffb347;
  const A = latLonToVec3(srcLat, srcLon, 1.006);
  const B = latLonToVec3(dstLat, dstLon, 1.006);
  const dist = A.distanceTo(B);
  const mid = A.clone().add(B).multiplyScalar(0.5).normalize().multiplyScalar(1.02 + dist * 0.22);
  const curve = new THREE.CatmullRomCurve3([A, mid, B]);
  const tube = new THREE.Mesh(
    new THREE.TubeGeometry(curve, 28, 0.0022, 4, false),
    new THREE.MeshBasicMaterial({ color, transparent: true, opacity: 0.55, blending: THREE.AdditiveBlending, depthWrite: false })
  );
  const payload = { type: "attack", ...data, lat: srcLat, lon: srcLon, targetLat: dstLat, targetLon: dstLon };
  tube.userData = payload;
  const pulse = new THREE.Mesh(new THREE.SphereGeometry(0.009, 6, 6), new THREE.MeshBasicMaterial({ color }));
  pulse.userData = payload;
  pulse.position.copy(curve.getPoint(Math.random()));
  tube.visible = filters.arcs;
  pulse.visible = filters.arcs;
  group.add(tube);
  group.add(pulse);
  attacks.push({ tube, pulse, curve, t: Math.random(), speed: 0.25 + Math.random() * 0.35 });
  applyFilters();
}

export function addTor(ip, lat, lon, extra) {
  if (!group) return;
  const v = latLonToVec3(lat, lon, 1.014);
  const m = new THREE.Mesh(new THREE.SphereGeometry(0.008, 6, 6), new THREE.MeshBasicMaterial({ color: 0xb26bff }));
  m.position.copy(v);
  m.userData = { type: "tor", ip, lat, lon, extra };
  group.add(m);
  tors.push(m);
  applyFilters();
}

export function addAttacker(ip, lat, lon, attacks) {
  if (!group) return;
  const v = latLonToVec3(lat, lon);
  const size = Math.min(0.06, 0.01 + attacks / 2000);
  const color = attacks > 1000 ? 0xff4d6d : attacks > 100 ? 0xffb347 : 0x00ff9d;
  const m = new THREE.Mesh(new THREE.SphereGeometry(size, 8, 8), new THREE.MeshBasicMaterial({ color }));
  m.position.copy(v);
  m.userData = { type: "attacker", ip, lat, lon, attacks };
  group.add(m);
  // spike
  const spike = new THREE.Mesh(new THREE.CylinderGeometry(0.002, 0.006, size * 4, 6), new THREE.MeshBasicMaterial({ color, transparent: true, opacity: 0.6 }));
  spike.position.copy(v.clone().multiplyScalar(1.02));
  spike.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), v.clone().normalize());
  spike.userData = m.userData;
  group.add(spike);
  spikes.push(spike);
  attackers.push(m);
  applyFilters();
}

export function addQuake(lat, lon, mag, place, url) {
  if (!group) return;
  const v = latLonToVec3(lat, lon);
  const size = 0.015 + mag * 0.012;
  const color = mag >= 5 ? 0xff4d6d : mag >= 3 ? 0xffb347 : 0x00e5ff;
  const m = new THREE.Mesh(new THREE.RingGeometry(size, size + 0.008, 16), new THREE.MeshBasicMaterial({ color, side: THREE.DoubleSide, transparent: true, opacity: 0.8 }));
  m.position.copy(v);
  m.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), v.clone().normalize());
  m.userData = { type: "quake", lat, lon, mag, place, url };
  group.add(m);
  quakes.push(m);
  applyFilters();
}

export function addBreach(country, lat, lon, count) {
  if (!group) return;
  const v = latLonToVec3(lat, lon);
  const size = 0.012 + Math.min(count, 100) / 2000;
  const m = new THREE.Mesh(new THREE.OctahedronGeometry(size, 0), new THREE.MeshBasicMaterial({ color: 0xff4da6 }));
  m.position.copy(v);
  m.userData = { type: "breach", country, lat, lon, count };
  group.add(m);
  breaches.push(m);
  applyFilters();
}

export function addRansom(victim, country, lat, lon, groupName, date) {
  if (!group) return;
  const v = latLonToVec3(lat, lon, 1.015);
  const m = new THREE.Mesh(new THREE.ConeGeometry(0.01, 0.03, 4), new THREE.MeshBasicMaterial({ color: 0xff2d2d }));
  m.position.copy(v);
  m.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), v.clone().normalize());
  m.position.copy(v.clone().multiplyScalar(1.01));
  m.userData = { type: "ransomware", victim, country, lat, lon, group: groupName, date };
  group.add(m);
  ransoms.push(m);
  applyFilters();
}

export function setFilters(f) { filters = { ...filters, ...f }; applyFilters(); }

function applyFilters() {
  attackers.forEach((m) => { m.visible = filters.attackers; });
  spikes.forEach((m) => { m.visible = filters.attackers; });
  quakes.forEach((m) => { m.visible = filters.quakes && m.userData.mag >= filters.minMag; });
  breaches.forEach((m) => { m.visible = filters.breaches; });
  ransoms.forEach((m) => { m.visible = filters.ransom; });
  events.forEach((m) => { m.visible = filters.events; });
  tors.forEach((m) => { m.visible = filters.tors; });
  disasters.forEach((m) => { m.visible = filters.disasters; });
  attacks.forEach((a) => { a.tube.visible = filters.arcs; a.pulse.visible = filters.arcs; });
}

export function setAutoRotate(on) { autoRotate = !!on; if (controls) controls.autoRotate = autoRotate; }
export function resetView() { if (!camera || !controls) return; camera.position.set(0, 0, 3.2); controls.target.set(0, 0, 0); controls.update(); }
export function focusOn(lat, lon) {
  if (!camera || !controls) return;
  const v = latLonToVec3(lat, lon, 2.2);
  camera.position.copy(v);
  controls.target.set(0, 0, 0);
  controls.update();
}
export function screenshot() {
  if (!renderer || !scene || !camera) return;
  renderer.render(scene, camera);
  const a = document.createElement("a");
  a.href = renderer.domElement.toDataURL("image/png");
  a.download = "sentinel-globe.png";
  a.click();
}
async function ensureSatellite() {
  if (window.satellite) return window.satellite;
  return new Promise((resolve) => {
    const s = document.createElement("script");
    s.src = "https://cdn.jsdelivr.net/npm/satellite.js@5.0.0/dist/satellite.min.js";
    s.onload = () => resolve(window.satellite || null);
    s.onerror = () => resolve(null);
    document.head.appendChild(s);
  });
}

export async function loadSatellites() {
  if (!scene || !group) return 0;
  satMeshes.forEach((m) => group.remove(m));
  satMeshes = []; satellites = [];
  const sat = await ensureSatellite();
  if (!sat) return 0;
  // Real tracked satellites from CelesTrak (keyless, CORS-enabled). No public keyless source exists for malicious signal retransmission; this layer shows tracked satellites only.
  let entries = [];
  try {
    const r = await fetch("https://celestrak.org/NORAD/elements/gp.php?GROUP=stations&FORMAT=tle");
    if (r.ok) {
      const text = await r.text();
      const lines = text.split(/\r?\n/);
      for (let i = 0; i + 2 < lines.length; i += 3) {
        const name = (lines[i] || "").trim();
        const line1 = (lines[i + 1] || "").trim();
        const line2 = (lines[i + 2] || "").trim();
        if (name && line1.startsWith("1 ") && line2.startsWith("2 ")) entries.push({ name, line1, line2 });
      }
    }
  } catch (e) {}
  if (!entries.length) {
    const ids = [25544,20580,48274,44713,24876,37849,39084,43013,25994,27424];
    const results = await Promise.all(ids.map(async (id) => {
      try {
        const r = await fetch("https://tle.ivanstanojevic.me/api/tle/" + id);
        if (!r.ok) return null;
        return await r.json();
      } catch (e) { return null; }
    }));
    entries = results.filter((d) => d && d.line1 && d.line2).map((d) => ({ name: d.name, line1: d.line1, line2: d.line2 }));
  }
  for (const d of entries.slice(0, 120)) {
    try {
      const satrec = sat.twoline2satrec(d.line1, d.line2);
      satellites.push({ name: d.name, satrec });
      const m = new THREE.Mesh(new THREE.SphereGeometry(0.006, 6, 6), new THREE.MeshBasicMaterial({ color: 0x00e5ff }));
      m.userData = { type: "satellite", name: d.name };
      group.add(m);
      satMeshes.push(m);
    } catch (e) {}
  }
  updateSatellitePositions();
  return satellites.length;
}


function updateSatellitePositions() {
  const sat = window.satellite;
  if (!sat || satellites.length === 0) return;
  const now = new Date();
  satellites.forEach((s, i) => {
    const pv = sat.propagate(s.satrec, now);
    if (!pv || !pv.position) return;
    const gmst = sat.gstime(now);
    const geo = sat.eciToGeodetic(pv.position, gmst);
    const lat = sat.radiansToDegrees(geo.latitude);
    const lon = sat.radiansToDegrees(geo.longitude);
    const alt = geo.height; // km
    const r = 1 + alt / 6371;
    const v = latLonToVec3(lat, lon, r);
    satMeshes[i].position.copy(v);
    satMeshes[i].visible = showSats;
  });
}

export function toggleSatellites(on) {
  showSats = !!on;
  satMeshes.forEach((m) => { m.visible = showSats; });
}

export function getSatCount() { return satellites.length; }
export function isReady() { return !!scene && !!group; }
export function getStats() {
  return { attackers: attackers.length, quakes: quakes.length, breaches: breaches.length, ransoms: ransoms.length, events: events.length, tors: tors.length, disasters: disasters.length, attacks: attacks.length, countries: countryFeatures ? countryFeatures.length : 0 };
}

// ---------- World map layers: NASA basemaps, Natural Earth borders, continents ----------
function ensureBasemap(mode) {
  basemapMode = BASEMAPS[mode] ? mode : "blue";
  if (!globe) return;
  if (textures[basemapMode]) { globe.material.map = textures[basemapMode]; globe.material.color.set(0xffffff); globe.material.needsUpdate = true; return; }
  if (!textureLoader) textureLoader = new THREE.TextureLoader();
  const want = basemapMode;
  textureLoader.load("https://cdn.jsdelivr.net/npm/three-globe/example/img/" + BASEMAPS[want], (tex) => {
    tex.colorSpace = THREE.SRGBColorSpace;
    textures[want] = tex;
    if (globe && basemapMode === want) { globe.material.map = tex; globe.material.color.set(0xffffff); globe.material.needsUpdate = true; }
  }, undefined, () => { /* offline or blocked: keep the dark sphere */ });
}

async function setupMapLayers() {
  ensureBasemap(basemapMode);
  await loadWorldData();
  if (!mapGroup) return;
  buildBorders();
  buildLabels();
}

async function loadWorldData() {
  try {
    if (!countryFeatures) {
      const [tj, world] = await Promise.all([
        import("https://cdn.jsdelivr.net/npm/topojson-client@3/+esm"),
        fetch("https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json").then((r) => { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      ]);
      countryFeatures = tj.feature(world, world.objects.countries).features.filter((f) => f.geometry && f.properties && f.properties.name);
    }
    if (!countryIndex.length) {
      try { const r = await fetch("./countries.json"); if (r.ok) countryIndex = await r.json(); } catch (e) {}
    }
  } catch (e) { console.warn("World map data unavailable: " + e.message); }
}

function buildBorders() {
  if (!mapGroup || !countryFeatures || bordersMesh) return;
  const pos = [];
  for (const f of countryFeatures) {
    const g = f.geometry;
    const polys = g.type === "Polygon" ? [g.coordinates] : g.type === "MultiPolygon" ? g.coordinates : [];
    for (const poly of polys) {
      for (const ring of poly) {
        for (let i = 0; i < ring.length - 1; i++) {
          const a = latLonToVec3(ring[i][1], ring[i][0], 1.003);
          const b = latLonToVec3(ring[i + 1][1], ring[i + 1][0], 1.003);
          pos.push(a.x, a.y, a.z, b.x, b.y, b.z);
        }
      }
    }
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute("position", new THREE.Float32BufferAttribute(pos, 3));
  bordersMesh = new THREE.LineSegments(geo, new THREE.LineBasicMaterial({ color: 0x6fffd0, transparent: true, opacity: 0.5 }));
  bordersMesh.visible = showBorders;
  mapGroup.add(bordersMesh);
}

const CONTINENTS = [["AFRICA", 2, 20, 0.2], ["ASIA", 38, 92, 0.22], ["EUROPE", 51, 15, 0.15], ["NORTH AMERICA", 46, -100, 0.25], ["SOUTH AMERICA", -14, -60, 0.2], ["OCEANIA", -24, 135, 0.18], ["ANTARCTICA", -80, 0, 0.24]];
function makeTextSprite(text, size, color = "#bfffe6", glow = "#00ff9d", fontPx = 44) {
  const cv = document.createElement("canvas");
  const ctx = cv.getContext("2d");
  const font = "bold " + fontPx + "px Arial, sans-serif";
  ctx.font = font;
  const w = Math.ceil(ctx.measureText(text).width) + 24;
  cv.width = w; cv.height = 64;
  const c2 = cv.getContext("2d");
  c2.font = font; c2.fillStyle = color; c2.textBaseline = "middle";
  c2.shadowColor = glow; c2.shadowBlur = 8;
  c2.fillText(text, 12, 34);
  const tex = new THREE.CanvasTexture(cv);
  tex.colorSpace = THREE.SRGBColorSpace;
  const sp = new THREE.Sprite(new THREE.SpriteMaterial({ map: tex, transparent: true, depthWrite: false }));
  sp.scale.set(size * (w / 64), size, 1);
  return sp;
}
function buildLabels() {
  if (!mapGroup || labelGroup) return;
  labelGroup = new THREE.Group();
  for (const [name, lat, lon, size] of CONTINENTS) {
    const sp = makeTextSprite(name, size);
    sp.position.copy(latLonToVec3(lat, lon, 1.04));
    sp.userData = { type: "continent", name };
    labelGroup.add(sp);
  }
  labelGroup.visible = showLabels;
  mapGroup.add(labelGroup);
}

function ringContains(ring, lon, lat) {
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const xi = ring[i][0], yi = ring[i][1], xj = ring[j][0], yj = ring[j][1];
    if (((yi > lat) !== (yj > lat)) && (lon < ((xj - xi) * (lat - yi)) / (yj - yi) + xi)) inside = !inside;
  }
  return inside;
}
function polygonContains(rings, lon, lat) {
  if (!rings.length || !ringContains(rings[0], lon, lat)) return false;
  for (let i = 1; i < rings.length; i++) if (ringContains(rings[i], lon, lat)) return false;
  return true;
}
function countryAt(lat, lon) {
  if (!countryFeatures) return null;
  for (const f of countryFeatures) {
    const g = f.geometry;
    if (g.type === "Polygon" && polygonContains(g.coordinates, lon, lat)) return f.properties.name;
    if (g.type === "MultiPolygon") {
      for (const poly of g.coordinates) if (polygonContains(poly, lon, lat)) return f.properties.name;
    }
  }
  return null;
}
function normName(s) { return String(s || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9]+/g, " ").trim(); }
function findCountryInfo(name) {
  if (!countryIndex.length) return null;
  const n = normName(name);
  if (!n) return null;
  let hit = countryIndex.find((c) => normName(c.n) === n);
  if (!hit) hit = countryIndex.find((c) => { const cn = normName(c.n); return cn.startsWith(n) || n.startsWith(cn); });
  if (!hit) return null;
  return { name: hit.n, code: hit.c, lat: hit.la, lon: hit.lo, region: hit.r, subregion: hit.s, capital: hit.cap };
}
function countryPayload(name, lat, lon) {
  const info = findCountryInfo(name) || {};
  return { type: "country", name: info.name || name, code: info.code || "", lat: lat != null ? lat : info.lat, lon: lon != null ? lon : info.lon, region: info.region || "", subregion: info.subregion || "", capital: info.capital || "" };
}
export function lookupCountry(q) {
  const key = normName(q);
  if (!key) return null;
  const hit = findCountryInfo(q);
  if (hit) return countryPayload(hit.name, hit.lat, hit.lon);
  if (countryFeatures) {
    const f = countryFeatures.find((x) => normName(x.properties.name).includes(key));
    if (f) return countryPayload(f.properties.name, null, null);
  }
  return null;
}
export function setBasemap(mode) {
  if (!globe) { basemapMode = BASEMAPS[mode] ? mode : "blue"; return; }
  ensureBasemap(mode);
}
export function setMapLayers(opts) {
  if (opts && typeof opts.borders === "boolean") { showBorders = opts.borders; if (bordersMesh) bordersMesh.visible = showBorders; }
  if (opts && typeof opts.labels === "boolean") { showLabels = opts.labels; if (labelGroup) labelGroup.visible = showLabels; }
}
export function focusCountry(q) {
  const c = lookupCountry(q);
  if (c && c.lat != null && c.lon != null) focusOn(c.lat, c.lon);
  return c;
}
export function getMapStats() {
  return { countries: countryFeatures ? countryFeatures.length : 0, borders: !!bordersMesh, labels: !!labelGroup, basemap: basemapMode, textures: Object.keys(textures) };
}

// ---------- Space backdrop: real star catalog, real Moon and planet positions ----------
// Stars: BSC5P Bright Star Catalog (frostoven/BSC5P-JSON-XYZ, real RA/Dec and colour).
// Moon and planets: low-precision orbital elements (Paul Schlyter method) computed from the current UTC time.
// Display distances are compressed for the scene (1 AU = 4.5 units, orbit radius = 1 AU * r^0.45). Angles are real.
const DEG = Math.PI / 180;
const OBLIQUITY = 23.4393 * DEG;
const AU_UNIT = 4.5;
const MOON_UNIT = 2.3;
const STAR_URL = "https://raw.githubusercontent.com/frostoven/BSC5P-JSON-XYZ/primary/catalogs/bsc5p_radec_min.json";
const PLANETS = [
  { name: "Mercury", color: 0xb8b0a6, size: 0.045, N: 48.3313, Ni: 3.24587e-5, i: 7.0047, ii: 5.0e-8, w: 29.1241, wi: 1.01444e-5, a: 0.387098, ai: 0, e: 0.205635, ei: 5.59e-10, M: 168.6562, Mi: 4.0923344368 },
  { name: "Venus", color: 0xe6c27a, size: 0.06, N: 76.6799, Ni: 2.4659e-5, i: 3.3946, ii: 2.75e-8, w: 54.891, wi: 1.38374e-5, a: 0.72333, ai: 0, e: 0.006773, ei: -1.302e-9, M: 48.0052, Mi: 1.6021302244 },
  { name: "Mars", color: 0xd1603d, size: 0.05, N: 49.5574, Ni: 2.11081e-5, i: 1.8497, ii: -1.78e-8, w: 286.5016, wi: 2.92961e-5, a: 1.523688, ai: 0, e: 0.093405, ei: 2.516e-9, M: 18.6021, Mi: 0.5240207766 },
  { name: "Jupiter", color: 0xd9b38c, size: 0.14, N: 100.4542, Ni: 2.76854e-5, i: 1.303, ii: -1.557e-7, w: 273.8777, wi: 1.64505e-5, a: 5.20256, ai: 0, e: 0.048498, ei: 4.469e-9, M: 19.895, Mi: 0.0830853001 },
  { name: "Saturn", color: 0xe3d9a5, size: 0.12, N: 113.6634, Ni: 2.3898e-5, i: 2.4886, ii: -1.081e-7, w: 339.3939, wi: 2.97661e-5, a: 9.55475, ai: 0, e: 0.055546, ei: -9.499e-9, M: 316.967, Mi: 0.0334442282 },
  { name: "Uranus", color: 0x9fe0e6, size: 0.09, N: 74.0005, Ni: 1.3978e-5, i: 0.7733, ii: 1.9e-8, w: 96.6612, wi: 3.0565e-5, a: 19.18171, ai: -1.55e-8, e: 0.047318, ei: 7.45e-9, M: 142.5905, Mi: 0.011725806 },
  { name: "Neptune", color: 0x5a7fe0, size: 0.09, N: 131.7806, Ni: 3.0173e-5, i: 1.77, ii: -2.55e-7, w: 272.8461, wi: -6.027e-6, a: 30.05826, ai: 3.313e-8, e: 0.008606, ei: 2.15e-9, M: 260.2471, Mi: 0.005995147 }
];
const SUN_EL = { w: 282.9404, wi: 4.70935e-5, e: 0.016709, ei: -1.151e-9, M: 356.047, Mi: 0.9856002585 };
const MOON_EL = { N: 125.1228, Ni: -0.0529538083, i: 5.1454, w: 318.0634, wi: 0.1643573223, a: 60.2666, e: 0.0549, M: 115.3654, Mi: 13.0649929509 };

function solveKepler(Mdeg, e) {
  const M = ((Mdeg % 360) + 360) % 360;
  let E = M + (180 / Math.PI) * e * Math.sin(M * DEG);
  for (let k = 0; k < 8; k++) {
    const Er = E * DEG;
    E += (M - (E - (180 / Math.PI) * e * Math.sin(Er))) / (1 - e * Math.cos(Er));
  }
  return E * DEG;
}
function helioEcl(el, d) {
  const N = el.N + el.Ni * d, i = el.i + (el.ii || 0) * d, w = el.w + el.wi * d;
  const a = el.a + (el.ai || 0) * d, e = el.e + el.ei * d, M = el.M + el.Mi * d;
  const E = solveKepler(M, e);
  const xv = a * (Math.cos(E) - e), yv = a * Math.sqrt(1 - e * e) * Math.sin(E);
  const v = Math.atan2(yv, xv), r = Math.hypot(xv, yv);
  const Nr = N * DEG, ir = i * DEG, vw = v + w * DEG;
  return {
    x: r * (Math.cos(Nr) * Math.cos(vw) - Math.sin(Nr) * Math.sin(vw) * Math.cos(ir)),
    y: r * (Math.sin(Nr) * Math.cos(vw) + Math.cos(Nr) * Math.sin(vw) * Math.cos(ir)),
    z: r * Math.sin(vw) * Math.sin(ir), r
  };
}
function sunEcl(d) {
  const w = SUN_EL.w + SUN_EL.wi * d, e = SUN_EL.e + SUN_EL.ei * d, M = SUN_EL.M + SUN_EL.Mi * d;
  const E = solveKepler(M, e);
  const xv = Math.cos(E) - e, yv = Math.sqrt(1 - e * e) * Math.sin(E);
  const v = Math.atan2(yv, xv), r = Math.hypot(xv, yv), lon = v + w * DEG;
  return { x: r * Math.cos(lon), y: r * Math.sin(lon), z: 0, r };
}
function moonEcl(d) {
  const N = MOON_EL.N + MOON_EL.Ni * d, i = MOON_EL.i, w = MOON_EL.w + MOON_EL.wi * d;
  const e = MOON_EL.e, M = MOON_EL.M + MOON_EL.Mi * d;
  const E = solveKepler(M, e);
  const xv = MOON_EL.a * (Math.cos(E) - e), yv = MOON_EL.a * Math.sqrt(1 - e * e) * Math.sin(E);
  const v = Math.atan2(yv, xv), r = Math.hypot(xv, yv);
  const Nr = N * DEG, ir = i * DEG, vw = v + w * DEG;
  return {
    x: r * (Math.cos(Nr) * Math.cos(vw) - Math.sin(Nr) * Math.sin(vw) * Math.cos(ir)),
    y: r * (Math.sin(Nr) * Math.cos(vw) + Math.cos(Nr) * Math.sin(vw) * Math.cos(ir)),
    z: r * Math.sin(vw) * Math.sin(ir), r
  };
}
function eclToEq(v) {
  const ce = Math.cos(OBLIQUITY), se = Math.sin(OBLIQUITY);
  return { x: v.x, y: v.y * ce - v.z * se, z: v.y * se + v.z * ce };
}
function dirVec(v) {
  const len = Math.hypot(v.x, v.y, v.z) || 1;
  const ra = Math.atan2(v.y, v.x) / DEG, dec = Math.asin(Math.max(-1, Math.min(1, v.z / len))) / DEG;
  return latLonToVec3(dec, ra, 1);
}
function vecRaDec(v) {
  const len = Math.hypot(v.x, v.y, v.z) || 1;
  return { raDeg: +((((Math.atan2(v.y, v.x) / DEG) % 360) + 360) % 360).toFixed(2), decDeg: +(Math.asin(Math.max(-1, Math.min(1, v.z / len))) / DEG).toFixed(2) };
}
function orbitRadius(rAU) { return AU_UNIT * Math.pow(rAU, 0.45); }
function orbitCircle(R) {
  const pts = [];
  for (let k = 0; k < 128; k++) {
    const t = (k / 128) * Math.PI * 2;
    const v = eclToEq({ x: R * Math.cos(t), y: R * Math.sin(t), z: 0 });
    pts.push(dirVec(v).multiplyScalar(R));
  }
  return new THREE.BufferGeometry().setFromPoints(pts);
}
function makeGlowTexture() {
  const cv = document.createElement("canvas");
  cv.width = cv.height = 128;
  const g = cv.getContext("2d");
  const grad = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  grad.addColorStop(0, "rgba(255,248,214,1)");
  grad.addColorStop(0.25, "rgba(255,220,130,0.85)");
  grad.addColorStop(0.6, "rgba(255,180,70,0.25)");
  grad.addColorStop(1, "rgba(255,160,50,0)");
  g.fillStyle = grad;
  g.fillRect(0, 0, 128, 128);
  const tex = new THREE.CanvasTexture(cv);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}
async function setupSpace() {
  if (!spaceGroup) return;
  planetGroup = new THREE.Group();
  orbitGroup = new THREE.Group();
  spaceGroup.add(orbitGroup);
  spaceGroup.add(planetGroup);
  // Real star catalog; deterministic fallback only if the fetch fails.
  let pts = [];
  try {
    const r = await fetch(STAR_URL, { cache: "force-cache" });
    if (r.ok) {
      const list = await r.json();
      if (Array.isArray(list) && list.length) {
        pts = list.map((s) => ({ ra: s.r / DEG, dec: s.d / DEG, col: s.K ? [s.K.r, s.K.g, s.K.b] : [1, 1, 1] }));
        spaceStarSource = "BSC5P Bright Star Catalog (" + list.length + " stars)";
      }
    }
  } catch (e) {}
  if (!pts.length) {
    let seed = 20261219;
    const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
    for (let k = 0; k < 1800; k++) pts.push({ ra: rnd() * 360, dec: Math.asin(rnd() * 2 - 1) / DEG, col: [0.8, 0.85, 1] });
    spaceStarSource = "fallback star field (catalog fetch failed)";
  }
  if (!spaceGroup || !planetGroup) return;
  const pos = new Float32Array(pts.length * 3), col = new Float32Array(pts.length * 3);
  pts.forEach((s, k) => {
    const p = latLonToVec3(s.dec, s.ra, 75);
    pos[k * 3] = p.x; pos[k * 3 + 1] = p.y; pos[k * 3 + 2] = p.z;
    col[k * 3] = s.col[0]; col[k * 3 + 1] = s.col[1]; col[k * 3 + 2] = s.col[2];
  });
  const sg = new THREE.BufferGeometry();
  sg.setAttribute("position", new THREE.BufferAttribute(pos, 3));
  sg.setAttribute("color", new THREE.BufferAttribute(col, 3));
  starPoints = new THREE.Points(sg, new THREE.PointsMaterial({ size: 0.7, sizeAttenuation: true, vertexColors: true, transparent: true, opacity: 0.95, depthWrite: false }));
  starPoints.userData = { type: "stars" };
  spaceGroup.add(starPoints);
  spaceStars = pts.length;
  // Sun glow at its real sky direction.
  const sunSprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: makeGlowTexture(), color: 0xffd27a, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending }));
  sunSprite.scale.set(2.6, 2.6, 1);
  planetGroup.add(sunSprite);
  const sunLbl = makeTextSprite("Sun", 0.16, "#ffd27a", "#ff9d3a", 56);
  planetGroup.add(sunLbl);
  sunSprite.userData.baseScale = sunSprite.scale.clone();
  sunLbl.userData.baseScale = sunLbl.scale.clone();
  planetObjs.set("Sun", { obj: sunSprite, label: sunLbl });
  for (const pl of PLANETS) {
    const mesh = new THREE.Mesh(new THREE.SphereGeometry(pl.size * 2, 16, 16), new THREE.MeshBasicMaterial({ color: pl.color }));
    planetGroup.add(mesh);
    const lbl = makeTextSprite(pl.name, 0.13, "#cfe6ff", "#4f8cff", 52);
    planetGroup.add(lbl);
    const orbit = new THREE.LineLoop(orbitCircle(orbitRadius(pl.a)), new THREE.LineBasicMaterial({ color: 0x6fa8ff, transparent: true, opacity: 0.2 }));
    orbitGroup.add(orbit);
    mesh.userData.baseScale = new THREE.Vector3(1, 1, 1);
    lbl.userData.baseScale = lbl.scale.clone();
    planetObjs.set(pl.name, { obj: mesh, label: lbl, orbit });
  }
  const moon = new THREE.Mesh(new THREE.SphereGeometry(0.08, 16, 16), new THREE.MeshBasicMaterial({ color: 0xcfd6dd }));
  planetGroup.add(moon);
  const moonLbl = makeTextSprite("Moon", 0.13, "#e6edf5", "#9fb6cc", 52);
  planetGroup.add(moonLbl);
  moon.userData.baseScale = new THREE.Vector3(1, 1, 1);
  moonLbl.userData.baseScale = moonLbl.scale.clone();
  planetObjs.set("Moon", { obj: moon, label: moonLbl, orbit: null });
  orbitGroup.add(new THREE.LineLoop(orbitCircle(MOON_UNIT), new THREE.LineBasicMaterial({ color: 0xaab8c8, transparent: true, opacity: 0.22 })));
  lastSpaceUpdate = performance.now();
  updateSpacePositions(new Date());
}
function updateSpacePositions(date) {
  if (!planetGroup || planetObjs.size === 0) return;
  const d = date.getTime() / 86400000 + 2440587.5 - 2451543.5;
  const sunGeo = eclToEq(sunEcl(d));
  const sunPos = dirVec(sunGeo).multiplyScalar(AU_UNIT);
  const sunO = planetObjs.get("Sun");
  if (sunO) { sunO.obj.position.copy(sunPos); sunO.label.position.copy(sunPos).multiplyScalar(1.05); }
  const out = { time: date.toISOString(), stars: spaceStars, starSource: spaceStarSource, sun: { distanceAU: +sunEcl(d).r.toFixed(4), ...vecRaDec(sunGeo) }, moon: { ...vecRaDec(eclToEq(moonEcl(d))) }, planets: [] };
  for (const pl of PLANETS) {
    const h = helioEcl(pl, d);
    const R = orbitRadius(pl.a);
    const p = dirVec(eclToEq(h)).multiplyScalar(R).add(sunPos);
    const o = planetObjs.get(pl.name);
    if (o) {
      o.obj.position.copy(p);
      o.label.position.copy(p).multiplyScalar(1.04);
      if (o.orbit) o.orbit.position.copy(sunPos);
    }
    out.planets.push({ name: pl.name, distanceAU: +h.r.toFixed(3), helioLonDeg: +((((Math.atan2(h.y, h.x) / DEG) % 360) + 360) % 360).toFixed(2) });
  }
  const mEcl = eclToEq(moonEcl(d));
  const mp = dirVec(mEcl).multiplyScalar(MOON_UNIT);
  const mo = planetObjs.get("Moon");
  if (mo) { mo.obj.position.copy(mp); mo.label.position.copy(mp).multiplyScalar(1.08); }
  window.__globeSpace = out;
}
function updateSpaceScale() {
  if (!planetGroup || !camera || !planetObjs || planetObjs.size === 0) return;
  const camDist = camera.position.length() || 1;
  const mult = Math.max(1, Math.min(10, camDist / 3.2));
  for (const o of planetObjs.values()) {
    if (o && o.obj && o.obj.userData && o.obj.userData.baseScale) {
      o.obj.scale.copy(o.obj.userData.baseScale).multiplyScalar(mult);
    }
    if (o && o.label && o.label.userData && o.label.userData.baseScale) {
      o.label.scale.copy(o.label.userData.baseScale).multiplyScalar(mult);
    }
  }
}
export function toggleSpace(on) {
  showSpace = !!on;
  if (spaceGroup) spaceGroup.visible = showSpace;
}
export function getSpaceStats() {
  return { on: showSpace, stars: spaceStars, starSource: spaceStarSource, planets: PLANETS.length + 1, moon: true, lastUpdate: window.__globeSpace ? window.__globeSpace.time : null };
}
