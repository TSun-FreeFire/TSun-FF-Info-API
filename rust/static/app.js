// TSun Info — Motion (motion.dev) animations:
// spring entrances, stagger, hover/press gestures, scroll-linked progress,
// inView reveals, Dynamic Island state morphs, 3D cylinder gallery,
// Dia-style spectrum footer that rises on scroll.
import { animate, scroll, inView, stagger, hover, press } from "https://esm.run/motion";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
const spring = { type: "spring", stiffness: 320, damping: 28, mass: 0.9 };

document.getElementById("year").textContent = new Date().getFullYear();

/* ---------- Dynamic Island ---------- */
const island = $("#island"), islandText = $("#islandText"), islandSub = $("#islandSub");
let islandTimer = null;
function setIsland(state, text, sub = "", holdMs = 0) {
  island.className = "island" + (state ? " " + state : "");
  islandText.textContent = text;
  islandSub.textContent = sub;
  if (!reduced) {
    animate(island, { scale: [0.92, 1.04, 1] }, { duration: 0.55, ease: [0.34, 1.56, 0.64, 1] });
    animate([islandText, islandSub], { opacity: [0, 1], y: [6, 0] }, { duration: 0.35, delay: stagger(0.05) });
  }
  clearTimeout(islandTimer);
  if (holdMs) islandTimer = setTimeout(() => setIsland("", "TSun Info · OB56"), holdMs);
}
press(island, () => {
  setIsland("", "TSun Info · OB56", "Rust + Motion", 2600);
  return () => {};
});

/* ---------- Entrance + gestures ---------- */
if (!reduced) {
  animate(".main-header", { opacity: [0, 1], y: [-24, 0] }, { ...spring, delay: 0.05 });
  animate(".search-interface > *", { opacity: [0, 1], y: [28, 0] },
    { ...spring, delay: stagger(0.09, { startDelay: 0.12 }) });
  animate(island, { opacity: [0, 1], y: [-30, 0], scale: [0.8, 1] }, { ...spring, delay: 0.25 });
}
$$(".action-btn, .demo-btn, .cylinder-controls button, .copy-btn").forEach((btn) => {
  hover(btn, () => { animate(btn, { scale: 1.05 }, spring); return () => animate(btn, { scale: 1 }, spring); });
  press(btn, () => { animate(btn, { scale: 0.94 }, { duration: 0.12 }); return () => animate(btn, { scale: 1 }, spring); });
});

/* Cycling headline word (Dia-style) */
const words = ["Intelligence", "Stats", "Rank", "Clan", "Loadout"];
let wordIndex = 0;
setInterval(() => {
  const el = $("#cycleWord");
  if (!el || reduced) return;
  animate(el, { opacity: [1, 0], y: [0, -14] }, { duration: 0.28 }).then(() => {
    wordIndex = (wordIndex + 1) % words.length;
    el.textContent = words[wordIndex];
    animate(el, { opacity: [0, 1], y: [14, 0] }, spring);
  });
}, 2800);

/* ---------- Scroll: progress bar + Dia spectrum footer ---------- */
if (!reduced) {
  scroll(animate("#scrollProgress", { scaleX: [0, 1] }, { ease: "linear" }));
  // Bands rise + un-blur as the footer scrolls into view (Dia spectrum).
  $$(".spectrum .band").forEach((band, i) => {
    scroll(
      animate(band, { scaleY: [0.12, 1], opacity: [0.25, 0.95] }, { ease: "linear" }),
      { target: $("#diaFooter"), offset: ["start end", "end end"] }
    );
    band.style.transitionDelay = `${i * 30}ms`;
  });
  scroll(
    animate(".dia-footer-inner", { opacity: [0.25, 1], y: [50, 0] }, { ease: "linear" }),
    { target: $("#diaFooter"), offset: ["start end", "center end"] }
  );
  inView(".reveal", (el) => {
    animate(el, { opacity: [0, 1], y: [36, 0] }, spring);
  }, { amount: 0.25 });
}

/* ---------- Tabs with sliding pill ---------- */
const navPill = $("#navPill");
function movePill(btn) {
  if (!btn) return;
  const nav = btn.parentElement.getBoundingClientRect();
  const r = btn.getBoundingClientRect();
  animate(navPill, { x: r.left - nav.left - 5, width: r.width }, spring);
}
$$(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".nav-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    movePill(btn);
    $$(".tab-content").forEach((s) => s.classList.remove("active"));
    const section = document.getElementById(btn.dataset.target);
    section.classList.add("active");
    if (!reduced) animate(section, { opacity: [0, 1], y: [22, 0] }, spring);
  });
});
requestAnimationFrame(() => movePill($(".nav-btn.active")));
addEventListener("resize", () => movePill($(".nav-btn.active")));

/* ---------- 3D Cylinder Gallery ---------- */
const cylinder = $("#cylinder"), stage = $("#cylinderStage");
let cylAngle = 0, cylVelocity = 0, cylCount = 0, dragging = false, lastX = 0;
function renderCylinder() {
  cylinder.style.transform = `rotateY(${cylAngle}deg)`;
}
function spinTo(index) {
  if (!cylCount) return;
  const step = 360 / cylCount;
  const target = -index * step;
  const current = cylAngle;
  const wrapped = target + Math.round((current - target) / 360) * 360;
  animate(current, wrapped, {
    ...spring,
    onUpdate: (v) => { cylAngle = v; renderCylinder(); },
  });
}
let cylIndex = 0;
$("#cylNext").addEventListener("click", () => spinTo(++cylIndex));
$("#cylPrev").addEventListener("click", () => spinTo(--cylIndex));
stage.addEventListener("pointerdown", (e) => { dragging = true; lastX = e.clientX; cylVelocity = 0; stage.setPointerCapture(e.pointerId); });
stage.addEventListener("pointermove", (e) => {
  if (!dragging) return;
  const dx = e.clientX - lastX;
  lastX = e.clientX;
  cylAngle += dx * 0.35;
  cylVelocity = dx * 0.35;
  renderCylinder();
});
stage.addEventListener("pointerup", () => {
  dragging = false;
  if (!cylCount) return;
  // Momentum, then snap to the nearest card.
  const step = 360 / cylCount;
  const projected = cylAngle + cylVelocity * 14;
  const snapped = Math.round(projected / step) * step;
  cylIndex = Math.round(-snapped / step);
  animate(cylAngle, snapped, {
    type: "spring", stiffness: 90, damping: 16, velocity: cylVelocity * 60,
    onUpdate: (v) => { cylAngle = v; renderCylinder(); },
  });
});

function buildCylinder(cards) {
  cylCount = cards.length;
  cylAngle = 0; cylIndex = 0;
  const radius = Math.max(300, Math.round((230 / 2) / Math.tan(Math.PI / Math.max(cylCount, 3))) + 60);
  cylinder.innerHTML = cards.map((c, i) => `
    <article class="cyl-card" style="transform: rotateY(${i * (360 / cylCount)}deg) translateZ(${radius}px)">
      <div class="cyl-icon">${c.icon}</div>
      <div class="cyl-label">${c.label}</div>
      <div class="cyl-value">${c.value ?? "—"}</div>
      <div class="cyl-extra">${c.extra ?? ""}</div>
    </article>`).join("");
  $("#cylinderSection").hidden = false;
  renderCylinder();
  if (!reduced) {
    animate("#cylinderSection", { opacity: [0, 1], y: [40, 0] }, spring);
    animate(cylAngle, cylAngle - 360, {
      duration: 1.4, ease: [0.22, 1, 0.36, 1],
      onUpdate: (v) => { cylAngle = v; renderCylinder(); },
    }).then(() => { cylAngle = 0; renderCylinder(); });
  }
}

/* ---------- Data rendering ---------- */
const esc = (v) => String(v ?? "—").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtDate = (ts) => ts ? new Date(ts * 1000).toLocaleDateString("en-GB",
  { day: "numeric", month: "short", year: "numeric" }) : "—";

function cardsFrom(data) {
  const a = data.AccountInfo || {}, clan = data.ClanInfo || {},
        pet = data.PetInfo || {}, social = data.SocialInfo || {},
        profile = data.ProfileInfo || {};
  return [
    { icon: "👤", label: "Player", value: esc(a.AccountName), extra: `UID ${esc(a.AccountId)} · ${esc(a.AccountRegion)}` },
    { icon: "⭐", label: "Level", value: esc(a.AccountLevel), extra: `EXP ${esc(a.AccountEXP)}` },
    { icon: "❤️", label: "Likes", value: Number(a.AccountLikes || 0).toLocaleString(), extra: "profile likes" },
    { icon: "🏆", label: "BR Rank", value: esc(a.BrRank), extra: `${esc(a.BrRankPoint)} pts · max ${esc(a.BrMaxRank)}` },
    { icon: "⚔️", label: "CS Rank", value: esc(a.CsRank), extra: `${esc(a.CsRankPoint)} pts · max ${esc(a.CsMaxRank)}` },
    { icon: "🛡️", label: "Clan", value: esc(clan.ClanName || a.ClanName), extra: clan.ClanLevel ? `Lv ${clan.ClanLevel} · ${clan.MemberNum}/${clan.Capacity} members` : "" },
    { icon: "🐾", label: "Pet", value: esc(pet.Name), extra: pet.Level ? `Lv ${pet.Level}` : "" },
    { icon: "👕", label: "Loadout", value: `${(profile.Clothes || []).length} items`, extra: `avatar ${esc(profile.AvatarId)}` },
    { icon: "💬", label: "Signature", value: esc(social.Signature || "—"), extra: `created ${fmtDate(a.CreateAt)}` },
  ];
}

function renderResults(data) {
  buildCylinder(cardsFrom(data));
  const sections = [
    ["👤 Account", data.AccountInfo], ["🛡️ Clan", data.ClanInfo],
    ["🐾 Pet", data.PetInfo], ["💬 Social", data.SocialInfo],
    ["👕 Profile", data.ProfileInfo], ["💳 Credit", data.CreditScoreInfo],
  ].filter(([, v]) => v && Object.keys(v).length);
  const results = $("#results");
  results.innerHTML = sections.map(([title, obj]) => `
    <div class="data-card">
      <div class="card-header"><div class="card-title">${title}</div></div>
      ${Object.entries(obj).map(([k, v]) => `
        <div class="info-row"><span class="info-label">${esc(k)}</span>
        <span class="info-value">${esc(Array.isArray(v) ? v.join(", ") : v)}</span></div>`).join("")}
    </div>`).join("");
  results.hidden = false;
  if (!reduced) animate("#results .data-card", { opacity: [0, 1], y: [34, 0], scale: [0.96, 1] },
    { ...spring, delay: stagger(0.07) });
}

async function lookup(uid, group) {
  const resp = await fetch(`/get?uid=${encodeURIComponent(uid)}&region_group=${encodeURIComponent(group)}`);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
}

function wireForm(formId, uidId, groupId, onData) {
  $(formId).addEventListener("submit", async (e) => {
    e.preventDefault();
    const uid = $(uidId).value.trim(), group = $(groupId).value;
    setIsland("busy", "Fetching player…", `UID ${uid} · ${group}`);
    try {
      const data = await lookup(uid, group);
      onData(data);
      const name = data.AccountInfo?.AccountName || uid;
      setIsland("", `✓ ${name}`, `${data.AccountInfo?.AccountRegion || group} · Lv ${data.AccountInfo?.AccountLevel ?? "—"}`, 4200);
    } catch (err) {
      setIsland("error", "Lookup failed", err.message, 5200);
    }
  });
}
wireForm("#searchForm", "#uid", "#regionGroup", renderResults);
wireForm("#fullResponseForm", "#fullResponseUid", "#fullResponseRegionGroup", (data) => {
  $("#jsonViewer").textContent = JSON.stringify(data, null, 2);
  const box = $("#fullResponseResults");
  box.hidden = false;
  if (!reduced) animate(box, { opacity: [0, 1], y: [30, 0] }, spring);
});
$("#regionForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const uid = $("#regionUid").value.trim(), group = $("#regionCheckRegionGroup").value;
  setIsland("busy", "Locating region…", `UID ${uid}`);
  try {
    const resp = await fetch(`/region?uid=${encodeURIComponent(uid)}&region_group=${encodeURIComponent(group)}`);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    const box = $("#regionResults");
    box.innerHTML = `<div class="data-card"><div class="card-header"><div class="card-title">📍 Region</div></div>
      <div class="info-row"><span class="info-label">UID</span><span class="info-value">${esc(data.uid)}</span></div>
      <div class="info-row"><span class="info-label">Nickname</span><span class="info-value">${esc(data.nickname)}</span></div>
      <div class="info-row"><span class="info-label">Region</span><span class="info-value">${esc(data.region)}</span></div></div>`;
    box.hidden = false;
    if (!reduced) animate(box, { opacity: [0, 1], scale: [0.94, 1] }, spring);
    setIsland("", `✓ ${data.nickname || uid}`, `Region ${data.region}`, 4200);
  } catch (err) {
    setIsland("error", "Region check failed", err.message, 5200);
  }
});
$("#copyJsonBtn").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("#jsonViewer").textContent);
  setIsland("", "✓ JSON copied", "", 2400);
});
$("#demoBtn").addEventListener("click", () => {
  renderResults({
    AccountInfo: { AccountId: 2398839028, AccountName: "Ꭲᴡɪɴᴋʟᴇㅤ♡︎", AccountRegion: "PK",
      AccountLevel: 68, AccountEXP: 1234567, AccountLikes: 83077, BrRank: 314, BrRankPoint: 8123,
      BrMaxRank: 314, CsRank: 301, CsRankPoint: 4521, CsMaxRank: 305, CreateAt: 1609459200 },
    ClanInfo: { ClanName: "TSun", ClanLevel: 6, MemberNum: 42, Capacity: 50 },
    PetInfo: { Name: "Rockie", Level: 7 },
    SocialInfo: { Signature: "TSun Studio 🔥" },
    ProfileInfo: { AvatarId: 102000001, Clothes: [203000001, 204000001, 205000001] },
  });
  setIsland("", "✓ Demo data", "spin the cylinder", 3200);
});
