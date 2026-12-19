// TSun Info frontend — Motion (motion.dev) throughout:
// spring entrances, stagger, hover/press, scroll-linked progress + Dia
// spectrum footer, inView reveals, animated counters, Dynamic Island
// status, 3D cylinder gallery with drag momentum + snap + dots.
import { animate, scroll, inView, stagger, hover, press } from "https://esm.run/motion";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
const spring = { type: "spring", stiffness: 300, damping: 27, mass: 0.9 };
const esc = (v) => String(v ?? "—").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (n) => (n == null || n === "" ? "—" : Number(n).toLocaleString("en-US"));
const fmtDate = (ts) => ts ? new Date(ts * 1000).toLocaleDateString("en-GB",
  { day: "numeric", month: "short", year: "numeric" }) : "—";
const FLAGS = { PK:"🇵🇰", IND:"🇮🇳", BD:"🇧🇩", BR:"🇧🇷", US:"🇺🇸", NA:"🇺🇸", SAC:"🌎", ME:"🌍",
  EU:"🇪🇺", ID:"🇮🇩", TH:"🇹🇭", VN:"🇻🇳", SG:"🇸🇬", MY:"🇲🇾", PH:"🇵🇭", RU:"🇷🇺", CIS:"🌍", TW:"🇹🇼" };

document.getElementById("year").textContent = new Date().getFullYear();

/* ---------- Dynamic Island ---------- */
const island = $("#island"), islandText = $("#islandText");
let islandTimer;
function setIsland(state, text, holdMs = 0) {
  island.className = "island" + (state ? " " + state : "");
  document.querySelector(".island-wrap").classList.remove("hidden");
  islandText.textContent = text;
  if (!reduced) animate(island, { scale: [0.9, 1.05, 1] }, { duration: 0.5, ease: [0.34, 1.56, 0.64, 1] });
  clearTimeout(islandTimer);
  if (holdMs) islandTimer = setTimeout(() => setIsland("", "OB56 · servers online"), holdMs);
}

/* ---------- Entrance, gestures, scroll ---------- */
if (!reduced) {
  animate(".topbar", { opacity: [0, 1], y: [-18, 0] }, spring);
  animate(".hero > *", { opacity: [0, 1], y: [30, 0] }, { ...spring, delay: stagger(0.09, { startDelay: 0.1 }) });
  animate("#emptyState", { opacity: [0, 1], y: [24, 0] }, { ...spring, delay: 0.45 });
  animate(".empty-cards span", { opacity: [0, 1], scale: [0.8, 1] }, { ...spring, delay: stagger(0.06, { startDelay: 0.55 }) });
  scroll(animate("#scrollProgress", { scaleX: [0, 1] }, { ease: "linear" }));
  $$(".spectrum .band").forEach((band) => {
    scroll(animate(band, { scaleY: [0.15, 1] }, { ease: "linear" }),
      { target: $("#footer"), offset: ["start end", "end end"] });
  });
  inView(".reveal", (el) => animate(el, { opacity: [0, 1], y: [34, 0] }, spring), { amount: 0.25 });
}
$$(".cta, .ghost, .gallery-nav button").forEach((btn) => {
  hover(btn, () => { animate(btn, { scale: 1.045 }, spring); return () => animate(btn, { scale: 1 }, spring); });
  press(btn, () => { animate(btn, { scale: 0.95 }, { duration: 0.12 }); return () => animate(btn, { scale: 1 }, spring); });
});
$("#backTop").addEventListener("click", () => {
  scrollTo({ top: 0, behavior: reduced ? "auto" : "smooth" });
  setTimeout(() => $("#uid").focus(), reduced ? 0 : 650);
});

/* ---------- Tabs ---------- */
const tabPill = $("#tabPill");
function movePill(btn) {
  if (!btn) return;
  const nav = btn.parentElement.getBoundingClientRect(), r = btn.getBoundingClientRect();
  animate(tabPill, { x: r.left - nav.left - 4, width: r.width }, spring);
}
$$(".tab").forEach((btn) => btn.addEventListener("click", () => {
  $$(".tab").forEach((b) => b.classList.toggle("active", b === btn));
  movePill(btn);
  $$(".panel").forEach((p) => p.classList.toggle("active", p.id === btn.dataset.target));
  const panel = document.getElementById(btn.dataset.target);
  if (!reduced) animate(panel, { opacity: [0, 1], y: [20, 0] }, spring);
}));
requestAnimationFrame(() => movePill($(".tab.active")));
addEventListener("resize", () => movePill($(".tab.active")));

/* ---------- Animated counter ---------- */
function countUp(el, target) {
  if (reduced || target == null) { el.textContent = fmt(target); return; }
  animate(0, Number(target), {
    duration: 1.1, ease: [0.22, 1, 0.36, 1],
    onUpdate: (v) => { el.textContent = fmt(Math.round(v)); },
  });
}

/* ---------- 3D Cylinder ---------- */
const cylinder = $("#cylinder"), stage = $("#stage"), dotsBox = $("#dots");
let angle = 0, velocity = 0, count = 0, index = 0, dragging = false, lastX = 0;
const step = () => 360 / Math.max(count, 1);
function render() { cylinder.style.transform = `rotateY(${angle}deg)`; }
function syncIndex() {
  index = ((Math.round(-angle / step()) % count) + count) % count;
  $("#cylCounter").textContent = `${index + 1} / ${count}`;
  $$("button", dotsBox).forEach((d, i) => d.classList.toggle("on", i === index));
}
function spinTo(i) {
  if (!count) return;
  const target = -i * step();
  const wrapped = target + Math.round((angle - target) / 360) * 360;
  animate(angle, wrapped, { ...spring, onUpdate: (v) => { angle = v; render(); }, onComplete: syncIndex });
}
$("#cylNext").addEventListener("click", () => spinTo(Math.round(-angle / step()) + 1));
$("#cylPrev").addEventListener("click", () => spinTo(Math.round(-angle / step()) - 1));
stage.addEventListener("pointerdown", (e) => { dragging = true; lastX = e.clientX; velocity = 0; stage.setPointerCapture(e.pointerId); });
stage.addEventListener("pointermove", (e) => {
  if (!dragging) return;
  const dx = e.clientX - lastX; lastX = e.clientX;
  angle += dx * 0.32; velocity = dx * 0.32; render();
});
stage.addEventListener("pointerup", () => {
  dragging = false;
  if (!count) return;
  const snapped = Math.round((angle + velocity * 12) / step()) * step();
  animate(angle, snapped, {
    type: "spring", stiffness: 85, damping: 16, velocity: velocity * 55,
    onUpdate: (v) => { angle = v; render(); }, onComplete: syncIndex,
  });
});
const PALETTE = [
  ["#7f1d1d", "#450a0a"], ["#9a3412", "#431407"], ["#831843", "#500724"],
  ["#713f12", "#422006"], ["#365314", "#1a2e05"], ["#134e4a", "#042f2e"],
  ["#1e3a8a", "#172554"], ["#581c87", "#3b0764"], ["#701a75", "#4a044e"],
];
function buildCylinder(cards) {
  count = cards.length; angle = 0;
  const radius = Math.max(290, Math.round(108 / Math.tan(Math.PI / count)) + 46);
  cylinder.innerHTML = cards.map((c, i) => `
    <article class="cyl-card" data-icon="${c.icon}" style="transform:rotateY(${i * step()}deg) translateZ(${radius}px);
      --c1:${PALETTE[i % PALETTE.length][0]};--c2:${PALETTE[i % PALETTE.length][1]}">
      <div class="ic">${c.icon}</div><div class="lab">${esc(c.label)}</div>
      <div class="val">${esc(c.value)}</div><div class="extra">${esc(c.extra)}</div>
    </article>`).join("");
  dotsBox.innerHTML = cards.map((_, i) =>
    `<button aria-label="Card ${i + 1}" data-i="${i}"></button>`).join("");
  $$("button", dotsBox).forEach((d) =>
    d.addEventListener("click", () => spinTo(Number(d.dataset.i))));
  render(); syncIndex();
  if (!reduced) animate(0, -360, {
    duration: 1.5, ease: [0.22, 1, 0.36, 1],
    onUpdate: (v) => { angle = v; render(); },
    onComplete: () => { angle = 0; render(); syncIndex(); },
  });
}

/* ---------- Profile rendering ---------- */
function renderProfile(data) {
  const a = data.AccountInfo || {}, clan = data.ClanInfo || {}, pet = data.PetInfo || {},
        social = data.SocialInfo || {}, profile = data.ProfileInfo || {}, credit = data.CreditScoreInfo || {};
  const name = a.AccountName || "Unknown player";
  const initial = [...name.replace(/[^\p{L}\p{N}]/gu, "")][0]?.toUpperCase() || "T";
  const levelPct = Math.min(100, Math.round(((a.AccountLevel || 0) / 100) * 100));

  $("#profileCard").innerHTML = `
    <div class="profile-in">
      <div class="avatar">${esc(initial)}</div>
      <div class="profile-main">
        <div class="profile-name">${esc(name)}</div>
        <p class="profile-sub">UID <b>${esc(a.AccountId)}</b> · ${FLAGS[a.AccountRegion] || "🌍"} <b>${esc(a.AccountRegion)}</b>
          · playing since <b>${fmtDate(a.CreateAt)}</b></p>
        <div class="chips">
          <span class="chip hot">❤️ ${fmt(a.AccountLikes)} likes</span>
          ${clan.ClanName ? `<span class="chip">🛡️ ${esc(clan.ClanName)} · Lv ${esc(clan.ClanLevel)}</span>` : ""}
          ${social.Signature ? `<span class="chip">💬 ${esc(social.Signature)}</span>` : ""}
          <span class="chip">Season ${esc(a.SeasonId)}</span>
        </div>
      </div>
      <div class="level-ring">
        <div class="ring" style="--p:${levelPct}"><div class="ring-in">
          <div><div class="lv">${esc(a.AccountLevel)}</div><small>LEVEL</small></div>
        </div></div>
      </div>
    </div>`;

  const stats = [
    ["❤️", a.AccountLikes, "Profile likes"],
    ["🏆", a.BrRankPoint, `BR points · rank ${a.BrRank ?? "—"}`],
    ["⚔️", a.CsRankPoint, `CS points · rank ${a.CsRank ?? "—"}`],
    ["⭐", a.AccountEXP, "Total EXP"],
  ];
  $("#statsRow").innerHTML = stats.map(([ic, , lab]) => `
    <div class="stat"><div class="ic">${ic}</div><div class="val">0</div><div class="lab">${esc(lab)}</div></div>`).join("");
  $$("#statsRow .val").forEach((el, i) => countUp(el, stats[i][1]));

  buildCylinder([
    { icon: "👤", label: "Player", value: name, extra: `UID ${a.AccountId} · ${a.AccountRegion}` },
    { icon: "⭐", label: "Level", value: a.AccountLevel, extra: `${fmt(a.AccountEXP)} total EXP` },
    { icon: "❤️", label: "Likes", value: fmt(a.AccountLikes), extra: "profile likes from other players" },
    { icon: "🏆", label: "BR Rank", value: a.BrRank, extra: `${fmt(a.BrRankPoint)} points · best ${a.BrMaxRank ?? "—"}` },
    { icon: "⚔️", label: "CS Rank", value: a.CsRank, extra: `${fmt(a.CsRankPoint)} points · best ${a.CsMaxRank ?? "—"}` },
    { icon: "🛡️", label: "Clan", value: clan.ClanName || "No clan", extra: clan.ClanLevel ? `Level ${clan.ClanLevel} · ${clan.MemberNum}/${clan.Capacity} members` : "not in a guild" },
    { icon: "🐾", label: "Pet", value: pet.Name || `Pet #${pet.Id ?? "—"}`, extra: pet.Level ? `Level ${pet.Level} · ${fmt(pet.Exp)} EXP` : "no pet equipped" },
    { icon: "👕", label: "Loadout", value: `${(profile.Clothes || []).length} items`, extra: `avatar ${profile.AvatarId ?? "—"}` },
    { icon: "💳", label: "Credit score", value: credit.CreditScore ?? "—", extra: `last login ${fmtDate(a.LastLoginAt)}` },
  ]);

  const sections = [
    ["👤 Account", [
      ["Name", name], ["UID", a.AccountId], ["Region", `${FLAGS[a.AccountRegion] || ""} ${a.AccountRegion ?? "—"}`],
      ["Level", a.AccountLevel], ["EXP", fmt(a.AccountEXP)], ["Likes", fmt(a.AccountLikes)],
      ["Season", a.SeasonId], ["Created", fmtDate(a.CreateAt)], ["Last login", fmtDate(a.LastLoginAt)],
      ["Game version", a.ReleaseVersion],
    ]],
    ["🏆 Ranked", [
      ["BR rank", a.BrRank], ["BR points", fmt(a.BrRankPoint)], ["BR best rank", a.BrMaxRank],
      ["CS rank", a.CsRank], ["CS points", fmt(a.CsRankPoint)], ["CS best rank", a.CsMaxRank],
    ]],
    ["🛡️ Clan", clan.ClanName ? [
      ["Clan", clan.ClanName], ["Clan level", clan.ClanLevel],
      ["Members", `${clan.MemberNum ?? "—"} / ${clan.Capacity ?? "—"}`],
      ["Captain UID", clan.CaptainId], ["Clan ID", clan.ClanId],
    ] : [["Clan", "Not in a clan"]]],
    ["🐾 Pet & social", [
      ["Pet", pet.Name || (pet.Id ? `#${pet.Id}` : "—")], ["Pet level", pet.Level],
      ["Signature", social.Signature || "—"], ["Credit score", credit.CreditScore],
    ]],
    ["👕 Loadout", [
      ["Avatar ID", profile.AvatarId], ["Outfit items", (profile.Clothes || []).length],
      ["Item IDs", (profile.Clothes || []).join(", ") || "—"],
      ["Equipped skills", (profile.EquipedSkills || []).join(", ") || "—"],
    ]],
  ];
  $("#details").innerHTML = sections.map(([title, rows]) => `
    <div class="detail"><h3>${title}</h3>
      ${rows.map(([k, v]) => `<div class="row"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join("")}
    </div>`).join("");

  $("#emptyState").hidden = true;
  const box = $("#profile");
  box.hidden = false;
  if (!reduced) {
    animate("#profileCard", { opacity: [0, 1], y: [36, 0], scale: [0.98, 1] }, spring);
    animate("#statsRow .stat", { opacity: [0, 1], y: [28, 0] }, { ...spring, delay: stagger(0.07, { startDelay: 0.12 }) });
    animate("#details .detail", { opacity: [0, 1], y: [28, 0] }, { ...spring, delay: stagger(0.06, { startDelay: 0.2 }) });
  }
  box.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
}

/* ---------- API wiring ---------- */
async function api(path) {
  const resp = await fetch(path);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || `Request failed (HTTP ${resp.status})`);
  return data;
}
function wireLookup(formId, uidId, groupId, onData) {
  $(formId).addEventListener("submit", async (e) => {
    e.preventDefault();
    const uid = $(uidId).value.trim(), group = $(groupId).value;
    setIsland("busy", `Fetching UID ${uid}…`);
    try {
      const data = await api(`/get?uid=${encodeURIComponent(uid)}&region_group=${encodeURIComponent(group)}`);
      onData(data);
      setIsland("", `✓ ${data.AccountInfo?.AccountName || uid} · ${data.AccountInfo?.AccountRegion || group}`, 4500);
    } catch (err) {
      setIsland("error", err.message, 6000);
    }
  });
}
wireLookup("#searchForm", "#uid", "#regionGroup", renderProfile);
wireLookup("#jsonForm", "#jsonUid", "#jsonRegionGroup", (data) => {
  $("#jsonViewer").textContent = JSON.stringify(data, null, 2);
  const card = $("#jsonCard");
  card.hidden = false;
  if (!reduced) animate(card, { opacity: [0, 1], y: [26, 0] }, spring);
  card.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "center" });
});
$("#copyJsonBtn").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("#jsonViewer").textContent);
  setIsland("", "✓ JSON copied to clipboard", 2600);
});
$("#regionForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const uid = $("#regionUid").value.trim(), group = $("#regionCheckGroup").value;
  setIsland("busy", `Locating UID ${uid}…`);
  try {
    const data = await api(`/region?uid=${encodeURIComponent(uid)}&region_group=${encodeURIComponent(group)}`);
    $("#regionResult").innerHTML = `
      <div class="region-card">
        <div class="region-flag">${FLAGS[data.region] || "🌍"}</div>
        <div class="region-name">${esc(data.region)}</div>
        <p class="region-sub"><b>${esc(data.nickname)}</b><br>UID ${esc(data.uid)} plays on the ${esc(data.region)} server.</p>
      </div>`;
    if (!reduced) animate(".region-card", { opacity: [0, 1], scale: [0.92, 1], y: [24, 0] }, spring);
    setIsland("", `✓ ${data.nickname} · ${data.region}`, 4500);
  } catch (err) {
    setIsland("error", err.message, 6000);
  }
});
$$(".try").forEach((btn) => btn.addEventListener("click", async () => {
  setIsland("busy", "Calling API…");
  try {
    const data = await api(btn.dataset.try);
    const out = $("#tryOutput");
    out.textContent = JSON.stringify(data, null, 2);
    out.hidden = false;
    if (!reduced) animate(out, { opacity: [0, 1], y: [18, 0] }, spring);
    out.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "center" });
    setIsland("", "✓ API responded", 3000);
  } catch (err) {
    setIsland("error", err.message, 6000);
  }
}));
$("#demoBtn").addEventListener("click", () => {
  $("#uid").value = "2398839028";
  $("#regionGroup").value = "GLOBAL";
  renderProfile({
    AccountInfo: { AccountId: 2398839028, AccountName: "Ꭲᴡɪɴᴋʟᴇㅤ♡︎", AccountRegion: "PK",
      AccountLevel: 75, AccountEXP: 4645078, AccountLikes: 83297, BrRank: 324, BrRankPoint: 5038,
      BrMaxRank: 324, CsRank: 321, CsRankPoint: 99, CsMaxRank: 321, SeasonId: 54,
      CreateAt: 1601120566, LastLoginAt: 1797602892, ReleaseVersion: "OB56" },
    ClanInfo: { ClanName: "nvrㅤacceptㅤ?", ClanLevel: 7, MemberNum: 50, Capacity: 50,
      CaptainId: 1302426479, ClanId: 3106237151 },
    PetInfo: { Id: 1300000120, Level: 4, Exp: 540 },
    SocialInfo: { Signature: "TSun Studio 🔥" },
    ProfileInfo: { AvatarId: 101000015,
      Clothes: [211000342, 211001320, 203055009, 204055009, 214035012, 205055032],
      EquipedSkills: [16, 1006, 8, 1] },
    CreditScoreInfo: { CreditScore: 100 },
  });
  setIsland("", "✓ Demo profile loaded", 3500);
});

/* Island hides while scrolling down, returns on scroll up / state change */
let lastScrollY = scrollY;
addEventListener("scroll", () => {
  const y = scrollY;
  const wrap = document.querySelector(".island-wrap");
  if (y > 260 && y > lastScrollY + 6 && !island.classList.contains("busy")) wrap.classList.add("hidden");
  else if (y < lastScrollY - 6 || y <= 260) wrap.classList.remove("hidden");
  lastScrollY = y;
}, { passive: true });
