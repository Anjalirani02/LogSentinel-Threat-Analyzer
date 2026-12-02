"use strict";
const $ = id => document.getElementById(id);
const IPR = "((?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)|[0-9a-fA-F:]{3,39})";
const SYS = /^([A-Z][a-z]{2})\s+(\d{1,2})\s(\d\d):(\d\d):(\d\d)\s+\S+\s+sshd?(?:\[\d+\])?:\s+(.*)$/;
const ISO = /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)\S*\s+\S+\s+sshd?(?:\[\d+\])?:\s+(.*)$/;
const FAIL = new RegExp("Failed \\S+ for (?:invalid user )?(\\S+) from " + IPR);
const OKR = new RegExp("Accepted \\S+ for (\\S+) from " + IPR);
const WEB = /^(\S+) \S+ \S+ \[(\d\d)\/(\w{3})\/(\d{4}):(\d\d):(\d\d):(\d\d) [^\]]+\] "([A-Z]+) (\S+)[^"]*" (\d{3})/;
const LOGIN = /login|signin|auth|wp-login|admin|xmlrpc/i;
const MON = "JanFebMarAprMayJunJulAugSepOctNovDec";
const SEV = {Critical: 0, High: 1, Medium: 2, Low: 3};
const esc = s => String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmtT = t => new Date(t).toISOString().slice(0, 16).replace("T", " ");

let rawText = "", events = [], totalLines = 0, summary = [], charts = {}, reportTxt = "";

/* ---------- Parsing ---------- */
function parseLine(line, fmt, year) {
  let m;
  if (fmt !== "web") {
    let ts, msg;
    if ((m = SYS.exec(line))) {
      const mo = MON.indexOf(m[1]) / 3;
      if (mo < 0) return null;
      ts = Date.UTC(year, mo, +m[2], +m[3], +m[4], +m[5]);
      if (ts > Date.now() + 864e5) ts = Date.UTC(year - 1, mo, +m[2], +m[3], +m[4], +m[5]);
      msg = m[6];
    } else if ((m = ISO.exec(line))) {
      ts = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]); msg = m[7];
    }
    if (msg) {
      let g = FAIL.exec(msg); if (g) return {ts, ip: g[2], user: g[1], status: "FAIL", src: "ssh"};
      g = OKR.exec(msg);      if (g) return {ts, ip: g[2], user: g[1], status: "SUCCESS", src: "ssh"};
      return null;
    }
  }
  if (fmt !== "ssh" && (m = WEB.exec(line)) && m[8] === "POST" && LOGIN.test(m[9])) {
    const mo = MON.indexOf(m[3]) / 3; if (mo < 0) return null;
    const ts = Date.UTC(+m[4], mo, +m[2], +m[5], +m[6], +m[7]), c = +m[10];
    if (c === 401 || c === 403) return {ts, ip: m[1], user: "-", status: "FAIL", src: "web"};
    if (c === 200 || c === 301 || c === 302) return {ts, ip: m[1], user: "-", status: "SUCCESS", src: "web"};
  }
  return null;
}
function parseAll() {
  const lines = rawText.split(/\r?\n/), fmt = $("fmt").value, y = new Date().getFullYear();
  totalLines = lines.length; events = [];
  for (const l of lines) { const e = l.trim() && parseLine(l.trim(), fmt, y); if (e) events.push(e); }
}

/* ---------- Detection ---------- */
function detect(thr, winMin) {
  const W = winMin * 60000, by = {}, ok = {};
  for (const e of events) { const m = e.status === "FAIL" ? by : ok; (m[e.ip] = m[e.ip] || []).push(e); }
  const out = [];
  for (const ip in by) {
    const g = by[ip], t = g.map(e => e.ts).sort((a, b) => a - b);
    let best = 0, lo = 0;
    for (let hi = 0; hi < t.length; hi++) { while (t[hi] - t[lo] >= W) lo++; best = Math.max(best, hi - lo + 1); }
    const later = (ok[ip] || []).filter(s => s.ts >= t[0]);
    const cnt = {}; g.forEach(e => cnt[e.user] = (cnt[e.user] || 0) + 1);
    const users = Object.keys(cnt), flagged = best >= thr;
    let sev = "Low", type = "Isolated failures";
    if (flagged) {
      type = users.length >= 5 ? "Password spraying / user enumeration" : "Brute-force";
      sev = best >= 3 * thr ? "High" : "Medium";
      if (later.length) sev = "Critical";
    }
    out.push({ip, failures: g.length, burst: best, users: users.length, top: users.sort((a, b) => cnt[b] - cnt[a])[0],
      first: t[0], last: t[t.length - 1], flagged, sev, type, comp: [...new Set(later.map(s => s.user))].join(", ")});
  }
  return out.sort((a, b) => SEV[a.sev] - SEV[b.sev] || b.failures - a.failures);
}

/* ---------- Reports ---------- */
function buildReport(thr, win) {
  if (!events.length) return "";
  const f = summary.filter(s => s.flagged), fails = events.filter(e => e.status === "FAIL");
  const ts = events.map(e => e.ts);
  const minTs = ts.reduce((a, b) => a < b ? a : b);
  const maxTs = ts.reduce((a, b) => a > b ? a : b);
  const L = ["=".repeat(64), "  THREAT REPORT - BRUTE-FORCE LOG ANALYSIS", "=".repeat(64),
    "Generated      : " + fmtT(Date.now()) + " UTC",
    "Log period     : " + fmtT(minTs) + " -> " + fmtT(maxTs),
    "Rule           : >= " + thr + " failures from one IP within " + win + " min", "",
    "Auth events    : " + events.length, "Failed logins  : " + fails.length,
    "Flagged IPs    : " + f.length, "Critical (success after failures): " + summary.filter(s => s.sev === "Critical").length,
    "", "FLAGGED IPs", "-".repeat(64)];
  for (const r of f) {
    L.push("[" + r.sev.toUpperCase().padEnd(8) + "] " + r.ip.padEnd(40) + " fails=" + r.failures + " burst=" + r.burst + " users=" + r.users);
    L.push("           " + r.type + "; " + fmtT(r.first) + " -> " + fmtT(r.last));
    if (r.comp) L.push("           !! LOGIN SUCCEEDED AFTER FAILURES for: " + r.comp);
  }
  L.push("", "RECOMMENDATIONS", "-".repeat(64),
    "1. Block flagged IPs (firewall, ufw deny from <ip>, fail2ban).",
    "2. Reset credentials and review sessions for accounts marked compromised.",
    "3. Disable SSH password auth (use keys), disable root login, enable MFA.",
    "4. Install fail2ban to auto-ban repeat offenders; rate-limit login endpoints.");
  return L.join("\n");
}
const csvCell = v => '"' + String(v).replace(/"/g, '""') + '"';
function makeFile(kind) {
  const f = summary.filter(s => s.flagged);
  if (kind === "txt") return ["threat_report.txt", reportTxt];
  if (kind === "block") return ["blocklist.txt", f.map(r => r.ip).join("\n")];
  if (kind === "json") return ["threat_report.json", JSON.stringify({generated: new Date().toISOString(),
    rule: {threshold: +$("thr").value, window_min: +$("win").value}, total_events: events.length, flagged_ips: f}, null, 2)];
  const h = ["ip","severity","failures","burst","distinct_users","top_user","first_seen","last_seen","attack_type","compromised"];
  return ["flagged_ips.csv", [h.join(",")].concat(f.map(r => [r.ip, r.sev, r.failures, r.burst, r.users, r.top,
    fmtT(r.first), fmtT(r.last), r.type, r.comp].map(csvCell).join(","))).join("\n")];
}

/* ---------- Rendering ---------- */
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
function mk(id, type, labels, data, opt = {}) {
  if (charts[id]) charts[id].destroy();
  const txt = css("--muted"), grid = css("--line");
  charts[id] = new Chart($(id), {type, data: {labels, datasets: [{data, backgroundColor: opt.colors || css("--accent"),
    borderColor: opt.line || css("--accent"), fill: opt.fill, tension: .25, pointRadius: 0, borderRadius: 4}]},
    options: {responsive: true, maintainAspectRatio: false, indexAxis: opt.axis || "x", plugins: {legend: {display: false}},
      scales: {x: {ticks: {color: txt, maxTicksLimit: 8}, grid: {color: grid}}, y: {ticks: {color: txt}, grid: {color: grid}, beginAtZero: true}}}});
}
function draw() {
  const thr = +$("thr").value, win = +$("win").value;
  summary = detect(thr, win);
  const fails = events.filter(e => e.status === "FAIL"), flagged = summary.filter(s => s.flagged), crit = summary.filter(s => s.sev === "Critical");
  $("empty").classList.toggle("hide", events.length > 0);
  $("dash").classList.toggle("hide", !events.length);
  if (!events.length) { if (rawText) $("empty").textContent = "Parsed " + totalLines.toLocaleString() + " lines but found no login events. Try another format setting."; return; }

  $("kpis").innerHTML = [["Lines parsed", totalLines], ["Failed logins", fails.length], ["Attacking IPs", flagged.length],
    ["Critical (breach likely)", crit.length], ["Successful logins", events.length - fails.length]]
    .map(k => '<div class="card kpi"><b>' + k[1].toLocaleString() + "</b><span>" + k[0] + "</span></div>").join("");
  const al = $("alert"); al.classList.toggle("hide", !crit.length);
  al.innerHTML = "🚨 <b>Possible compromise:</b> " + crit.map(r => esc(r.ip) + " logged in as <b>" + esc(r.comp) + "</b> after failed attempts").join("; ");

  const col = {Critical: css("--crit"), High: css("--high"), Medium: css("--med"), Low: css("--low")}, top = summary.slice(0, 10);
  mk("cIps", "bar", top.map(r => r.ip), top.map(r => r.failures), {axis: "y", colors: top.map(r => col[r.sev])});

  if (fails.length) {
    const ts = fails.map(e => e.ts);
    const tsMin = ts.reduce((a, b) => a < b ? a : b);
    const tsMax = ts.reduce((a, b) => a > b ? a : b);
    const span = (tsMax - tsMin) / 36e5;
    const step = span < 2 ? 6e4 : span < 12 ? 3e5 : span < 168 ? 36e5 : 864e5, b = {};
    ts.forEach(t => { const k = Math.floor(t / step) * step; b[k] = (b[k] || 0) + 1; });
    const ks = Object.keys(b).map(Number).sort((x, y) => x - y);
    mk("cTime", "line", ks.map(fmtT), ks.map(k => b[k]), {fill: true, colors: css("--accent") + "44"});
  }
  const uc = {}; fails.forEach(e => { if (e.user !== "-") uc[e.user] = (uc[e.user] || 0) + 1; });
  const us = Object.entries(uc).sort((a, b) => b[1] - a[1]).slice(0, 10);
  mk("cUsers", "bar", us.map(u => u[0]), us.map(u => u[1]), {colors: css("--high")});
  const hr = Array(24).fill(0); fails.forEach(e => hr[new Date(e.ts).getUTCHours()]++);
  mk("cHours", "bar", hr.map((_, i) => i), hr);

  drawTable();
  reportTxt = buildReport(thr, win); $("report").textContent = reportTxt;
}
function drawTable() {
  const rows = $("all").checked ? summary : summary.filter(s => s.flagged), tb = $("tbl").tBodies[0];
  tb.innerHTML = "";
  for (const r of rows) {
    const tr = tb.insertRow();
    [r.ip, null, r.failures, r.burst, r.users, r.top, fmtT(r.first), fmtT(r.last), r.type, r.comp || "-"].forEach((v, i) => {
      const td = tr.insertCell();
      if (i === 1) { const s = document.createElement("span"); s.className = "badge " + r.sev; s.textContent = r.sev; td.appendChild(s); }
      else td.textContent = v;
    });
    tr.onclick = () => {
      const ev = events.filter(e => e.ip === r.ip).sort((a, b) => a.ts - b.ts);
      $("detailHead").textContent = ev.length + " events from " + r.ip + (ev.length > 300 ? " (first 300 shown)" : "");
      $("detail").textContent = ev.slice(0, 300).map(e => fmtT(e.ts) + "  " + e.status.padEnd(8) + " user=" + e.user + "  [" + e.src + "]").join("\n");
    };
  }
  if (!rows.length) tb.insertRow().insertCell().textContent = "No IPs crossed the threshold. Try lowering it.";
}

/* ---------- Sample data ---------- */
function sampleLog() {
  let s = Date.now() | 0; const rnd = () => { s = (s + 0x6D2B79F5) | 0; let t = Math.imul(s ^ s >>> 15, 1 | s); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; };
  const ri = (a, b) => a + Math.floor(rnd() * (b - a + 1)), pick = a => a[Math.floor(rnd() * a.length)];
  const base = Math.floor(Date.now() / 36e5) * 36e5 - 20 * 36e5, out = [];
  const add = (t, msg) => { const d = new Date(t);
    out.push([t, MON.substr(d.getUTCMonth() * 3, 3) + " " + String(d.getUTCDate()).padStart(2) + " " + d.toISOString().slice(11, 19) + " web01 sshd[" + ri(1000, 30000) + "]: " + msg]); };
  const common = ["root","admin","test","oracle","ubuntu","postgres","ftpuser","git","pi","user"];
  const atk = {"185.220.101.4": 260, "45.155.205.233": 140, "103.76.22.18": 90, "91.240.118.50": 45};
  for (const ip in atk) { const st = base + ri(0, 900) * 6e4;
    for (let i = 0; i < atk[ip]; i++) { const u = pick(common);
      add(st + i * ri(1, 4) * 1e3, "Failed password for " + (u === "root" || u === "ubuntu" ? "" : "invalid user ") + u + " from " + ip + " port " + ri(30000, 60000) + " ssh2"); } }
  const sp = base + 9 * 36e5;
  for (let i = 0; i < 30; i++) add(sp + i * 3e3, "Failed password for invalid user user" + i + " from 203.0.113.77 port " + ri(30000, 60000) + " ssh2");
  for (let i = 0; i < 12; i++) add(sp + 12e4 + i * 5e3, "Failed password for admin from 198.51.100.23 port " + ri(30000, 60000) + " ssh2");
  add(sp + 18e4, "Accepted password for admin from 198.51.100.23 port 51999 ssh2");
  for (let i = 0; i < 40; i++) { const t = base + ri(0, 1200) * 6e4, [u, ip] = pick([["alice","10.0.0.5"],["bob","10.0.0.8"],["deploy","10.0.0.20"]]);
    if (rnd() < .15) add(t, "Failed password for " + u + " from " + ip + " port " + ri(30000, 60000) + " ssh2");
    add(t + 1e4, "Accepted publickey for " + u + " from " + ip + " port " + ri(30000, 60000) + " ssh2"); }
  return out.sort((a, b) => a[0] - b[0]).map(x => x[1]).join("\n");
}

/* ---------- Events ---------- */
function load(text) { rawText = text; parseAll(); draw(); }
$("file").onchange = async e => { const t = await Promise.all([...e.target.files].map(f => f.text())); if (t.length) load(t.join("\n")); };
$("sample").onclick = () => { try { $("file").value = ""; } catch (_) { $("file").type = "text"; $("file").type = "file"; } load(sampleLog()); };
$("fmt").onchange = () => { if (rawText) load(rawText); };
$("all").onchange = drawTable;
for (const id of ["thr", "win"]) $(id).oninput = () => { $(id + "V").textContent = $(id).value; if (events.length) draw(); };
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => events.length && requestAnimationFrame(draw));

/* Downloads: plain Blob + anchor, works when the page is opened locally */
document.querySelectorAll("[data-dl]").forEach(b => b.onclick = () => {
  const [filename, data] = makeFile(b.dataset.dl);
  const type = filename.endsWith(".json") ? "application/json" : filename.endsWith(".csv") ? "text/csv" : "text/plain";
  const url = URL.createObjectURL(new Blob([data], {type}));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener noreferrer";
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});