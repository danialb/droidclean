// droidclean live viewer (S-51). Polls /api/events and /api/state; everything from the phone is inserted with
// textContent (never innerHTML). No external resources, no inline script (CSP).
"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = String(text); return e; };
  const SVG = "http://www.w3.org/2000/svg";
  const sv = (tag, attrs) => { const e = document.createElementNS(SVG, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; };
  let offset = 0, paused = false, filter = "", onlyWrites = false;
  const stats = { tools: 0, writes: 0, adb: 0, adbw: 0, err: 0 };
  const lastByTool = {};
  const MAX_ITEMS = 600;

  const time = (ts) => (ts || "").slice(11, 19);
  const short = (v, n = 90) => { const s = typeof v === "string" ? v : JSON.stringify(v); return s && s.length > n ? s.slice(0, n) + "…" : (s || ""); };
  const matches = (text) => !filter || text.toLowerCase().includes(filter);

  // ---- highlights per tool: the few lines a person wants to see -------------------------------------------
  const H = {
    device_probe: (r) => [[`${r.brand} ${r.model}`, `Android ${r.android} · ${r.rom || ""} · soporte ${r.support}`], ["usuarios", (r.users || []).length], r.locked ? ["pantalla", "bloqueada"] : null],
    device_list: (r) => (r.devices || []).map((d) => [d.serial, `${d.state} ${d.model || ""}`]),
    device_specs: (r) => [["móvil", r.summary || r.model]],
    scan_spyware: (r) => [["muralla", r.wall && r.wall.text], ...(r.apps || []).slice(0, 5).map((a) => [a.package, `${a.score} · ${a.verdict}`]), r.protocol ? ["⚠ protocolo", "posible app de vigilancia: avisar antes de quitar"] : null],
    scan_adware: (r) => [...(r.suspects || []).slice(0, 5).map((s) => [s.package, `${s.score} · ${(s.flags || []).slice(0, 2).join(", ")}`]), ["webs con notificaciones", r.web_notification_active]],
    web_notifications_guide: (r) => (r.browsers || []).map((b) => [b.name, `${b.active} webs activas`]),
    scan_bloat: (r) => [["filas", JSON.stringify(r.counts)]],
    scan_dns: (r) => [["DNS privado", r.mode || r.state], ["veredicto", r.verdict]],
    scan_health: (r) => [["veredicto", r.verdict]],
    scan_storage: (r) => [["libre", r.data && `${r.data.free_gb} GB (${r.data.free_pct} %)`], ["ficheros > 100 MB", (r.big_files || []).length], ["duplicados", (r.duplicates || []).length], ["", r.verdict]],
    scan_battery: (r) => [["batería", `${r.level} % · ${r.health} · ${r.temperature_c} °C`], ["", r.verdict]],
    scan_timeline: (r) => [["eventos", (r.events || r.opens || []).length]],
    scan_trackers: (r) => (r.apps || []).slice(0, 5).map((a) => [a.package, `${a.ads} SDK de anuncios`]),
    scan_wakeups: (r) => (r.apps || []).slice(0, 5).map((a) => [a.package, `${a.alarm_wakeups} despertares`]),
    scan_traffic: (r) => (r.findings || []).slice(0, 4).map((f) => ["", f.why]),
    install_history: (r) => (r.findings || []).slice(0, 4).map((f) => ["", f.why]),
    live_activity: (r) => (r.in_use || []).map((x) => [x.what, x.package || x.who]),
    settings_audit: (r) => [["peligrosos", r.dangerous && (r.dangerous.findings || []).length], ["cambiados por apps", r.writers && Object.keys(r.writers.changed_by_apps || {}).length]],
    adb_authorizations: (r) => (r.computers || []).map((c) => [c.computer, c.this_pc ? "este PC" : "otro ordenador"]),
    upkeep_check: (r) => [["deshechos por la actualización", (r.drifted || []).length], ["", r.advice]],
    bisect_start: (r) => [["estado", r.status], ["encendidas", (r.on_now || []).join(", ")]],
    bisect_answer: (r) => [["estado", r.status], ["culpable", r.culprit], ["", r.advice]],
    plan_apply: (r) => [["hechos", r.done], ...(r.results || []).slice(0, 8).map((x) => [x.package || x.row, x.result])],
    restore: (r) => r.dry_run ? [["simulacro: se desharían", r.count], ...(r.would_restore || []).slice(0, 6).map((x) => [x.package || x.target, x.undo])]
                              : [["deshechos", r.count], (r.failed || []).length ? ["fallaron", r.failed.join(", ")] : null],
    journal_show: (r) => [["cambios en el journal", (r.entries || []).length], ...(r.entries || []).slice(-4).map((e) => [`#${e.id} ${e.action}`, `${e.package || e.target} · ${e.state}`])],
    backup_create: (r) => [["copia de", Object.keys(r.users || {}).length + " usuario(s)"], ["sistema", r.fingerprint_id]],
    bench_snapshot: (r) => [["medida", r.label], ["memoria", r.memory && r.memory.verdict], ["espacio", r.io && r.io.verdict]],
    screen_capture: () => [["", "captura guardada en este PC (abajo a la izquierda, «Última captura real»)"]],
    tweak_list: (r) => [["ajustes del móvil", Object.keys(r.device_tweaks || {}).length], ["trucos dañinos encontrados", (r.speed_tricks_found || []).length]],
    device_verify: (r) => [["todo bien", r.ok ? "sí" : "no"], ...(r.problems || []).map((p) => ["⚠", p])],
    device_reboot: (r) => [["reinicio", r.outcome], ["tardó", r.boot_s && `${r.boot_s} s`]],
    recipe_list: (r) => (r.recipes || []).map((x) => [x.id, x.verified ? "verificada" : "sin verificar"]),
    settings_entries: (r) => [["familia", r.family], ["páginas", (r.entries || []).length]],
    open_settings: (r) => [["abierta", r.opened ? r.title || r.entry : "no"], ["menú", r.menu], r.reason ? ["", r.reason] : null],
    storage_cleanup: (r) => [["liberado", r.freed_mb != null ? `${r.freed_mb} MB` : null], ["libre ahora", r.after && `${r.after.free_gb} GB`], r.refused ? ["⛔", r.refused] : null],
    device_profile: (r) => r.profile ? [["perfil", `${r.profile.name} (${r.profile.verification})`], ["no tocar", r.profile.never], ["preguntar", r.profile.ask]] : [["", r.note]],
    bisect_abort: (r) => [["cancelado", r.aborted ? "sí" : "no"], ["", r.note || r.reason]],
    bisect_status: (r) => [["estado", r.status || (r.active ? "en marcha" : "ninguno")], ["", r.question]],
    upkeep_plan: (r) => (r.plans || []).map((p) => [p.kind, `${p.plan_id} · ${JSON.stringify(p.counts)}`]),
    ui_plan: (r) => [["plan", r.plan_id], ...(r.rows || []).map((x) => [x.row, `${x.status} · ${x.reason}`])],
    scan_channels: (r) => [["promociones", r.counts && r.counts.candidate], ["webs", r.counts && r.counts.web], ...(r.channels || []).slice(0, 4).map((c) => [c.package, `«${c.name}» (${c.kind})`]), ["excluidos", Object.entries(r.excluded || {}).map(([k, v]) => `${v} ${k}`).join(" · ")]],
    wifi_pair_qr: (r) => [["emparejamiento", r.pairing], ["página", r.page], ["caduca en", r.expires_in_s && `${r.expires_in_s} s`]],
    wifi_connect: (r) => [["conectado", r.connected ? "sí" : "no"], ["", r.reason]],
    selection_export: (r) => [["apps", r.packages], ["ajustes", r.changes], ["canales", r.channels]],
    usb_diagnose: (r) => [["USB", r.code], ["", r.hint]],
    wifi_devices: (r) => (r.devices || []).map((d) => [d.serial, d.transport]),
    popup_dismiss: (r) => [["resultado", r.result], ["", r.why], r.advice ? ["⚠", r.advice] : null],
    screen_state: (r) => [["delante", r.foreground && r.foreground.package], ["toques", r.input_ok ? "aceptados" : "rechazados"]],
    report_create: (r) => [["ficheros", (r.files || []).join(", ")]],
  };
  const generic = (r) => {
    if (!r || typeof r !== "object" || Array.isArray(r)) return [["", short(r, 160)]];
    const out = [];
    for (const k of ["refused", "error", "verdict", "advice", "reason", "result", "note"]) if (r[k]) out.push([k === "refused" || k === "error" ? "⛔" : "", short(r[k], 200)]);
    if (r.counts) out.push(["filas", Object.entries(r.counts).filter(([, v]) => v).map(([k, v]) => `${k} ${v}`).join(" · ")]);
    if (r.plan_id) out.unshift(["plan", r.plan_id]);
    return out.length ? out : [["", short(r, 160)]];
  };
  const highlights = (ev) => {
    const r = ev.result;
    if (ev.error && !(r && (r.refused || r.error))) return [["⛔", ev.error]];
    if (r && r.preview) return [["(resultado largo)", "ver la pestaña «Por herramienta»"]];
    try { return ((r && (r.refused || r.error)) ? generic(r) : (H[ev.tool] ? H[ev.tool](r) : generic(r))).filter(Boolean); }
    catch (e) { return generic(r); }
  };
  const lines = (box, rows) => { for (const [k, v] of rows) { if (v == null || v === "") continue; const d = el("div"); if (k) { d.append(el("b", null, k + ": ")); } d.append(document.createTextNode(String(v))); if (k === "⛔" || k === "⚠" || k === "⚠ protocolo") d.className = "bad"; box.append(d); } };

  // ---- timeline ----------------------------------------------------------------------------------------------
  function addTool(ev) {
    stats.tools++; if (ev.risk !== "R") stats.writes++; if (ev.error) stats.err++;
    lastByTool[ev.tool] = ev;
    const text = `${ev.tool} ${JSON.stringify(ev.args)} ${JSON.stringify(ev.result)}`;
    const li = el("li", (ev.error ? "err " : "") + ev.risk);
    li.dataset.text = text.toLowerCase(); li.dataset.write = ev.risk !== "R" ? "1" : "";
    const head = el("div", "tl-head");
    const refused = ev.result && ev.result.refused;
    head.append(el("span", "t", time(ev.ts)), el("span", "badge " + (ev.error ? "err" : ev.risk), refused ? "RECHAZADO" : ev.error ? "ERROR" : ev.risk),
                el("span", "name", ev.tool), el("span", "ms", `${ev.ms} ms`));
    li.append(head);
    const args = Object.entries(ev.args || {}).filter(([, v]) => v !== "" && v != null && !(Array.isArray(v) && !v.length)).map(([k, v]) => `${k}=${short(v, 40)}`).join("  ");
    if (args) li.append(el("div", "args", args));
    const hl = el("div", "hl"); lines(hl, highlights(ev)); li.append(hl);
    const pre = el("pre", null, JSON.stringify(ev.result, null, 1)); pre.hidden = true; li.append(pre);
    head.addEventListener("click", () => { pre.hidden = !pre.hidden; });
    applyFilter(li);
    const tl = $("timeline"); tl.prepend(li); while (tl.children.length > MAX_ITEMS) tl.lastChild.remove();
    if (ev.tool === "device_list" && ev.result && (ev.result.devices || []).length && $("device").textContent === "Sin móvil todavía") {
      const d = ev.result.devices[0]; $("device").textContent = `${(d.model || "").replace(/_/g, " ")} · ${d.state} · ${ev.result.devices.length} conectado(s)`;
    }
    if (ev.tool === "device_probe" && ev.result && ev.result.model) {
      const r = ev.result; $("device").textContent = `${r.brand} ${r.model} · Android ${r.android} · ${r.rom || ""}` + (r.locked ? " · 🔒 bloqueado" : "");
    }
    if (ev.result && ev.result.screen && ev.result.screen.switches) renderSummary(ev.result.screen, ev.result.foreground);
    renderFindings(); renderTools();
  }

  // ---- adb terminal ------------------------------------------------------------------------------------------
  function addAdb(ev) {
    stats.adb++; if (ev.rw === "E") stats.adbw++;
    const d = el("div", (ev.rw === "E" ? "E" : "") + (ev.rc ? " fail" : ""));
    d.dataset.text = ev.cmd.toLowerCase(); d.dataset.write = ev.rw === "E" ? "1" : "";
    d.append(el("span", "tt", `${time(ev.ts)} `), el("span", "badge " + (ev.rw === "L*" ? "Ls" : ev.rw), ev.rw), document.createTextNode(` ${ev.cmd}`),
             el("span", "tt", ev.rc === -2 ? "  PROHIBIDO, no se envió (D-23)" : `  (${ev.ms} ms${ev.rc ? `, código ${ev.rc}` : ""})`));
    applyFilter(d);
    const t = $("term"); const atEnd = t.scrollTop + t.clientHeight >= t.scrollHeight - 30;
    t.append(d); while (t.children.length > 1500) t.firstChild.remove();
    if (atEnd) t.scrollTop = t.scrollHeight;
  }

  // ---- phone screen redrawn from the last uiautomator read ----------------------------------------------------
  function renderScreen(ev) {
    const svg = $("screen"); svg.replaceChildren();
    const w = ev.w || 720, h = ev.h || 1600; svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const fs = Math.max(14, Math.round(h / 60));
    svg.append(sv("rect", { x: 0, y: 0, width: w, height: h, fill: "#ffffff" }));
    for (const n of ev.nodes || []) {
      const b = n.b; if (!b) continue;
      const [x1, y1, x2, y2] = b, bw = x2 - x1, bh = y2 - y1;
      if (bw <= 0 || bh <= 0 || (bw >= w - 2 && bh >= h - 2)) continue;
      const isSwitch = n.k && /Switch|Toggle|CheckBox/.test(n.c);
      if (isSwitch) {
        const tw = Math.min(bw, 90), th = Math.min(bh, 46), tx = x1 + (bw - tw) / 2, ty = y1 + (bh - th) / 2;
        svg.append(sv("rect", { x: tx, y: ty, width: tw, height: th, rx: th / 2, fill: n.on ? "#16a34a" : "#9aa3b2", opacity: n.en ? 1 : 0.4 }));
        svg.append(sv("circle", { cx: n.on ? tx + tw - th / 2 : tx + th / 2, cy: ty + th / 2, r: th / 2 - 4, fill: "#fff" }));
        continue;
      }
      if (n.pw) { svg.append(sv("rect", { x: x1, y: y1, width: bw, height: bh, rx: 6, fill: "#c0c4cc" })); const t = sv("text", { x: x1 + 12, y: y1 + bh / 2 + fs / 3, "font-size": fs, fill: "#333" }); t.textContent = "•••••• (oculto)"; svg.append(t); continue; }
      const button = /Button/.test(n.c) || (n.cl && n.t && bh < 200);
      if (button || /EditText/.test(n.c)) svg.append(sv("rect", { x: x1 + 2, y: y1 + 2, width: bw - 4, height: bh - 4, rx: 8, fill: /EditText/.test(n.c) ? "#f3f4f6" : "none", stroke: "#2563eb", "stroke-width": 2, opacity: n.en ? 1 : 0.4 }));
      else if (n.cl && !n.t) svg.append(sv("rect", { x: x1, y: y1, width: bw, height: bh, rx: 6, fill: "none", stroke: "#94a3b8", "stroke-dasharray": "6 4" }));
      if (n.t) {
        const t = sv("text", { x: button ? x1 + bw / 2 : x1 + 6, y: y1 + Math.min(bh, fs * 2) / 2 + fs / 3 + (bh > fs * 2 ? 4 : 0), "font-size": fs, fill: n.en ? "#111827" : "#9ca3af", "text-anchor": button ? "middle" : "start" });
        t.textContent = n.t.length > 48 ? n.t.slice(0, 47) + "…" : n.t; svg.append(t);
      }
    }
    if (ev.foreground && ev.foreground.package) $("fg").textContent = `${ev.foreground.package}/${ev.foreground.activity || ""}`;
  }
  function renderSummary(s, fg) {
    const box = $("screen-summary"); box.replaceChildren();
    if (fg && fg.package) $("fg").textContent = `${fg.package}/${fg.activity || ""}${fg.locked ? " · bloqueado" : ""}`;
    lines(box, [["interruptores", (s.switches || []).join(" · ")], ["botones", (s.buttons || []).slice(0, 8).join(" · ")], ["textos", (s.texts || []).slice(0, 6).join(" · ")]]);
  }

  // ---- findings, per tool, state -----------------------------------------------------------------------------
  const FINDING_TOOLS = ["device_probe", "scan_spyware", "scan_adware", "scan_channels", "web_notifications_guide", "scan_bloat", "scan_storage", "scan_battery",
    "scan_health", "scan_dns", "live_activity", "settings_audit", "adb_authorizations", "install_history", "scan_traffic", "scan_wakeups", "scan_trackers",
    "upkeep_check", "usb_diagnose", "popup_dismiss", "device_profile", "spyware_advice"];
  function card(title, ev, rows) {
    const c = el("div", "card"); c.append(el("h3", null, title)); if (ev) c.append(el("div", "meta", `${time(ev.ts)} · ${ev.ms} ms`));
    const b = el("div"); lines(b, rows); c.append(b); return c;
  }
  function renderFindings() {
    const box = $("findings"); const cards = [];
    for (const t of FINDING_TOOLS) if (lastByTool[t]) cards.push(card(t, lastByTool[t], highlights(lastByTool[t])));
    if (cards.length) box.replaceChildren(...cards);
  }
  function renderTools() {
    const box = $("tools"); const names = Object.keys(lastByTool).sort();
    box.replaceChildren(...names.map((n) => { const ev = lastByTool[n]; const c = card(n, ev, [["riesgo", ev.risk], ["argumentos", short(ev.args, 120)]]); const pre = el("pre", null, JSON.stringify(ev.result, null, 1)); c.append(pre); return c; }));
  }
  function table(head, rows) {
    const t = el("table"); const tr = el("tr"); head.forEach((h) => tr.append(el("th", null, h))); t.append(tr);
    for (const r of rows) { const row = el("tr"); r.forEach((v, i) => { const td = el("td"); if (i === 0 && v && v.status !== undefined) { td.append(el("span", "st " + v.status, v.status)); } else td.textContent = v == null ? "" : String(v); row.append(td); }); t.append(row); }
    return t;
  }
  function renderState(s) {
    if (!s || !s.device) return;
    const p = s.plan, planBox = $("plan");
    if (p) {
      planBox.replaceChildren(el("p", "muted", `${p.plan_id} · ${p.kind} · creado ${time(p.created)} · caduca ${time(p.expires)}` + (p.profile ? ` · perfil ${p.profile.id} (${p.profile.verification})` : "")),
        table(["estado", "fila", "qué", "motivo", "qué se pierde"], p.rows.map((r) => [{ status: r.status }, r.id, r.title, r.reason, r.breaks])));
    }
    const j = s.journal || [];
    if (j.length) {
      const c = s.journal_counts || {};
      $("journal").replaceChildren(el("p", "muted", `aplicados ${c.applied || 0} · deshechos ${c.reverted || 0} · fallidos ${(c.failed || 0) + (c.revert_failed || 0)} · copias ${s.backups.count}`),
        table(["estado", "#", "hora", "plan", "acción", "sobre", "cómo se deshace"], j.slice().reverse().map((e) => [{ status: e.state }, e.id, time(e.ts), e.plan, e.action, e.what, e.undo])));
    }
    const cards = [];
    const b = s.bisect;
    if (b) cards.push(card("Bisect", null, [["estado", b.status], ["paso", b.step], ["candidatas", (b.candidates || []).join(", ")], ["encendidas ahora", (b.on_now || []).join(", ")], ["culpable", b.culprit]]));
    const traps = Object.entries(s.ad_traps || {});
    cards.push(card("«✕» trampa (anuncios disfrazados)", null, traps.length ? traps.map(([k, v]) => [k, `${v.count} vez/veces → abrió ${(v.opened || []).join(", ")}`]) : [["", "ninguna detectada"]]));
    const req = Object.entries(s.required || {});
    if (req.length) cards.push(card("Paquetes que el sistema exige (Android 17)", null, req.map(([k, v]) => [k, v])));
    cards.push(card("Copias de seguridad", null, [["en el PC", s.backups.count], ["la última", s.backups.newest]]));
    $("bisect").replaceChildren(...cards);
    if (s.screenshot) { const img = $("shot"); if (img.dataset.src !== s.screenshot) { img.dataset.src = s.screenshot; img.src = s.screenshot + "?t=" + Date.now(); } img.style.display = "block"; $("shot-none").hidden = true; }
  }

  // ---- polling --------------------------------------------------------------------------------------------------
  function applyFilter(node) { const show = matches(node.dataset.text || "") && (!onlyWrites || node.dataset.write === "1"); node.style.display = show ? "" : "none"; }
  function refilter() { document.querySelectorAll("#timeline li, #term div").forEach(applyFilter); }
  function updateStats() { for (const k in stats) $("c-" + k).textContent = stats[k]; }
  async function pollEvents() {
    if (paused) return;
    try {
      const r = await fetch(`/api/events?offset=${offset}`, { cache: "no-store" });
      const data = await r.json();
      if (data.offset < offset) { $("timeline").replaceChildren(); $("term").replaceChildren(); }
      offset = data.offset;
      for (const ev of data.events) {
        if (ev.kind === "tool") addTool(ev); else if (ev.kind === "adb") addAdb(ev); else if (ev.kind === "screen") renderScreen(ev);
      }
      updateStats(); $("live").className = "dot"; $("live-text").textContent = "en directo";
    } catch (e) { $("live").className = "dot off"; $("live-text").textContent = "sin conexión con el visor"; }
  }
  async function pollState() { if (paused) return; try { renderState(await (await fetch("/api/state", { cache: "no-store" })).json()); } catch (e) { /* next round */ } }

  $("pause").addEventListener("click", () => { paused = !paused; $("pause").textContent = paused ? "Seguir" : "Pausar"; $("live").className = paused ? "dot paused" : "dot"; $("live-text").textContent = paused ? "en pausa" : "en directo"; });
  $("filter").addEventListener("input", (e) => { filter = e.target.value.trim().toLowerCase(); refilter(); });
  $("only-writes").addEventListener("change", (e) => { onlyWrites = e.target.checked; refilter(); });
  document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".tabs button").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + b.dataset.tab));
  }));
  pollEvents(); pollState();
  setInterval(pollEvents, 1000); setInterval(pollState, 2000);
})();
