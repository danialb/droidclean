"""Reports for the person, the workshop or as evidence (F-6.2, F-6.3, F-6.4, N-CYP-12, N-CYP-13, S-12, D-22).

One folder per report under ~/.droidclean/devices/<key>/reports/<timestamp>/:
  report.html   full report, printable; informe-completo.pdf from it (report_pdf.py, D-22)
  hoja-cliente.html / .pdf   ONE-page black-and-white sheet for the customer, with the workshop's
                optional branding (from android-cleanup make_report.py, MIT; report_pdf.py)
  LOG.md        every change from the journal: # | when | action | target | user | state | undo (F-6.3)
  restore.ps1 / restore.sh   undo scripts generated from the journal (F-4.4)
  antes.json    baseline from the latest backup: per user, how many apps and which were already off (F-6.4)
  quitado.md    what was removed/disabled/changed and what was KEPT and why (latest plan's KEEP/BLOCKED rows, F-6.4)
  evidence.json only when stalkerware/watchware was found: package, user, signer, APK SHA-256, install
                origin and signals, with times, to keep as proof before removing anything (S-12)
Everything goes through redaction (IPv4, MAC, IMEI, serial lines; specs.redact, N-CYP-13) and an anti-leak
check that refuses to write a file containing this phone's serial number or full build fingerprint
(N-CYP-12). Text that came from the phone is HTML-escaped. Writes only on the PC; nothing is sent anywhere.
"""
from __future__ import annotations

import html
import json
import re
from datetime import datetime

from .adb import Adb
from .device import probe
from .journal import Journal, describe_undo
from . import report_pdf
from .scan.adware import triage
from .scan.bloat import bloat_scan
from .scan.spyware import scan as spyware_scan
from .specs import redact, specs
from .state import StateError, device_dir


class LeakError(StateError):
    pass


def guard(text: str, secrets_: list[str]) -> str:
    out = redact(text)
    for s in secrets_:
        if s and len(s) >= 6 and s in out:
            raise LeakError("el informe contenía un identificador del móvil: no se escribe (N-CYP-12)")
    return out


def baseline(device_key: str) -> dict | None:
    """«Antes» (F-6.4, android-adb-debloat deliverables): the latest backup, summarised; no identifiers."""
    from .backup import latest_backup
    found = latest_backup(device_key)
    if not found:
        return None
    _path, data = found
    return {"backup_created": data.get("created"), "android_sdk": data.get("sdk"),
            "users": {u: {"installed": len(st["installed"]), "already_disabled": st["disabled"],
                          "already_suspended": st["suspended"], "uninstalled_for_user": st["uninstalled_for_user"]}
                      for u, st in data.get("users", {}).items()},
            "roles": data.get("roles", {})}


def removed_md(device_key: str, journal: Journal) -> str:
    """«Qué se quitó y por qué se conservó» (F-6.4)."""
    from .state import device_dir, read_json
    applied = [e for e in journal.entries() if e["state"] == "applied"]
    lines = ["# Qué se quitó y qué se conservó", "", "## Cambios en vigor", ""]
    lines += [f"- `{e.get('package') or e.get('target')}` — {e['action']} (desde {e['ts']}; deshacer: `{describe_undo(e)}`)"
              for e in applied] or ["- Ninguno."]
    plans = sorted((device_dir(device_key) / "plans").glob("p-*.json"), key=lambda f: f.stat().st_mtime)
    kept = []
    if plans:
        plan = read_json(plans[-1], {})
        kept = [r for r in plan.get("rows", []) if r.get("status") in ("KEEP", "BLOCKED")]
    lines += ["", "## Se conservó a propósito (último plan)", ""]
    lines += [f"- `{r['package']}` — {r['status']}: {r.get('reason', '')}" for r in kept[:200]] or ["- Nada que señalar."]
    return "\n".join(lines) + "\n"


def log_md(journal: Journal) -> str:
    rows = ["# Registro de cambios de droidclean", "",
            "| # | Cuándo | Acción | Objetivo | Usuario | Estado | Cómo deshacer |", "|---|---|---|---|---|---|---|"]
    for e in journal.entries():
        target = e.get("package") or e.get("target") or ""
        if e.get("package") and e.get("target"):
            target += f" ({e['target']})"
        rows.append(f"| {e['id']} | {e['ts']} | {e['action']} | `{target}` | {e['user']} | {e['state']} | "
                    f"`{describe_undo(e).replace('|', '/')}` |")
    if len(rows) == 4:
        rows.append("| — | — | sin cambios | — | — | — | — |")
    return "\n".join(rows) + "\n"


def _h(x) -> str:
    return html.escape(str(x if x is not None else "—"))


def _table(head: list[str], rows: list[list]) -> str:
    if not rows:
        return "<p class='muted'>Nada que mostrar.</p>"
    th = "".join(f"<th>{_h(h)}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{_h(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


CSS = """body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:2rem auto;max-width:60rem;color:#111;line-height:1.45}
h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #999}table{border-collapse:collapse;width:100%;font-size:.85rem}
th,td{border:1px solid #bbb;padding:.3rem .45rem;text-align:left;vertical-align:top}th{background:#eee}.muted{color:#555}
.alert{border:2px solid #000;padding:.6rem .8rem;margin:1rem 0}@page{size:A4;margin:14mm}
@media print{body{margin:0;max-width:none}a{color:#000}tr{break-inside:avoid}h2{break-after:avoid}}"""


def perf_checks(adb: Adb) -> list[dict]:
    """Lote 8 in the report (D-34): measured, with Android's own numbers; each row says if it is a problem.
    A reading that fails is left out (never invented)."""
    from .adb import AdbError
    from .scan import battery as bat, bench, insights, optimize
    rows = []

    def add(what, result, bad):
        rows.append({"what": what, "result": result, "bad": bool(bad)})
    try:
        o = optimize.optimize_audit(adb)
        add("Ajustes que empeoran el móvil", "; ".join(h["what"] for h in o["harmful_settings"][:4]) or "ninguno",
            o["harmful_settings"])
        if o["battery_defaults_off"]:
            add("Ahorro inteligente de Android", "; ".join(h["what"] for h in o["battery_defaults_off"]), True)
        if o["doze"].get("note"):
            add("Reposo profundo (Doze)", o["doze"]["note"], True)
        add("Apps sin usar", f"{o['unused_count']} app(s) sin abrir en {o['days']} días", o["unused_count"] >= 5)
    except (AdbError, ValueError, KeyError):
        pass
    for what, fn, key in (("Memoria", bench.memory, "verdict"), ("Gasto en reposo", bench.idle_drain, "verdict"),
                          ("Espacio y escritura", bench.io, "verdict")):
        try:
            r = fn(adb)
            extra = (f" ({r.get('screen_off_pct_per_hour')} %/h)" if what == "Gasto en reposo" and r.get("screen_off_pct_per_hour") is not None
                     else f" ({r.get('data_free_pct')} % libre, {r.get('write_latency_ms')} ms)" if what == "Espacio y escritura"
                     else f" ({r.get('available_pct')} % libre, {r.get('low_memory_kills')} cierres por memoria)" if what == "Memoria" else "")
            if r.get(key):
                add(what, r[key] + extra, re.search(r"falta|alto|poco espacio", r[key]))
        except (AdbError, ValueError, KeyError):
            pass
    try:
        b = bat.battery(adb)
        aging = b["aging"]
        txt = f"{b['temperature_c']} °C" if b.get("temperature_c") is not None else ""
        if aging.get("capacity_pct_of_design"):
            txt += f"; {aging['capacity_pct_of_design']} % de la capacidad de fábrica"
        if b["wakelocks"]["apps"]:
            w = b["wakelocks"]["apps"][0]
            txt += f"; la mantiene despierta sobre todo {w['package']} ({w['partial_min']} min)"
        add("Batería", txt.strip("; ") + ". " + "; ".join(aging["notes"]),
            (b.get("temperature_c") or 0) >= 40 or (aging.get("capacity_pct_of_design") or 100) < 80)
    except (AdbError, ValueError, KeyError):
        pass
    try:
        u = insights.update_age(adb)
        add("Actualizaciones", u["verdict"] + (f" (parche de hace {u['patch_age_days']} días)" if u["patch_age_days"] else ""),
            (u["patch_age_days"] or 0) > 180)
    except (AdbError, ValueError, KeyError):
        pass
    return rows


def build(adb: Adb, title: str = "", include_scans: bool = True, pdf: bool = True, paper: str = "A4") -> dict:
    p = probe(adb)
    serial = adb.getprop("ro.serialno")
    fingerprint = adb.getprop("ro.build.fingerprint")
    secrets_ = [serial, fingerprint, adb.serial]
    journal = Journal(p.device_key)
    when = datetime.now()
    folder = device_dir(p.device_key) / "reports" / f"{when:%Y%m%d-%H%M%S}"
    sp = spyware_scan(adb) if include_scans else None
    ad = triage(adb) if include_scans else None
    bl = bloat_scan(adb) if include_scans else None
    perf = perf_checks(adb) if include_scans else []
    sheet = specs(adb)
    parts = [f"<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'><title>{_h(title or 'Informe droidclean')}</title>"
             f"{report_pdf.CSP}<style>{CSS}</style></head><body>",
             f"<h1>{_h(title or 'Informe de limpieza y seguridad del móvil')}</h1>",
             f"<p class='muted'>Generado por droidclean el {when:%d/%m/%Y %H:%M}. Identificadores del móvil (IMEI, número de "
             "serie, MAC, IP) omitidos. Sospechas con motivos, no veredictos.</p>",
             "<h2>Móvil</h2>",
             _table(["Marca", "Modelo", "Sistema", "Android", "Parche de seguridad", "Arranque verificado"],
                    [[p.brand, p.model, p.rom, f"{p.android} (SDK {p.sdk})",
                      sheet.get("security", {}).get("security_patch"), sheet.get("security", {}).get("verified_boot")]])]
    evidence = None
    if sp:
        parts.append("<h2>Origen de las apps (muralla de confianza)</h2>")
        parts.append(f"<p>{_h(sp['wall']['text'])}</p>")
        if sp.get("protocol"):
            parts.append(f"<div class='alert'><b>Posible app de vigilancia.</b> {_h(sp['protocol']['warning'])}<br>"
                         f"{_h(sp['protocol']['help'])}</div>")
        parts.append("<h2>Apps con señales de espionaje o malware</h2>")
        parts.append(_table(["App", "Usuario", "Puntos", "Valoración", "Origen", "Motivos"],
                            [[a["package"], a["user"], a["score"], a["verdict"], a["trust"]["level"],
                              "; ".join(a["signals"])] for a in sp["apps"][:60]]))
        parts.append(_table(["Comprobación del móvil", "Resultado"],
                            [[f["why"], f"{f['points']} puntos"] for f in sp["device"]["findings"]]))
        hits = [a for a in sp["apps"] if a["score"] >= 10 or any(f["id"] in ("stalkerware", "vigilancia") for f in a["trust"]["flags"])]
        if hits:
            evidence = {"created": when.isoformat(timespec="seconds"), "ioc_source": sp["ioc_source"],
                        "apps": [{k: a.get(k) for k in ("package", "user", "uid", "score", "verdict", "first_install",
                                                         "apk_sha256", "signals", "sensitive_permissions", "recent_use")}
                                 | {"installer": a["trust"]["installer"], "initiator": a["trust"]["initiator"],
                                    "signer_sha256": a["trust"]["signer_sha256"], "flags": a["trust"]["flags"]} for a in hits]}
    if ad:
        parts.append("<h2>Anuncios y adware</h2>")
        parts.append(_table(["App", "Puntos", "Origen", "Motivos"],
                            [[r["package"], r["score"], r["source"], "; ".join(r["flags"])]
                             for r in ad["suspects"][:40]]))
        chans = [c for c in ad.get("web_notification_sites", []) if c.get("state") == "activo"]
        parts.append(_table(["Web que puede enviar notificaciones", "Navegador", "Desde"],
                            [[c["site"], c["browser_package"], c["granted"]] for c in chans[:40]]))
    if bl:
        parts.append("<h2>Apps preinstaladas que se pueden quitar</h2>")
        parts.append(_table(["App", "Qué es", "Qué se pierde", "Estado"],
                            [[r["package"], r["what"], r["breaks"], r["status"]] for r in bl["rows"] if r["status"] in ("DISABLE", "ASK")][:80]))
    if perf:
        parts.append("<h2>Rendimiento, batería y espacio (medido en este móvil)</h2>")
        parts.append(_table(["Qué", "Resultado", "¿Problema?"],
                            [[r["what"], r["result"], "sí" if r["bad"] else "no"] for r in perf]))
    parts.append("<h2>Cambios hechos y cómo deshacerlos</h2>")
    parts.append(_table(["#", "Cuándo", "Acción", "Objetivo", "Estado", "Deshacer"],
                        [[e["id"], e["ts"], e["action"], e.get("package") or e.get("target"), e["state"], describe_undo(e)]
                         for e in journal.entries()]))
    parts.append("<p class='muted'>Para deshacer sin droidclean: restore.ps1 (Windows) o restore.sh (Mac/Linux), en esta carpeta.</p>")
    parts.append("</body></html>")
    base = baseline(p.device_key)
    files = {"report.html": "\n".join(parts), "LOG.md": log_md(journal), **journal.restore_scripts(),
             "quitado.md": removed_md(p.device_key, journal),
             "hoja-cliente.html": report_pdf.sheet_html(
                 report_pdf.sheet_data(p, when, sp, ad, bl, journal.entries(), sheet.get("security", {}), perf),
                 report_pdf.load_shop(), paper)}
    if base:
        files["antes.json"] = json.dumps(base, ensure_ascii=False, indent=1)
    if evidence:
        files["evidence.json"] = json.dumps(evidence, ensure_ascii=False, indent=1)
    checked = {name: guard(text, secrets_) for name, text in files.items()}   # all or nothing: no half report
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in checked.items():
        (folder / name).write_text(text, encoding="utf-8")
    pdfs = {}
    if pdf:
        for src, out in (("hoja-cliente.html", "hoja-cliente.pdf"), ("report.html", "informe-completo.pdf")):
            pdfs[out] = report_pdf.print_pdf(folder / src, folder / out)
        sheet_pdf = pdfs["hoja-cliente.pdf"]
        if sheet_pdf.get("pages", 1) != 1:
            sheet_pdf["warning"] = "la hoja del cliente ocupa más de una página: acorta los textos"
    return {"folder": str(folder), "files": sorted(checked) + [k for k, v in pdfs.items() if v.get("pdf")],
            "evidence": bool(evidence), "pdf": pdfs,
            "branding": "con datos del taller" if report_pdf.load_shop() else
                        f"sin datos del taller (opcional: {report_pdf.shop_file()})",
            "note": "Si no hay PDF, abre el .html y usa Imprimir > Guardar como PDF."}
