"""PDF output: a one-page customer sheet and the full report, printed by the PC's own Chrome/Edge (F-6.1, D-22).

From android-cleanup plugins/android-cleanup/skills/adware-cleanup/report/make_report.py (MIT): the
black-on-white sheet (B&W printing), the workshop branding from a shop.json with an embedded logo, the
fit script that shrinks the base font until everything fits ONE page, the headless print with a throwaway
browser profile and the page count read from the PDF. Extended for droidclean:
- the sheet is filled automatically from our scans and journal (no hand-written data.json): device,
  result, what was found and done, apps removed/disabled, checks with no problems, advice in Spanish;
- the full multi-page report.html is printed too (informe-completo.pdf);
- A4 by default (Spain), Letter optional; Spanish labels; branding optional (no shop.json = no logo);
- safer print: NO `--no-sandbox`; extensions, sync, component updates and background networking off;
  a Content-Security-Policy in the page forbids loading anything (D-07: no network);
- no browser found = the HTML stays and the person prints it by hand; never fails the report.
Writes only on the PC.
"""
from __future__ import annotations

import base64
import html
import json
import mimetypes
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .state import root

CSP = ("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; "
       "script-src 'unsafe-inline'; img-src data:\">")
PAPER = {"A4": {"page": "A4", "margin": "12mm 14mm", "w": "182mm", "h": "268mm"},
         "letter": {"page": "letter", "margin": "0.5in 0.6in", "w": "7in", "h": "9.6in"}}


def esc(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def md(v) -> str:
    """Light inline markup for cell text: **bold** and `mono`. Everything else is escaped (from make_report.py)."""
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", esc(v))
    return re.sub(r"`(.+?)`", r'<span class="mono">\1</span>', s)


def table(columns: list[dict], rows: list[list]) -> str:
    if not rows:
        return ""
    cols = "".join(f'<col style="width:{c.get("width", "auto")}">' for c in columns)
    head = "".join(f"<th>{esc(c['label'])}</th>" for c in columns)
    body = "\n".join("<tr>" + "".join(
        f'<td class="{"bold" if c.get("bold") else ""}">{md(r[i]) if i < len(r) and r[i] else "&mdash;"}</td>'
        for i, c in enumerate(columns)) + "</tr>" for r in rows)
    return f"<table><colgroup>{cols}</colgroup><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def section(title: str, body: str) -> str:
    return f'<div class="section"><div class="section-title">{esc(title)}</div>{body}</div>' if body else ""


def shop_file() -> Path:
    return root() / "shop.json"


def load_shop() -> dict:
    """Workshop details (optional): {"name", "tagline", "address", "contact", "logo"} in ~/.droidclean/shop.json."""
    f = shop_file()
    if not f.is_file():
        return {}
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: str(v)[:200] for k, v in data.items() if k in ("name", "tagline", "address", "contact", "logo")}


def logo_tag(shop: dict) -> str:
    path = shop.get("logo")
    if not path:
        return ""
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = shop_file().parent / p
    if not p.is_file() or p.stat().st_size > 2_000_000:
        return ""
    mime = mimetypes.guess_type(p.name)[0] or "image/png"
    if not mime.startswith("image/"):
        return ""
    return f'<img src="data:{mime};base64,{base64.b64encode(p.read_bytes()).decode()}" alt="" class="logo" />'


def sheet_html(d: dict, shop: dict, paper: str = "A4") -> str:
    """One-page customer sheet (layout and fit script from make_report.py, MIT)."""
    pp = PAPER.get(paper, PAPER["A4"])
    info = "".join(f'<div class="info-cell"><div class="info-label">{esc(k)}</div><div class="info-value">'
                   f'{md(v) if v else "<span class=blank></span>"}</div></div>' for k, v in d.get("info", []))
    advice = ""
    if d.get("advice"):
        items = "".join(f"<li>{md(a)}</li>" for a in d["advice"])
        advice = f'<div class="notice"><div class="notice-badge">Consejos para estar seguro</div><ul class="notice-list">{items}</ul></div>'
    alert = (f'<div class="result"><div class="notice-badge">Importante</div><div class="result-text">{md(d["alert"])}</div></div>'
             if d.get("alert") else "")
    result = (f'<div class="result"><div class="notice-badge">Resultado</div><div class="result-text">{md(d["result"])}</div></div>'
              if d.get("result") else "")
    tagline = f'<div class="brand-tagline">{esc(shop["tagline"])}</div>' if shop.get("tagline") else ""
    title = d.get("title", "Informe de limpieza del móvil")
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">{CSP}<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>
  @page {{ size: {pp['page']}; margin: {pp['margin']}; }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  html, body {{ background: #fff; color: #000; }}
  body {{ font-family: Arial, Helvetica, sans-serif; line-height: 1.3; }}
  @media screen {{ body {{ padding: 12px; }} }}
  .sheet {{ width: {pp['w']}; height: {pp['h']}; overflow: hidden; display: flex; flex-direction: column;
    font-size: var(--base, 10pt); -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  @media print {{ body {{ padding: 0; }} .sheet {{ margin: 0 auto; break-inside: avoid; }} }}
  .header {{ display: flex; align-items: center; justify-content: space-between; flex: none;
    padding-bottom: 10pt; border-bottom: 3pt solid #000; margin-bottom: 12pt; }}
  .brand {{ display: flex; align-items: center; gap: 10pt; }}
  .logo {{ width: 44pt; height: 44pt; object-fit: contain; }}
  .brand-name {{ font-size: 16pt; font-weight: 700; white-space: nowrap; }}
  .brand-tagline {{ font-size: 8pt; text-transform: uppercase; letter-spacing: 1.5pt; white-space: nowrap; }}
  .doc-info {{ text-align: right; }}
  .doc-title {{ font-size: 13pt; font-weight: 700; text-transform: uppercase; letter-spacing: 1pt; }}
  .doc-date {{ font-size: 9pt; margin-top: 3pt; white-space: nowrap; }}
  .body {{ flex: 1 1 auto; min-height: 0; overflow: hidden; display: flex; flex-direction: column; gap: 1.15em; }}
  .info {{ display: flex; border: 1.5pt solid #000; flex: none; }}
  .info-cell {{ flex: 1 1 auto; padding: 0.45em 0.8em; border-right: 1.5pt solid #000; min-width: 0; }}
  .info-cell:last-child {{ border-right: none; }}
  .info-label {{ font-size: 0.72em; font-weight: 700; text-transform: uppercase; letter-spacing: 1pt; }}
  .info-value {{ font-size: 1em; margin-top: 0.15em; white-space: nowrap; overflow: hidden; }}
  .blank {{ display: inline-block; width: 100%; border-bottom: 1pt solid #000; height: 1.05em; }}
  .section-title {{ font-size: 1.05em; font-weight: 700; text-transform: uppercase; letter-spacing: 1.5pt; margin-bottom: 0.4em; }}
  table {{ width: 100%; table-layout: fixed; border-collapse: collapse; }}
  th {{ background: #000; color: #fff; text-align: left; padding: 0.38em 0.7em; font-size: 0.85em;
    font-weight: 700; text-transform: uppercase; letter-spacing: 1pt; }}
  td {{ padding: 0.42em 0.7em; border-bottom: 1pt solid #000; vertical-align: top; overflow-wrap: anywhere; }}
  td.bold {{ font-weight: 700; }}
  .mono {{ font-family: Consolas, "Courier New", monospace; font-size: 0.92em; letter-spacing: 0.02em; }}
  .result, .notice {{ border: 3pt solid #000; padding: 1.25em 1.1em 0.85em; position: relative; margin-top: 0.5em; flex: none; }}
  .notice-badge {{ position: absolute; top: -0.85em; left: 1.1em; background: #000; color: #fff;
    padding: 0.25em 0.8em; font-size: 0.85em; font-weight: 700; text-transform: uppercase; letter-spacing: 2pt; }}
  .result-text {{ font-size: 1.05em; line-height: 1.4; }}
  .notice-list {{ padding-left: 1.2em; line-height: 1.4; }}
  .notice-list li {{ margin-bottom: 0.2em; }}
  .footer {{ flex: none; margin-top: 10pt; padding-top: 8pt; border-top: 1pt solid #000;
    display: flex; justify-content: space-between; font-size: 9pt; }}
</style></head>
<body>
<div class="sheet">
  <div class="header">
    <div class="brand">{logo_tag(shop)}<div><div class="brand-name">{esc(shop.get("name", ""))}</div>{tagline}</div></div>
    <div class="doc-info"><div class="doc-title">{esc(title)}</div><div class="doc-date">{esc(d.get("date", ""))}</div></div>
  </div>
  <div class="body">
    {f'<div class="info">{info}</div>' if info else ""}
    {alert}
    {result}
    {section("Qué encontramos y qué hicimos", table([{"label": "Área", "bold": True, "width": "20%"}, {"label": "Qué encontramos", "width": "43%"}, {"label": "Qué hicimos"}], d.get("findings")))}
    {section("Apps quitadas o desactivadas", table([{"label": "App", "bold": True, "width": "38%"}, {"label": "Por qué"}], d.get("removed")))}
    {section("Revisado: sin problemas", table([{"label": "Comprobación", "bold": True, "width": "38%"}, {"label": "Resultado"}], d.get("checked")))}
    {advice}
  </div>
  <div class="footer"><div>{esc(shop.get("address", ""))}</div><div>{esc(shop.get("contact", "") or "Hecho con droidclean")}</div></div>
</div>
<script>
(function () {{
  // Shrink the base font until the body fits the fixed sheet (one page guaranteed). From make_report.py (MIT).
  var sheet = document.querySelector(".sheet"), body = sheet.querySelector(".body");
  var size = 12;
  function set() {{ sheet.style.setProperty("--base", size + "pt"); }}
  set();
  for (var i = 0; i < 80 && body.scrollHeight > body.clientHeight + 0.5 && size > 6; i++) {{ size -= 0.1; set(); }}
}})();
</script>
</body></html>"""


ACTION_TEXT = {"disable": "desactivada", "suspend": "suspendida (el fabricante no deja desactivarla)",
               "uninstall": "guardada en cuarentena y desinstalada", "revoke": "permiso retirado",
               "appop": "permiso limitado", "standby": "casi no se despierta", "netblock": "sin Internet"}
ADVICE = ["Instala apps solo desde la tienda oficial (Play Store, Galaxy Store…).",
          "Si una web pide permiso para enviarte notificaciones, pulsa **Bloquear**.",
          "Desconfía de los «limpiadores», «aceleradores» y antivirus que no conoces: muchos son publicidad.",
          "Mantén el móvil actualizado: Ajustes > Sistema > Actualización.",
          "Ninguna app de vigilancia debe estar instalada sin que tú lo sepas."]


def sheet_data(p, when, sp: dict | None, ad: dict | None, bl: dict | None, journal_entries: list[dict],
               security: dict, perf: list[dict] | None = None) -> dict:
    """Customer-sheet content built from droidclean's own results (replaces make_report's data.json)."""
    applied = [e for e in journal_entries if e["state"] == "applied"]
    removed = [[f"`{e['package']}`", "notificaciones silenciadas" if str(e.get("target", "")).endswith("POST_NOTIFICATIONS")
                else ACTION_TEXT.get(e["action"], e["action"])]
               for e in applied if e.get("package") and e["action"] in ACTION_TEXT][:14]
    findings, checked = [], []
    if sp:
        bad = list(dict.fromkeys(a["package"] for a in sp["apps"] if a["score"] >= 6))   # one row per app, any user
        gone = len({e["package"] for e in applied if e["action"] == "uninstall" and e["package"] in bad})
        if bad:
            findings.append(["Espionaje y malware", f"{len(bad)} app(s) muy sospechosas: "
                             + ", ".join(f"`{x}`" for x in bad[:4]),
                             # N-CYD-07: the sheet only states what the journal proves; talks are not recorded anywhere
                             f"{gone} en cuarentena; el resto, por decidir contigo" if gone and gone < len(bad) else
                             "En cuarentena" if gone else "Por decidir contigo"])
        else:
            checked.append(["Espionaje y stalkerware", "Sin indicadores conocidos (ECHAP y MVT) ni señales fuertes"
                            + (f". Sin comprobar: {'; '.join(sp['not_checked'])}" if sp.get("not_checked") else "")])
        c = sp["wall"]["counts"]
        checked.append(["Origen de las apps", f"{sp['wall'].get('factory_installed', 0)} de fábrica · "
                        f"{c.get('tienda_comprobada', 0)} de tienda comprobada · {c.get('tienda_sin_comprobar', 0)} de tienda "
                        f"sin comprobar · {c.get('desconocida', 0)} instaladas fuera de tienda"])
        if not sp["device"]["findings"]:
            checked.append(["Proxy, VPN y DNS", "Nada que desvíe o vigile el tráfico"])
        else:
            findings.append(["Red", "; ".join(f["why"].rstrip(". ") for f in sp["device"]["findings"][:3]) + ".",
                             "Comprobar contigo si lo pusiste tú"])
    if ad:
        susp = [r for r in ad["suspects"] if r["score"] >= 5]
        if susp:
            findings.append(["Anuncios y adware", f"{len(susp)} app(s) con señales de adware", "Por decidir contigo, una a una"])
        else:
            checked.append(["Adware", "Ninguna app con señales fuertes de adware"])
        if ad.get("web_notification_active"):
            findings.append(["Webs con notificaciones", f"{ad['web_notification_active']} web(s) pueden enviar avisos",
                             "Bloquearlas en el navegador"])
    if bl:
        n = bl["counts"].get("DISABLE", 0) + bl["counts"].get("ASK", 0)
        if n:
            findings.append(["Apps preinstaladas", f"{n} se pueden quitar sin romper nada importante",
                             f"{sum(1 for e in applied if e['action'] in ('disable', 'suspend'))} desactivadas"])
    bad_perf = [r["what"] for r in (perf or []) if r["bad"]]
    if bad_perf:                                     # lote 8: one row only, the sheet must stay on one page
        more = f" y {len(bad_perf) - 4} más" if len(bad_perf) > 4 else ""
        findings.append(["Rendimiento y batería", f"{len(bad_perf)} problema(s) medidos: " + "; ".join(bad_perf[:4]) + more,
                         "Ver el informe completo; nada se promete sin medir antes y después"])
    elif perf:
        checked.append(["Rendimiento y batería", "Memoria, reposo, espacio y batería sin problemas medidos"])
    if security.get("verified_boot") == "green":
        checked.append(["Arranque del sistema", "Verificado (sistema sin modificar)"])
    done = len(applied)
    if not done:                                    # pure diagnosis: nothing was reviewed or changed yet (18 dic)
        for f in findings:
            f[2] = "Pendiente: se decide contigo; nada se cambia sin tu permiso"
    result = (f"Se han hecho **{done} cambios**, todos reversibles, y se ha guardado una copia del estado anterior."
              if done else
              f"Diagnóstico: hay **{len(findings)} apartado(s) con problemas**. Todavía no se ha cambiado nada: cada "
              "cambio se hace solo con tu permiso y se puede deshacer." if findings else
              "Revisión completa: no ha hecho falta cambiar nada.")
    alert = None
    if sp and sp.get("protocol"):
        alert = ("Hemos encontrado una posible **app de vigilancia**. Guarda este informe. " + sp["protocol"]["help"])
    return {"title": "Informe de limpieza del móvil", "date": f"{when:%d/%m/%Y}",
            "info": [("Fecha", f"{when:%d/%m/%Y}"), ("Móvil", f"{p.brand} {p.model}"), ("Android", p.android),
                     ("Parche de seguridad", security.get("security_patch") or "—"), ("Cliente", "")],
            "result": result, "alert": alert, "findings": findings[:8], "removed": removed, "checked": checked[:8],
            "advice": ADVICE}


def find_browser() -> str | None:
    """Chrome, Edge, Chromium or Brave on Windows, macOS or Linux (from make_report.py, MIT); None if absent."""
    env = os.environ.get("DROIDCLEAN_BROWSER")
    if env:
        return env if Path(env).is_file() else None
    for name in ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "microsoft-edge",
                 "msedge", "chrome", "brave-browser"):
        if shutil.which(name):
            return shutil.which(name)
    pf = [os.environ.get(k) for k in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
    candidates = [Path(p) / sub for p in pf if p for sub in (
        "Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe",
        "BraveSoftware/Brave-Browser/Application/brave.exe")]
    candidates += [Path("/Applications") / app for app in (
        "Google Chrome.app/Contents/MacOS/Google Chrome", "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "Chromium.app/Contents/MacOS/Chromium", "Brave Browser.app/Contents/MacOS/Brave Browser")]
    for c in candidates:
        if c.is_file():
            return str(c)
    return None


def page_count(pdf: Path) -> int:
    return page_count_bytes(pdf.read_bytes())


def page_count_bytes(data: bytes) -> int:
    counts = [int(n) for n in re.findall(rb"/Type\s*/Pages\b[^>]*?/Count\s+(\d+)", data)]
    counts += [int(n) for n in re.findall(rb"/Count\s+(\d+)[^>]*?/Type\s*/Pages\b", data)]
    return max(counts) if counts else len(re.findall(rb"/Type\s*/Page\b", data))


def print_pdf(html_path: Path, pdf_path: Path, browser: str | None = None, timeout: int = 120) -> dict:
    """Print an HTML file to PDF with headless Chrome/Edge and a throwaway profile. Never raises."""
    browser = browser or find_browser()
    if not browser:
        return {"pdf": None, "error": "no hay Chrome ni Edge: abre el .html y usa Imprimir > Guardar como PDF"}
    with tempfile.TemporaryDirectory() as profile:      # own profile: an open browser window cannot grab the job
        try:
            subprocess.run([browser, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                            "--disable-extensions", "--disable-sync", "--disable-background-networking",
                            "--disable-component-update", "--no-pings", f"--user-data-dir={profile}",
                            "--no-pdf-header-footer", "--virtual-time-budget=5000", f"--print-to-pdf={pdf_path}",
                            html_path.resolve().as_uri()],
                           capture_output=True, timeout=timeout, check=False,
                           creationflags=0x08000000 if os.name == "nt" else 0)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"pdf": None, "error": f"no se pudo imprimir: {exc}"[:200]}
    if not pdf_path.is_file() or pdf_path.stat().st_size < 200:
        return {"pdf": None, "error": "el navegador no creó el PDF: imprime el .html a mano"}
    return {"pdf": str(pdf_path), "pages": page_count(pdf_path)}
