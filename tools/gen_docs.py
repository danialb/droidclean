"""Generate reference docs FROM THE CODE, so they never drift (pedido del usuario, 17 dic 2026: «documentar y
referenciar todo lo posible»; idea de cleanyourphone test_docs, F-8.4).

Writes:
  docs/referencia/MCP-HERRAMIENTAS.md  every MCP tool: risk, parameters, description
  docs/referencia/CODIGO.md            every module/function/class with its docstring summary
  docs/referencia/COMANDOS-ADB.md      every adb/shell command string droidclean sends, by module
  docs/referencia/PIEZAS-EN-CODIGO.md  piece id (F-x.y, N-XXX-NN, S-NN, D-NN, I-NN) -> file:line
  data/README.md                       data files: origin, license, counts
  GUIA.md                              only the table of tools between its <!-- tools --> marks
The public repository has no docs/ folder: there, only GUIA.md is written and checked.
Run:    .venv\\Scripts\\python -I tools\\gen_docs.py           (write)
        .venv\\Scripts\\python -I tools\\gen_docs.py --check   (exit 1 if any file is stale; used by tests)
"""
from __future__ import annotations

import ast
import asyncio
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "droidclean"
OUT = ROOT / "docs" / "referencia"
HEADER = "> **Generado por `tools/gen_docs.py` desde el código. No editar a mano**: cambiar el código y regenerar.\n"
ID_RE = re.compile(r"\b(F-\d\.\d{1,2}|N-[A-Z]{2,4}-\d{2}|S-\d{2}|D-\d{2}|I-\d{2}|T-\d\.\d{1,2}|H-\d{2}|O-\d{2}|P-\d|X-\d{2})\b")
CMD_RE = re.compile(r"""(?:shell|pm|run)\(\s*f?["']([^"']{3,})["']""")
sys.path.insert(0, str(ROOT / "src"))
from droidclean.cmdclass import OWN_TMP, WRITE_RE  # noqa: E402  (one definition for docs and viewer)


def py_files() -> list[Path]:
    files = sorted(SRC.rglob("*.py")) + [ROOT / "mcp_server" / "server.py"]
    return [f for f in files if "__pycache__" not in f.parts]


def rel(p: Path) -> str:
    return p.relative_to(ROOT).as_posix()


def first_line(doc: str | None) -> str:
    return (doc or "").strip().splitlines()[0].strip() if doc and doc.strip() else "—"


def gen_mcp() -> str:
    sys.path.insert(0, str(ROOT / "mcp_server"))
    import server  # noqa: E402  (imports the real server definition; does not start it)
    tools = asyncio.run(server.server.list_tools())
    lines = ["# Herramientas MCP de droidclean", "", HEADER,
             f"Servidor: `mcp_server/server.py` · SDK `mcp==2.3.0` · transporte stdio · **{len(tools)} herramientas**.",
             "Riesgo: **R** = solo lectura (no cambia el móvil) · **W** = cambio reversible, solo con plan aprobado o "
             "`confirm=true` · **W-ui** = mueve la pantalla (tocar, desplazar, abrir Ajustes), con `device` exacto y "
             "guardas en el núcleo; nunca cambia un interruptor (eso va por `plan_apply`) · **X** = irreversible (no hay "
             "ninguna). ARQUITECTURA §7, INFORME-adb-mcp §7.", ""]
    lines += ["| Herramienta | Riesgo | Parámetros |", "|---|---|---|"]
    for t in tools:
        d = t.model_dump()
        ann = d.get("annotations") or {}
        risk = ("R" if ann.get("read_only_hint") or ann.get("readOnlyHint") else "X" if ann.get("destructive_hint")
                else "W-ui" if ann.get("title") == "W-ui" else "W")
        props = (d.get("input_schema") or {}).get("properties", {})
        params = ", ".join(f"`{k}`" + (f"={v['default']!r}" if "default" in v else "") for k, v in props.items()) or "—"
        lines.append(f"| `{t.name}` | {risk} | {params} |")
    lines.append("")
    for t in tools:
        d = t.model_dump()
        lines += [f"## `{t.name}`", "", (d.get("description") or "—").strip(), ""]
        props = (d.get("input_schema") or {}).get("properties", {})
        for k, v in props.items():
            typ = v.get("type") or "/".join(x.get("type", "?") for x in v.get("anyOf", []))
            lines.append(f"- `{k}` ({typ})" + (f", por defecto `{v['default']!r}`" if "default" in v else ", obligatorio"))
        lines.append("")
    return "\n".join(lines)


def gen_guide(mcp_ref: str) -> str:
    """GUIA.md with the tools table taken from the generated reference (one source: the server)."""
    start, end = "<!-- tools:start -->", "<!-- tools:end -->"
    rows = []
    for line in mcp_ref.splitlines():
        if line.startswith("| `"):
            name, risk, params = (c.strip() for c in line.strip("| ").split(" | ", 2))
            out = [re.sub(r"=(None|'')$", "", p).replace("=False", "=`false`").replace("=True", "=`true`") if "=" in p
                   else p if p == "—" else f"{p} (obligatorio)" for p in params.split(", ")]
            rows.append(f"| {name} | {risk} | {', '.join(out)} |")
    text = (ROOT / "GUIA.md").read_text(encoding="utf-8")
    head, tail = text.split(start)[0], text.split(end)[1]
    return "\n".join([head + start, "| Herramienta | Riesgo | Opciones (y su valor por defecto) |", "|---|---|---|", *rows, end + tail])


def gen_code() -> str:
    lines = ["# Referencia del código", "", HEADER]
    for f in py_files():
        tree = ast.parse(f.read_text(encoding="utf-8"))
        lines += [f"## `{rel(f)}`", "", first_line(ast.get_docstring(tree)), ""]
        rows = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                kind = "clase" if isinstance(node, ast.ClassDef) else "función"
                rows.append(f"| `{node.name}` | {kind} | {node.lineno} | {first_line(ast.get_docstring(node)).replace('|', '/')} |")
                if isinstance(node, ast.ClassDef):
                    for sub in node.body:
                        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and not sub.name.startswith("__"):
                            rows.append(f"| `{node.name}.{sub.name}` | método | {sub.lineno} | "
                                        f"{first_line(ast.get_docstring(sub)).replace('|', '/')} |")
        if rows:
            lines += ["| Nombre | Tipo | Línea | Qué hace |", "|---|---|---|---|", *rows, ""]
    return "\n".join(lines)


def _render(node) -> str | None:
    """Readable text of a command argument: literal, f-string ({expr}), name ({name}) or *args."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{" + ast.unparse(v.value) + "}" for v in node.values)
    if isinstance(node, ast.Starred):
        return "*" + ast.unparse(node.value)
    if isinstance(node, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)):
        return "{" + ast.unparse(node) + "}"
    return None


def _commands_in(tree) -> list[tuple[int, str]]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("shell", "pm", "run", "raw"):
            parts = [_render(a) for a in node.args]
            if not parts or parts[0] is None or (parts[0].startswith("{") and len(parts) == 1):
                continue
            if node.func.attr == "run" and parts[0] not in ("shell", "install-multiple", "pull", "bugreport"):
                continue                      # subprocess.run & co. are not phone commands
            if node.func.attr == "run" and parts[0] != "shell":
                found.append((node.lineno, "adb " + " ".join(x for x in parts if x is not None)))
                continue
            if node.func.attr == "run":
                parts = parts[1:]
            text = " ".join(p for p in parts if p is not None)
            if len(text) >= 3:
                found.append((node.lineno, text))
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "host_run"
                and node.args and isinstance(node.args[0], ast.List)):          # PC-side adb (Wi-Fi pairing, lote 6)
            parts = [_render(e) for e in node.args[0].elts]
            found.append((node.lineno, "adb " + " ".join(p for p in parts if p) + "   (en el PC)"))
        if isinstance(node, ast.Return) and isinstance(node.value, ast.List):   # typed undo commands
            parts = [_render(e) for e in node.value.elts]
            if parts and parts[0] == "pm":
                found.append((node.lineno, " ".join(p for p in parts if p) + "   (deshacer)"))
        if (isinstance(node, ast.Return) and isinstance(node.value, ast.Tuple) and len(node.value.elts) == 2
                and isinstance(node.value.elts[1], ast.List)):                  # ("shell"|"adb", [...]) undo
            where = _render(node.value.elts[0])
            parts = [_render(e) for e in node.value.elts[1].elts]
            if where in ("shell", "adb") and parts and parts[0]:
                found.append((node.lineno, ("adb " if where == "adb" else "") + " ".join(p for p in parts if p) + "   (deshacer)"))
    return sorted(set(found))


def gen_commands() -> str:
    lines = ["# Comandos ADB que envía droidclean", "", HEADER,
             "Comandos encontrados en el código leyendo su estructura (AST): llamadas `shell(...)`, `pm(...)`, "
             "`run(\"shell\", ...)`, `raw(...)` y comandos de deshacer. "
             "**L** = lectura · **L\\*** = lectura que crea y borra su propio fichero temporal en `/data/local/tmp` · "
             "**E** = escribe o cambia algo en el móvil.", "",
             "| Módulo | Línea | Tipo | Comando |", "|---|---|---|---|"]
    for f in py_files():
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for n, cmd in _commands_in(tree):
            if WRITE_RE.search(cmd) and not OWN_TMP.search(cmd):
                kind = "E"
            else:
                kind = "L*" if OWN_TMP.search(cmd) else "L"
            lines.append(f"| `{rel(f)}` | {n} | {kind} | `{cmd.replace('|', chr(92) + '|')}` |")
    sections = SRC / "specs.py"
    tree = ast.parse(sections.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "SECTIONS":
            for k, v in ast.literal_eval(node.value).items():
                lines.append(f"| `src/droidclean/specs.py` | {node.lineno} | L | `{v.replace('|', chr(92) + '|')}` (sección `{k}`) |")
    writes = sum(1 for l in lines if "| E |" in l)
    lines.insert(4, f"**Resumen:** {sum(1 for l in lines if l.startswith('| `'))} comandos, de ellos **{writes} de escritura**, "
                    "todos en `actions.py`, `journal.py`, `reboot.py`, `tweaks.py`, `quarantine.py`, `touch.py` y `uiplan.py` (pantalla, lote 5), "
                    "y solo con plan aprobado + confirmación de la persona (D-10) o, en la pantalla, con las guardas de `touch.py`.\n")
    return "\n".join(lines) + "\n"


def gen_ids() -> str:
    hits: dict[str, list[str]] = {}
    files = py_files() + sorted((ROOT / "tools").glob("*.py")) + sorted((ROOT / "tests").glob("*.py"))
    for f in files:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            for pid in set(ID_RE.findall(line)):
                hits.setdefault(pid, []).append(f"`{rel(f)}:{n}`")
    order = lambda k: (k[0], [int(x) if x.isdigit() else x for x in re.split(r"[-.]", k)[1:]])  # noqa: E731
    lines = ["# Piezas citadas en el código", "", HEADER,
             "Cada identificador de pieza (F-x.y, N-XXX-NN), sugerencia (S-NN), decisión (D-NN), duda (I-NN) o tarea "
             "(T-x.y) que aparece en el código, con dónde. Las fichas están en `docs/FUNCIONES-A-REUTILIZAR.md`, "
             "`docs/INDICE-PIEZAS.md`, `docs/SUGERENCIAS.md`, `docs/DECISIONES.md`, `docs/INVESTIGAR.md` y `docs/TAREAS.md`.", "",
             "| Id | Dónde |", "|---|---|"]
    for pid in sorted(hits, key=order):
        lines.append(f"| {pid} | {', '.join(sorted(set(hits[pid])))} |")
    return "\n".join(lines) + "\n"


def gen_data() -> str:
    prot = json.loads((ROOT / "data" / "protected.json").read_text(encoding="utf-8"))
    pk = json.loads((ROOT / "data" / "packages.json").read_text(encoding="utf-8"))
    dropped = json.loads((ROOT / "data" / "packages_dropped.json").read_text(encoding="utf-8"))
    selftest = json.loads((ROOT / "data" / "selftest.json").read_text(encoding="utf-8"))
    ioc = json.loads((ROOT / "data" / "ioc" / "echap.json").read_text(encoding="utf-8"))
    sigs = json.loads((ROOT / "data" / "signatures.json").read_text(encoding="utf-8"))
    mvt = json.loads((ROOT / "data" / "ioc" / "mvt.json").read_text(encoding="utf-8"))
    sdk = json.loads((ROOT / "data" / "third_party" / "sdk_rules.json").read_text(encoding="utf-8"))
    uadf = ROOT / "data" / "third_party" / "uad.json"
    uad = json.loads(uadf.read_text(encoding="utf-8")) if uadf.is_file() else {"entries": []}
    uad_levels: dict[str, int] = {}
    for e in uad["entries"]:
        uad_levels[e["removal"]] = uad_levels.get(e["removal"], 0) + 1
    ioc_types: dict[str, int] = {}
    for e in ioc["entries"]:
        ioc_types[e["type"]] = ioc_types.get(e["type"], 0) + 1
    kinds: dict[str, int] = {}
    risks: dict[str, int] = {}
    for e in pk["entries"]:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
        risks[e["risk"]] = risks.get(e["risk"], 0) + 1
    origins: dict[str, int] = {}
    for row in prot["exact"].values():
        o = row["from"].split(" ")[0]
        origins[o] = origins.get(o, 0) + 1
    fmt = lambda d: ", ".join(f"{k} {v}" for k, v in sorted(d.items(), key=lambda x: -x[1]))  # noqa: E731
    uw = json.loads((ROOT / "data" / "ui_words.json").read_text(encoding="utf-8"))
    pol = json.loads((ROOT / "data" / "polarity.json").read_text(encoding="utf-8"))
    cw = json.loads((ROOT / "data" / "channel_words.json").read_text(encoding="utf-8"))
    se = json.loads((ROOT / "data" / "settings_entries.json").read_text(encoding="utf-8"))
    recipes = sorted((ROOT / "data" / "recipes").glob("*.json"))
    care = json.loads((ROOT / "data" / "care_apps.json").read_text(encoding="utf-8"))["entries"]
    bl = json.loads((ROOT / "data" / "brand_lists.json").read_text(encoding="utf-8"))
    prof = json.loads((ROOT / "data" / "profiles.json").read_text(encoding="utf-8"))
    pver: dict[str, int] = {}
    for x in prof["profiles"]:
        pver[x["verification"]] = pver.get(x["verification"], 0) + 1
    trn = json.loads((ROOT / "data" / "translations" / "nobs_es.json").read_text(encoding="utf-8"))
    unlic = sum(1 for e in pk["entries"] if e.get("unlicensed_source"))
    nwords = sum(len(w) for g in uw.values() if isinstance(g, dict) for w in g.values())
    nbrand = sum(len(v) for v in se["brand"].values())
    return "\n".join([
        "# Datos de droidclean", "", HEADER,
        "Los ficheros de esta carpeta **se generan** con scripts reproducibles que leen los proyectos de origen "
        "sin ejecutar su código (`ast.literal_eval` / `json`). No se editan a mano, salvo los marcados «a mano» en la "
        "tabla (listas cortas escritas por droidclean; cuando recogen hechos de un proyecto sin licencia, reescritos y "
        "con su fuente dentro del propio fichero).", "",
        "| Fichero | Generado por | Contenido |", "|---|---|---|",
        f"| `protected.json` | `tools/build_protected.py` | {len(prot['exact'])} exactos, {len(prot['prefixes'])} prefijos, "
        f"{len(prot['suffixes'])} sufijos, {len(prot['patterns'])} patrones, {len(prot['keywords'])} palabras, "
        f"{len(prot.get('financial_prefixes', []))} prefijos financieros, {len(prot.get('exceptions', []))} excepciones |",
        f"| `packages.json` | `tools/build_packages.py` | {len(pk['entries'])} entradas · tipos: {fmt(kinds)} · riesgo: {fmt(risks)} · "
        f"{unlic} solo como hecho de proyectos sin licencia (android-ad-cleaner, cleanyourdroid, cleanyourandroid: nombre del "
        "paquete, tipo y fuente; textos propios; nunca DISABLE por defecto, F-1.6…1.8) |",
        f"| `packages_dropped.json` | `tools/build_packages.py` | {len(dropped)} entradas del catálogo descartadas por estar protegidas (gana la protección) |",
        f"| `selftest.json` | a mano (F-4.6, I-17) | {len(selftest['candidates'])} paquetes inocuos para el autotest de ida y vuelta: "
        + ", ".join(f"`{c['package']}`" for c in selftest["candidates"]) + " (presencia por versión **sin verificar**) |",
        f"| `ioc/echap.json` | `tools/build_ioc.py` desde `ioc/echap/*.yaml` | Indicadores de stalkerware de ECHAP, **CC BY 4.0**, commit "
        f"`{ioc['commit'][:12]}` copiado el {ioc['copied']}: {len(ioc['entries'])} entradas ("
        + ", ".join(f"{k} {v}" for k, v in sorted(ioc_types.items())) + f"), {sum(len(e['packages']) for e in ioc['entries'])} paquetes, "
        f"{sum(len(e['cert_sha1']) for e in ioc['entries'])} huellas SHA-1 de certificado |",
        f"| `ioc/echap/ioc.yaml`, `watchware.yaml` | copia a mano, sin cambios (D-16) | originales de "
        "https://github.com/AssoEchap/stalkerware-indicators; atribución: «Stalkerware indicators by Echap (echap.eu.org), CC BY 4.0» |",
        f"| `third_party/uad.json` | `tools/build_uad.py` desde `..\\universal-android-debloater` + `third_party/uad_ng_lists.json` (UAD-NG, commit y fecha en el script) | Lista de Universal Android Debloater, "
        f"**GPL-3.0, solo uso local** (D-25, D-27): {len(uad['entries'])} paquetes ("
        + ", ".join(f"{k} {v}" for k, v in sorted(uad_levels.items())) + f"), {sum(1 for e in uad['entries'] if e.get('protected'))} "
        "protegidos por nuestras listas; fuente **secundaria** (nunca DISABLE por sí sola) |",
        f"| `ioc/mvt.json` | `tools/build_ioc.py` desde `ioc/mvt/*/` | Indicadores de spyware «de app» de mvt-indicators (**MIT**): "
        f"{len(mvt['entries'])} campañas, {sum(len(e['packages']) for e in mvt['entries'])} paquetes, "
        f"{sum(len(v) for e in mvt['entries'] for v in e['cert'].values())} huellas de certificado, "
        f"{sum(len(e['apk_sha256']) for e in mvt['entries'])} huellas de APK (H-24) |",
        f"| `third_party/sdk_rules.json` | `tools/build_sdk_rules.py` (ZIP de LibChecker-Rules y Blocker) | Reglas de SDK (**Apache-2.0**): "
        f"{len(sdk['native_libs'])} librerías nativas, {len(sdk['components'])} componentes, {len(sdk['prefixes'])} prefijos de clase (H-21/H-22); sus LICENSE en `third_party/licenses/` |",
        f"| `signatures.json` | `tools/build_signatures.py` (S-45, I-19) | {len(sigs['entries'])} certificados de {len({e['package'] for e in sigs['entries']})} apps conocidas, "
        "publicados por su fabricante en su web (`/.well-known/assetlinks.json`), con URL y fecha |",
        f"| `ui_words.json` | a mano (lote 5: N-ADC-03/04, N-MCP-07, F-5.8) | {nwords} palabras de pantalla en zh/en/es (rechazar, denegar "
        f"permiso, consentimiento = abortar, prohibido tocar, confirmar, interruptor general) + {len(uw['forbidden_packages'])} paquetes y "
        f"{len(uw['forbidden_activities'])} pantallas donde nunca se toca; el chino, hechos de android-ad-cleaner (sin licencia, reescrito) |",
        f"| `polarity.json` | a mano (N-ADC-32) | polaridad de interruptores en {len(pol['neg_prefix'])} idiomas: negación + palabra de anuncio = "
        "se pone en ON (protege); chino de android-ad-cleaner `tool/polarity.py` (reescrito) |",
        f"| `channel_words.json` | a mano (F-2.6, N-ADC-15) | {len([k for k in cw if k not in ('version', 'generated', 'note')])} expresiones "
        "para clasificar canales de notificación (promociones, servicio, dudosos, ID de redes de anuncios, protegidos); chino de "
        "android-ad-cleaner `channel_policy.py` (reescrito) |",
        f"| `settings_entries.json` | a mano (F-5.6, F-5.7) | {len(se['generic'])} páginas genéricas de Android + {nbrand} de "
        f"{len(se['brand'])} familias de marca ({len(se['families'])} familias, "
        f"{sum(len(v) for v in se['families'].values())} marcas) + {len(se['browsers'])} rutas de notificaciones de navegador (S-18); "
        "actividades de android-ad-cleaner `tool/entries.py` (reescritas) y rutinas de Samsung de android-cleanup (MIT); "
        "**solo estas se pueden abrir** |",
        f"| `profiles.json` | `tools/build_profiles.py` desde `..\\cleanyourphone jparedesDS\\profiles` | Perfiles de modelo de "
        f"cleanyourphone (**MIT**, F-1.13): {len(prof['profiles'])} perfiles (" + fmt(pver) + "), huella que no encaja con "
        "cadena vacía (N-CYP-10); `never` → KEEP, `ask` → ASK en el plan |",
        f"| `translations/nobs_es.json` | a mano (lote 6) | {len(trn['entries'])} traducciones al español de los textos en chino "
        "de NoBS-Android (MIT); el original se conserva |",
        f"| `recipes/*.json` | a mano (F-5.9, S-33) | {len(recipes)} recetas de pantalla declarativas (sin código, esquema cerrado en "
        "`recipes.py`): " + ", ".join(f"`{r.stem}`" for r in recipes) + "; **sin verificar en móvil real** |",
        f"| `care_apps.json` | a mano (N-UAD-11, lote 10, D-37) | {len(care)} apps de ayuda a la persona (lectores de pantalla, su "
        "voz, buscar mi móvil, SOS) con lo que se pierde sin ellas: nunca se proponen; en uso = protegidas |",
        f"| `brand_lists.json` | a mano desde android-ad-cleaner `docs/清单` (lote 9) | {len(bl['records'])} hechos por marca (menú, "
        f"interruptor, estado sin anuncios, qué conservar) y {len(bl['vocabulary'])} palabras de pantalla; referencia para "
        "recetas (proyecto sin licencia: solo el dato, textos propios) |",
        "", "## Origen y licencia de `protected.json` (entradas exactas)", "",
        "| Origen | Entradas |", "|---|---|", *[f"| {k} | {v} |" for k, v in sorted(origins.items(), key=lambda x: -x[1])], "",
        "Licencias: cleanyourphone y NoBS **MIT** (copiado con atribución); cleanyourdroid, android-adb-debloat y "
        "android-ad-cleaner **sin licencia** (solo identificadores, motivos reescritos); UAD **GPL-3.0** (solo el dato "
        "«Unsafe», D-05). Detalle en `NOTICE.md` y `docs/DECISIONES.md` D-05/D-16.", "",
        "## Regenerar", "```powershell",
        ".\\.venv\\Scripts\\python -I tools\\build_protected.py",
        ".\\.venv\\Scripts\\python -I tools\\build_packages.py",
        ".\\.venv\\Scripts\\python -I tools\\build_ioc.py",
        ".\\.venv\\Scripts\\python -I tools\\build_uad.py",
        ".\\.venv\\Scripts\\python -I tools\\build_profiles.py",
        ".\\.venv\\Scripts\\python -I tools\\gen_docs.py", "```", ""])


def outputs() -> dict[Path, str]:
    mcp_ref = gen_mcp()
    guide = {ROOT / "GUIA.md": gen_guide(mcp_ref)}
    if not (ROOT / "docs").is_dir():
        return guide
    return guide | {OUT / "MCP-HERRAMIENTAS.md": mcp_ref, OUT / "CODIGO.md": gen_code(),
            OUT / "COMANDOS-ADB.md": gen_commands(), OUT / "PIEZAS-EN-CODIGO.md": gen_ids(),
            ROOT / "data" / "README.md": gen_data()}


def main() -> int:
    check = "--check" in sys.argv
    stale = []
    for path, text in outputs().items():
        text = text.rstrip() + "\n"
        if check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(rel(path))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print(f"wrote {rel(path)} ({len(text.splitlines())} líneas)")
    if stale:
        print("stale docs (run tools/gen_docs.py):", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
