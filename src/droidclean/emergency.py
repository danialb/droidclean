"""If the phone misbehaves or does not start after a clean-up (N-CYA-11, lote 10).

Two parts: the plain steps for the person (they need no phone, no droidclean and no Internet) and a small kit saved on
the PC after every change: restore.ps1 / restore.sh (the whole journal), rescate.ps1 (waits for a phone that is
restarting over and over and switches the last system apps back on the moment ADB answers) and LEEME-EMERGENCIA.txt.
Nothing here runs by itself: the person starts the scripts. Ideas from cleanyourphone references/recovery.md (MIT) and
the facts of cleanyourandroid RESTORE.md (no licence: own words). **Verificar** the key combinations on real phones (I-26).
"""
from __future__ import annotations

from pathlib import Path

from .journal import Journal, undo_args
from .state import root

STEPS = [
    {"title": "0. Calma", "text": "No desactives nada más ni restablezcas de fábrica. droidclean solo desactiva: casi todo se deshace."},
    {"title": "1. El móvil enciende, pero algo no va",
     "text": "Conéctalo por USB y pide a Claude que deshaga lo último (`restore`). Si no sabes qué cambio fue, `bisect_start` "
             "lo busca por mitades. Si fallan llamadas, SMS, inicio, teclado o datos, no busques: deshaz todo primero."},
    {"title": "2. Se ha quedado colgado",
     "text": "Mantén pulsado el botón de encendido 10–20 segundos. Si no responde, encendido + bajar volumen el mismo tiempo. "
             "Suelta en cuanto vibre o salga el logotipo (si sigues pulsando puede abrirse el menú de recuperación)."},
    {"title": "3. Modo seguro (arranca sin las apps instaladas)",
     "text": "Si enciende: menú de apagado, mantén el dedo sobre «Apagar» y acepta «Modo seguro». Si no llega a encender del todo: "
             "apágalo, enciéndelo y, al salir el logotipo, mantén BAJAR VOLUMEN hasta ver el escritorio. Sirve para saber si la "
             "culpa es de una app instalada; no vuelve a activar lo que se desactivó. El cable y ADB funcionan igual, así que desde "
             "ahí se puede deshacer. Para salir, reinicia."},
    {"title": "4. Se reinicia una y otra vez",
     "text": "Déjalo conectado por USB al MISMO ordenador y abre «rescate.ps1» (botón derecho › Ejecutar con PowerShell). Espera a que "
             "el móvil responda unos segundos y vuelve a activar lo último que se desactivó. Necesita que ese ordenador ya "
             "estuviera autorizado."},
    {"title": "5. Último recurso",
     "text": "Restablecer de fábrica BORRA fotos, chats y todo lo que no tenga copia. Antes, prueba un servicio técnico. Y ten a mano la "
             "cuenta de Google o de la marca: el móvil la pedirá para volver a activarse."},
]
BRAND_NOTES = {
    "xiaomi": "Xiaomi/Redmi/POCO: subir volumen + encendido abre el menú de recuperación; «Wipe data» ahí BORRA todo: no lo toques.",
    "samsung": "Samsung: el reinicio forzado es bajar volumen + encendido unos 10 segundos.",
    "oplus": "OPPO/realme/OnePlus: el reinicio forzado suele ser subir volumen + encendido unos 10 segundos.",
}
FAMILY = {"redmi": "xiaomi", "poco": "xiaomi", "oppo": "oplus", "realme": "oplus", "oneplus": "oplus"}
KIT = ("LEEME-EMERGENCIA.txt", "rescate.ps1", "restore.ps1", "restore.sh")


def steps_for(brand: str = "") -> list[dict]:
    b = (brand or "").lower()
    note = BRAND_NOTES.get(FAMILY.get(b, b))
    return STEPS + ([{"title": "De tu marca", "text": note + " (Puede cambiar según el modelo.)"}] if note else [])


def rescue_script(entries: list[dict]) -> str:
    """PowerShell for a boot loop: wait for ADB, then re-enable what is still switched off, newest first, until the
    phone accepts each one. Commands are rebuilt from the typed journal (undo_args validates the package)."""
    todo = list(dict.fromkeys(" ".join(undo_args(e["action"], e["package"], e["user"]))
                              for e in reversed(entries) if e["state"] in ("applied", "revert_failed", "pending") and e["action"] in ("disable", "suspend")))
    lines = ["# droidclean: rescate de un móvil que se reinicia solo. Vuelve a activar las apps desactivadas, la última primero.",
             "# No borra nada. Uso: botón derecho > Ejecutar con PowerShell, con el móvil conectado por USB. Ctrl+C para parar.",
             "param([string]$Serial = '', [int]$Minutes = 10)",
             "$s = @(); if ($Serial) { $s = @('-s', $Serial) }",
             "$todo = @(" + ", ".join(f"'{c}'" for c in todo) + ")",
             "$end = (Get-Date).AddMinutes($Minutes)", "$done = 0",
             "if ($todo.Count -eq 0) { Write-Host 'No hay ninguna app desactivada por droidclean: el problema es otro.'; return }",
             "foreach ($c in $todo) {", "  $ok = $false",
             "  while (-not $ok -and (Get-Date) -lt $end) {",
             "    $out = (& adb @s shell $c) -join ' '",
             "    if ($out -match 'new state: enabled|new suspended state: false') { $ok = $true; $done++; Write-Host \"Hecho: $c\" }",
             "    else { Write-Host 'Esperando a que el móvil responda...'; Start-Sleep -Seconds 1 }", "  }",
             "  if (-not $ok) { Write-Host \"Sin respuesta para: $c\" }", "}",
             "Write-Host \"$done de $($todo.Count) vueltas a activar. Reinicia el móvil y comprueba.\""]
    return "\n".join(lines) + "\n"


def kit_paths(key: str) -> dict:
    folder = root() / "devices" / key / "emergencia"
    return {n: str(folder / n) for n in KIT if (folder / n).is_file()}


def save_kit(probe) -> dict:
    """(Re)write the kit of this phone after every change or undo."""
    j = Journal(probe.device_key)
    folder: Path = j.path.parent / "emergencia"
    folder.mkdir(parents=True, exist_ok=True)
    text = "\n\n".join(f"{s['title']}\n{s['text']}" for s in steps_for(probe.brand))
    files = {"LEEME-EMERGENCIA.txt": f"droidclean: qué hacer si el móvil ({probe.brand} {probe.model}) falla\n\n{text}\n\n"
                                     f"Ficheros de esta carpeta: rescate.ps1 (paso 4), restore.ps1 y restore.sh (deshacen todo).\n",
             "rescate.ps1": rescue_script(j.entries()), **j.restore_scripts()}
    for name, body in files.items():                    # BOM: Windows PowerShell 5.1 and Notepad read the accents right
        (folder / name).write_text(body, encoding="utf-8" if name.endswith(".sh") else "utf-8-sig", newline="\n")
    return kit_paths(probe.device_key)


def guide(phone: str = "") -> dict:
    """The steps, plus the kit of one phone (or of every phone known on this PC). Needs no phone connected."""
    from .history import history, resolve
    cards = history()["phones"]
    if phone:
        key = resolve(phone)
        cards = [c for c in cards if c["phone"] == key]
    brand = (cards[0]["name"].split(" ")[0] if len(cards) == 1 else "")
    return {"steps": steps_for(brand), "kits": [{"phone": c["phone"], "name": c["name"], "still_applied": c["still_applied"],
                                                 "files": kit_paths(c["phone"])} for c in cards],
            "note": "Explícaselo a la persona paso a paso, con calma. Nunca proponer un restablecimiento de fábrica sin decir que borra todo."}
