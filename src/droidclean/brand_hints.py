"""What each maker asks for before it accepts changes from a computer (F-0.14, lote 10).

Xiaomi/Redmi/POCO keep a second switch, «USB debugging (Security settings)»; its state can be read beforehand in
`persist.security.adbinput` (1 = on), so the person is told BEFORE anything fails. OPPO/realme/OnePlus have «Disable
permission monitoring»: nothing readable says whether it is on, so it is only suggested after a refusal.
# from cleanyourphone tools/brand_text.py (MIT): the property, the codes and the two pieces of advice, reworded.
Reads only.
"""
from __future__ import annotations

XIAOMI = {"xiaomi", "redmi", "poco"}
OPLUS = {"oppo", "realme", "oneplus"}
DEV = "Ajustes › Opciones de desarrollador"

XIAOMI_TEXT = ("Los Xiaomi, Redmi y POCO rechazan muchos cambios desde el ordenador hasta encender un segundo interruptor: "
               f"en el móvil, {DEV} › «Depuración USB (ajustes de seguridad)», y aceptar el aviso (lo hace la persona).")
OPLUS_TEXT = ("Los OPPO, realme y OnePlus pueden rechazar cambios mientras vigilan los permisos: en el móvil, "
              f"{DEV} › activar «Desactivar supervisión de permisos», y repetir. Al terminar, conviene dejarlo como estaba.")


def _brands(probe) -> set[str]:
    return {probe.brand.lower(), (probe.props.get("manufacturer") or "").lower()}


def before_changes(probe) -> list[str]:
    """Known blockers that can be READ before trying anything. An unreadable or empty value also warns: on these
    phones the property only exists once the switch was touched (**verificar** on the Redmi 9C, I-26)."""
    if _brands(probe) & XIAOMI and (probe.props.get("adbinput") or "") != "1":
        return [XIAOMI_TEXT]
    return []


def after_refusal(probe) -> str:
    """Advice when the phone ignored or refused a change; '' if this brand has no known trap."""
    if _brands(probe) & XIAOMI:
        return "" if (probe.props.get("adbinput") or "") == "1" else XIAOMI_TEXT
    return OPLUS_TEXT if _brands(probe) & OPLUS else ""
