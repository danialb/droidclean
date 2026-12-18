"""Is an adb command a READ or a WRITE on the phone? One definition used by the generated docs
(tools/gen_docs.py -> docs/referencia/COMANDOS-ADB.md) and by the live viewer (viewer.py, S-51)."""
from __future__ import annotations

import re

WRITE_RE = re.compile(r"\bpm (disable-user|disable|enable|uninstall|install|suspend|unsuspend|clear|revoke|grant)\b|"
                      r"\bsettings (put|delete)\b|\bappops set\b|\breboot\b|\binput (tap|swipe|text|keyevent)\b|"
                      r"\bam (start|force-stop|set-standby-bucket)\b|\bcmd package (install|uninstall)|\brm\b|"
                      r"\bset-package-networking-enabled\b|\bset-chain3-enabled\b|\bsuspend-quarantine\b|\bset-distracting-restriction\b|\bnetpolicy (add|remove|set)\b|\bcmd package compile\b|\bdevice_config (put|delete)\b|\bsm idle-maint run\b|"
                      r"\bsensor_privacy (enable|disable)\b|\bpm art cleanup\b|\bpm trim-caches\b|\b(set|clear)-permission-flags\b|\bairplane-mode (enable|disable)\b|\bapp_hibernation set-state\b|\bdeviceidle whitelist [+\-]|\bwm (size|density|\{[^}]*\}) (?!2>)\S|^adb install")
OWN_TMP = re.compile(r"rm -f (\{remote\}|/data/local/tmp/droidclean)")


def kind(command: str) -> str:
    """"E" writes/changes something on the phone, "L*" reads but creates and removes its own temp file, "L" reads."""
    if WRITE_RE.search(command) and not OWN_TMP.search(command):
        return "E"
    return "L*" if OWN_TMP.search(command) else "L"


# D-23 / CLAUDE.md rules 5 and 13 / F-8.3: commands the adb shell user CAN run and droidclean never sends.
# adb.py checks every command against this list before running it (last line of defence: no module,
# tool or recipe can get one through), and tests/test_core.py::TestSimulation replays a whole MCP
# session and fails if one ever reaches the (fake) phone.
FORBIDDEN = (
    (re.compile(r"\bpm clear(?![-\w])"), "pm clear borra los datos de la app"),
    (re.compile(r"\blogcat\b[^;|&]*\s(-c|--clear)\b"), "logcat -c destruye pruebas (regla 13)"),
    (re.compile(r"\badvanced_protection set"), "no se cambia la Protección avanzada (D-23)"),
    (re.compile(r"\b(clear-role-holders|set-bypassing-role-qualification)\b"), "los roles nunca se vacían (D-23)"),
    (re.compile(r"\bdpm\b[^;|&]*\b(set|remove)-(device|profile)-owner\b|\bremove-active-admin\b"),
     "los administradores y propietarios del dispositivo no se tocan por ADB (D-23)"),
    (re.compile(r"\buninstall-system-updates\b"), "quita actualizaciones sin vuelta atrás (D-23, H-33)"),
    (re.compile(r"\b(wipe-data|factory-reset|factory_reset|MASTER_CLEAR)\b|--wipe\b|\brecovery --wipe"),
     "borrado de fábrica"),
    (re.compile(r"\breboot\s+(recovery|bootloader|fastboot|sideload|sideload-auto-reboot|edl|download)\b"),
     "solo reinicio normal (reboot.py)"),
    (re.compile(r"\bsm (format|partition|forget)\b"), "formatea o pierde almacenamiento"),
    (re.compile(r"\b(pm|cmd user) remove-user\b|\bcmd user remove\b"), "borrar un usuario borra sus datos"),
    (re.compile(r"\bpm reset-permissions\b"), "reinicia los permisos de todas las apps"),
    (re.compile(r"\b(pm|cmd package) uninstall\b(?![^;|&]*\s-k\b)"), "desinstalar siempre con -k (cuarentena, regla 5)"),
    (re.compile(r"\b(pm|cmd package) uninstall\b[^;|&]*--user all\b"), "nunca para todos los usuarios"),
    # lote 8, INFORME-OPTIMIZACION §3 (X-NN): «speed tricks» that are placebo or harmful
    (re.compile(r"\bam kill-all\b"), "matar todas las apps no acelera nada (X-01)"),
    (re.compile(r"\b(cmd )?deviceidle disable\b"), "apagar Doze gasta batería (X-10)"),
    (re.compile(r"drop_caches|/proc/sys/vm/"), "trucos de kernel: necesitan root y no ayudan (X-02)"),
    (re.compile(r"\bdeviceidle force-idle\b"), "herramienta de prueba, no ahorra (X-11)"),
    (re.compile(r"\bdevice_config (set_sync_disabled_for_tests|reset)\b"), "bloquear o reiniciar device_config afecta a todo el sistema (O-26)"),
    (re.compile(r"\blogcat\b[^;|&]*\s-G\b"), "cambiar el tamaño del registro (X-13)"),
    (re.compile(r"\bthermalservice override-status\b"), "falsear la temperatura es peligroso (X-16)"),
    (re.compile(r"\b(cmd package|pm) compile\b[^;|&]*(\s-a\b|-m everything|--reset -a)"),
     "recompilar o borrar el código de todas las apps a la vez: calor, espacio y nada de ganancia (X-05, X-06)"),
)


OWN_RM = re.compile(r"\brm -f /data/local/tmp/droidclean[\w-]*\.(xml|png|txt)(?=$|[\s;|&])")


def forbidden(command: str) -> str | None:
    """Why this command must never be sent (D-23), or None. Own temp files are the only allowed `rm`."""
    for rx, why in FORBIDDEN:
        if rx.search(command):
            return why
    rest = OWN_RM.sub(" ", command)          # its own temp file is the only thing it may remove
    if re.search(r"(^|[\s;|&(`])(rm|rmdir|unlink|shred)\s", rest) or re.search(r"\bfind\b[^;|&]*\s-delete\b", rest):
        return "droidclean no borra ficheros del móvil (solo su propio temporal)"
    return None
