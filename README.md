# droidclean

Limpia y protege móviles Android por **ADB** (cable USB o Wi-Fi), **sin root y sin instalar nada en el móvil**: anuncios, adware, apps espía, malware de fábrica, apps de relleno, rastreadores y permisos abusivos.

Lo maneja **Claude** a través de un servidor MCP: tú le hablas en español, él revisa el móvil con 104 herramientas, te explica lo que encuentra y **no cambia nada hasta que tú lo apruebas**. Un visor en vivo enseña cada paso.

*Cleans and protects Android phones over ADB, driven by Claude through MCP. No root, nothing installed on the phone, every change needs approval and can be undone. Docs in Spanish.*

📖 **[Guía completa: instalación, las 104 herramientas y todas sus opciones](GUIA.md)** · 🔧 **[Cómo funciona por dentro](COMO-FUNCIONA.md)**

![Visor en vivo con el móvil simulado](demo/simulado/visor-actividad.png)

## Qué hace

- **Anuncios y adware**: qué app abre webs sola, qué webs mandan avisos, anuncios del propio fabricante.
- **Espías y estafas**: apps de vigilancia, accesibilidad sospechosa, control remoto, desvío de llamadas.
- **Malware de fábrica** en móviles baratos.
- **Apps de relleno y permisos**: qué sobra, qué se pierde al quitarlo y qué app sabe demasiado.
- **Batería, espacio y velocidad**: mide antes y después; si limpiar no va a ayudar, lo dice.
- **Deshacer**: cada cambio queda apuntado y se puede revertir, también sin droidclean.

## Empezar

Hacen falta Python 3.10+, [adb](GUIA.md#instalar-adb) y [Claude Code](https://code.claude.com/docs). En PowerShell:

```powershell
git clone https://github.com/danialb/droidclean
cd droidclean
py -3 -m venv .venv
.\.venv\Scripts\python -m pip install mcp==2.3.0
claude mcp add droidclean -- "$PWD\.venv\Scripts\python.exe" "$PWD\mcp_server\server.py"
```

Activa la **depuración USB** en el móvil ([cómo se hace](GUIA.md#4-preparar-el-móvil-una-vez)), conéctalo y habla con Claude.

## Lo que más se usa

| Dile a Claude | Herramientas |
|---|---|
| «¿Qué móvil es y cómo está?» | `device_probe`, `device_specs`, `scan_health` |
| «Salen anuncios solos, ¿quién es?» | `scan_adware`, `scan_timeline` |
| «¿Hay algo espiando?» | `scan_spyware`, `live_activity` |
| «Me ha llamado uno que dice ser del banco» | `scan_scams` |
| «¿Qué apps saben dónde estoy?» | `permissions_review`, `permissions_plan` |
| «Limpia el móvil de una persona mayor sin liarla» | `cleaning_profile` con `padres` |
| «Haz la copia y aplica lo que te he dicho» | `backup_create`, `plan_apply` |
| «Deshaz lo de hoy» | `restore` |
| «Hazme el informe» | `report_create` |
| «Ya está, cierra» | `adb_lock_down` |

Sin Claude, solo para mirar (`status`, `devices`, `probe`, `specs`, `packages`, `viewer`):

```powershell
$env:PYTHONPATH='src'; .\.venv\Scripts\python -m droidclean devices
$env:PYTHONPATH='src'; .\.venv\Scripts\python -m droidclean viewer     # http://127.0.0.1:8765
.\.venv\Scripts\python -I tools\demo_report.py --open                  # PDF de ejemplo, sin móvil
```

## Demo

| Demo | Visor | Informe | Hoja de una página |
|---|---|---|---|
| **Móvil simulado** (datos inventados; los PDF, en estado crítico) | [actividad](demo/simulado/visor-actividad.png) · [plan](demo/simulado/visor-plan.png) · [deshacer](demo/simulado/visor-journal.png) | [PDF](demo/simulado/informe-completo.pdf) | [PDF](demo/simulado/hoja-cliente.pdf) |
| **Emulador Android 10** | [visor](demo/android-10/visor.png) | [PDF](demo/android-10/informe-completo.pdf) | [PDF](demo/android-10/hoja-cliente.pdf) |
| **Emulador Android 13** | [visor](demo/android-13/visor.png) | [PDF](demo/android-13/informe-completo.pdf) | [PDF](demo/android-13/hoja-cliente.pdf) |
| **Emulador Android 16** | [visor](demo/android-16/visor.png) | [PDF](demo/android-16/informe-completo.pdf) | [PDF](demo/android-16/hoja-cliente.pdf) |

Los emuladores son Android de verdad recién instalado; en estas demos solo se leyeron. Por eso salen limpios: el simulado enseña lo que pasa cuando hay problemas.

**Emulador con Android 16**
![Visor con Android 16](demo/android-16/visor.png)

**Qué se propone y qué se pierde, antes de aprobar**
![Plan en el visor](demo/simulado/visor-plan.png)

## Seguridad y privacidad

- Primero mira; cada cambio necesita tu aprobación, una copia previa y queda listo para deshacer.
- Nunca toca apps de banco, teléfono, SMS, teclado ni lo que Android necesita.
- No desbloquea el móvil, no acepta permisos por ti y no borra fotos ni ficheros.
- No envía nada: su única conexión es para **bajar** la lista de malware antes de revisar (se puede apagar).
- **Claude sí lee lo que devuelven las herramientas** (nombres de apps, modelo, textos de pantalla). Si el móvil es de otra persona, pídele permiso.

## Estado

**Versión 0.1, en pruebas.** Más de 200 tests con un móvil simulado. En emuladores con Android de verdad: lectura en 10, 13 y 16, y cambios con su deshacer en 13 y 16 (desactivar apps, ajustes, permisos, notificaciones, cuarentena y script de emergencia). **Todavía no se ha probado en un móvil físico.** Úsalo bajo tu responsabilidad: no hay garantía.

## Licencia

[GPL-3.0](LICENSE). Incluye listas de Universal Android Debloater (GPL-3.0), indicadores de Echap (CC BY 4.0) y MVT (MIT), y partes de otros proyectos libres: todos en [NOTICE](NOTICE.md).
