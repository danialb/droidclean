# Guía completa de droidclean

Todo lo necesario para usar droidclean: instalarlo, preparar el móvil, hablar con Claude y las **104 herramientas con todas sus opciones**. Presentación corta y capturas: [README](README.md). Qué pasa por dentro: [COMO-FUNCIONA.md](COMO-FUNCIONA.md).

> **Estado:** probado con un móvil simulado (más de 200 tests) y con emuladores de Android de verdad: lectura en 10, 13 y 16, y cambios con su deshacer en 13 y 16. **Todavía no con un móvil físico.** Las primeras veces, ve despacio y mira el visor (§7).

## Índice
1. [Qué es y qué hace](#1-qué-es-y-qué-hace) · 2. [Reglas que siempre se cumplen](#2-las-reglas-que-siempre-se-cumplen) · 3. [Lo que necesitas](#3-lo-que-necesitas) · 4. [Preparar el móvil](#4-preparar-el-móvil-una-vez) · 5. [Conectar con Claude](#5-conectar-droidclean-con-claude-servidor-mcp) · 6. [Una sesión normal](#6-cómo-es-una-sesión-normal) · 7. [El visor](#7-el-visor-en-vivo-ver-lo-que-hace-claude) · 8. [Las 104 herramientas](#8-qué-puedes-pedirle-a-claude-las-104-herramientas-por-tareas) · 9. [Casos habituales](#9-casos-habituales) · 10. [Emergencia](#10-emergencia-el-móvil-falla-después-de-una-limpieza) · 11. [Dónde guarda las cosas](#11-dónde-guarda-las-cosas-en-tu-pc) · 12. [Si algo falla](#12-si-algo-falla) · 13. [Línea de comandos y variables](#13-línea-de-comandos-y-variables) · 14. [Todas las opciones de cada herramienta](#14-todas-las-opciones-de-cada-herramienta) · 15. [Límites conocidos](#15-límites-conocidos)

---

## 1. Qué es y qué hace

droidclean limpia y protege móviles Android **por cable USB o Wi-Fi con ADB**, sin root y **sin instalar nada en el móvil**. Lo maneja **Claude** a través de un servidor MCP: tú hablas con Claude en español, Claude usa las herramientas de droidclean y te enseña lo que encuentra antes de cambiar nada.

Sirve para:
- **anuncios y adware**: pop-ups fuera de las apps, notificaciones de webs, apps de «limpieza» falsas, anuncios del propio fabricante (Xiaomi, OPPO/realme, vivo…);
- **spyware y stalkerware**: apps espía, permisos de vigilancia, accesos de accesibilidad o de notificaciones, ordenadores autorizados que no son tuyos;
- **bloatware y rastreadores**: apps preinstaladas que sobran, telemetría, SDK de anuncios dentro de las apps;
- **malware de fábrica** en móviles baratos (`scan_firmware`): lo detecta y te dice qué hacer, porque desactivar apps no lo quita;
- **rendimiento y batería**: medir antes y después, ajustes que perjudican, apps que no usas, quién mantiene despierto el móvil;
- **mantenimiento**: espacio, repaso tras una actualización, saber qué cambio rompió algo.

No es un antivirus que vigile todo el rato: revisa cuando tú conectas el móvil.

Lo que **no** hace: no tiene root, no desbloquea el móvil, no borra tus fotos ni tus ficheros, no instala nada en el móvil y el programa no manda nada a Internet (solo **baja** la lista de malware antes de revisar, §8).

## 2. Las reglas que siempre se cumplen

Están programadas en el núcleo (no dependen de que Claude «se acuerde»):

1. **Primero mirar, después tocar.** Todo empieza en solo lectura.
2. **Nada cambia sin tu aprobación.** Cada cambio va así: Claude crea un **plan** → te lo enseña → tú dices qué filas apruebas → Claude lo aplica con `confirm=true`. Un plan caduca a los 30 minutos y no vale si el sistema del móvil cambió.
3. **Antes del primer cambio, una copia** del estado del móvil en tu PC (`backup_create`).
4. **Todo se puede deshacer.** Cada cambio se apunta en un **journal** antes de hacerlo, se comprueba después, y `restore` lo devuelve. Desactivar (no desinstalar) es lo normal; desinstalar solo malware, guardando antes una copia del APK.
5. **Nunca se tocan** las apps protegidas: las del sistema que hacen falta, el teclado, el inicio, el teléfono, los SMS, **las apps de banco y pagos**… ni lo que el propio Android marca como necesario.
6. **La pantalla**: droidclean no desbloquea el móvil, no acepta diálogos de permisos ni de consentimiento, no instala ni compra, no lee pantallas de banco y nunca cambia un interruptor «suelto» (solo con un plan).
7. **Si aparece una app espía** se avisa antes de quitarla: quitarla puede alertar a quien la instaló. Se ofrece guardar pruebas.
8. **Móvil de empresa** (gestionado): solo diagnóstico.
9. **droidclean no envía nada.** La única conexión del programa es para **bajar** la lista de malware antes de revisar un móvil (§8, «Lo que droidclean sabe detectar»).
   **Pero Claude sí lee lo que le enseñan las herramientas**, y Claude funciona en los servidores de Anthropic: nombres de las apps, modelo del móvil, textos de la pantalla si se mira la pantalla, y capturas si se hacen. droidclean tapa antes contraseñas, códigos de un solo uso y números de serie, y no abre pantallas de banco. Si el móvil es de otra persona, **cuéntaselo y pídele permiso** antes de empezar.

## 3. Lo que necesitas

| Qué | Detalle |
|---|---|
| PC con Windows 10/11 | es donde se ha probado. El núcleo es Python puro y debería ir en macOS y Linux, sin comprobar |
| Python 3.10 o más | el núcleo no necesita nada más; el servidor MCP, el paquete `mcp==2.3.0` |
| adb (Android Platform-Tools) | [descarga oficial](https://developer.android.com/tools/releases/platform-tools), en el PATH. Para Wi-Fi, versión 31 o más |
| [Claude Code](https://code.claude.com/docs) | o cualquier otro cliente MCP por stdio |
| Chrome o Edge | para los informes en PDF y para el visor |
| Cable USB **de datos** | muchos cables solo cargan |
| El móvil | Android 10 a 17 (soporte completo); 6 a 9, lo que se pueda |

### Instalar adb

`adb` es la herramienta oficial de Google para hablar con un Android. Elige **una** de las dos formas.

**A. Con winget**, una orden. Después abre una ventana nueva de PowerShell:
```powershell
winget install --id Google.PlatformTools --exact
```
**B. A mano:**
1. Baja **SDK Platform-Tools for Windows** de la [página oficial](https://developer.android.com/tools/releases/platform-tools).
2. Descomprime el ZIP. Sale una carpeta `platform-tools`: muévela a `C:\`, de forma que exista `C:\platform-tools\adb.exe`. droidclean mira ahí por su cuenta.
3. Para poder escribir también `adb` a mano, añádela al PATH y abre una ventana nueva:
```powershell
[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path','User') + ';C:\platform-tools', 'User')
```
Si lo tienes en otro sitio, pon la ruta completa de `adb.exe` en la variable `DROIDCLEAN_ADB`.

**Comprobarlo:**
```powershell
adb version
```

### Instalar droidclean

En PowerShell:
```powershell
git clone https://github.com/danialb/droidclean
cd droidclean
py -3 -m venv .venv
.\.venv\Scripts\python -m pip install mcp==2.3.0
```
En macOS o Linux: `python3 -m venv .venv` y `.venv/bin/python -m pip install mcp==2.3.0`.

## 4. Preparar el móvil (una vez)

1. **Activar Opciones de desarrollador**: Ajustes > Información del teléfono > tocar 7 veces en «Número de compilación» (en Xiaomi/Redmi/POCO: «Versión de MIUI/HyperOS»; en realme: Ajustes > Acerca del teléfono > Versión > «Número de compilación»).
2. **Activar Depuración USB** en Ajustes > Sistema > Opciones de desarrollador.
3. **Xiaomi / Redmi / POCO** (`device_probe` avisa si falta): activar también **«Depuración USB (ajustes de seguridad)»** (pide cuenta Mi y SIM). Sin ella se puede leer, pero no tocar la pantalla ni cambiar ajustes.
4. **Huawei / Honor**: activar también «Permitir depuración ADB en modo solo carga».
5. Enchufar el cable, **desbloquear el móvil** y pulsar **«Permitir»** en «¿Permitir depuración USB?» (marca «Permitir siempre desde este ordenador»). Ese «Permitir» lo pulsas tú: droidclean nunca acepta diálogos.

**Comprobarlo** (en PowerShell):
```powershell
adb devices
```
Debe salir el móvil con la palabra `device`. Si sale `unauthorized`, falta el «Permitir»; si no sale nada, pide a Claude `usb_diagnose` (§12).

### Por Wi-Fi (Android 11 o más)
1. Móvil y PC en la **misma red Wi-Fi**.
2. En el móvil: Opciones de desarrollador > **Depuración inalámbrica** (activarla).
3. Pide a Claude «conéctate por Wi-Fi». Hay dos formas:
   - **QR**: Claude crea una página en tu PC (`wifi_pair_qr`) con un código QR; en el móvil eliges «Vincular dispositivo con código QR» y lo escaneas. La clave del QR es de un solo uso, no sale nunca del PC y la página se borra sola.
   - **Código**: en el móvil eliges «Vincular dispositivo con código de vinculación» y le dices a Claude la IP:puerto y las 6 cifras (`wifi_pair_code`); luego la IP:puerto de la pantalla principal (`wifi_connect`).
4. Emparejar añade tu PC a los ordenadores de confianza del móvil: Claude te pedirá permiso. Solo conecta a direcciones de tu red local.

## 5. Conectar droidclean con Claude (servidor MCP)

Regístralo una vez, desde la carpeta de droidclean (PowerShell). Después se arranca solo cuando Claude lo necesita:
```powershell
claude mcp add droidclean -- "$PWD\.venv\Scripts\python.exe" "$PWD\mcp_server\server.py"
```
Para quitarlo: `claude mcp remove droidclean`.

**Skill (recomendada):** `skills/droidclean/SKILL.md` enseña a Claude el orden de trabajo, cómo hablarte, cuándo parar y los errores típicos. Cópiala a tus skills:
```powershell
Copy-Item -Recurse skills\droidclean "$HOME\.claude\skills\droidclean"
```
**Probarlo sin móvil** (móvil simulado):
```powershell
.\.venv\Scripts\python -I tools\mcp_smoke.py            # una sesión completa por MCP
.\.venv\Scripts\python -I tools\mcp_smoke.py --real     # con el adb real: solo adb_status y device_list
```

## 6. Cómo es una sesión normal

Le hablas a Claude en español; por ejemplo: *«A mi Redmi le salen anuncios solos, ¿lo miras?»*. Claude seguirá estos pasos y te irá enseñando cada uno:

| Paso | Qué hace Claude | Herramientas |
|---|---|---|
| 1. Ver el móvil | qué móvil es, qué Android, qué usuarios, si está bloqueado o es de empresa | `device_list`, `device_probe`, `device_specs` |
| 2. Diagnosticar | adware, spyware, notificaciones de webs, rutinas, canales, bloatware, DNS, salud, batería, espacio | `scan_*`, `spyware_advice`, `live_activity`, `settings_audit`… |
| 3. Explicarte | qué ha encontrado, con motivos («sospechosa porque…»), nunca un veredicto sin pruebas; te pregunta qué apps reconoces | — |
| 4. Copia | guarda en el PC el estado del móvil | `backup_create` |
| 5. Plan | propone filas: DISABLE (bajo riesgo), ASK (preguntarte), KEEP (mejor no), BLOCKED (protegida), SKIP (ya estaba) | `plan_create`, `tweak_plan`, `ui_plan`, `disarm_plan`, `quarantine_plan` |
| 6. Tú decides | le dices qué filas sí | — |
| 7. Aplicar | solo esas filas, en lotes, comprobando cada cambio; si algo se rompe (inicio, barra de sistema, teclado), deshace el lote | `plan_apply` |
| 8. Probar | te pide que pruebes llamadas, SMS, cámara, Wi-Fi, datos y teclado; puede reiniciar y verificar | `device_verify`, `device_reboot` |
| 9. Informe | informe HTML, hoja de una página en PDF, lo que se quitó y cómo deshacerlo | `report_create` |
| 10. Cerrar | ofrece apagar la depuración (por seguridad, al final) | `adb_lock_down` |

**Deshacer** en cualquier momento: *«deshaz lo de hoy»* → `restore` (primero enseña lo que desharía; luego lo hace con tu permiso). Si se perdiera el journal, `restore_from_backup` compara con la copia.

## 7. El visor en vivo (ver lo que hace Claude)

Una página en tu PC que se actualiza cada segundo mientras Claude trabaja:
- **Actividad de Claude**: cada herramienta, con color: verde = solo lee, naranja = cambia algo (con tu aprobación), azul = mueve la pantalla, rojo = error o RECHAZADO por una guarda. Clic para ver el resultado completo.
- **Comandos adb**: cada comando enviado al móvil, marcado L (lee), E (escribe), L* (fichero temporal propio). Si algo intentara mandar un comando prohibido (borrar datos, `logcat -c`, borrado de fábrica…) sale «PROHIBIDO, no se envió»: droidclean lo para antes de enviarlo.
- **Pantalla del móvil** redibujada desde la última lectura (interruptores ON/OFF, botones, campos; contraseñas tapadas) y la última captura real.
- **Pestañas**: Hallazgos, Plan en curso, Journal (cómo se deshace cada cambio), Bisect/trampas/copias y Por herramienta.
- Filtro, «solo cambios» y Pausa.

**Abrirlo:**
```powershell
$env:PYTHONPATH='src'; .\.venv\Scripts\python -m droidclean viewer
```
y en el navegador **http://127.0.0.1:8765**. También se lo puedes pedir a Claude (herramienta `viewer_start`). Solo se ve desde tu PC y no puede cambiar nada; el registro ya llega limpio (sin claves, sin lo que se teclea, serial recortado). Para no registrar nada: `$env:DROIDCLEAN_VIEWER_LOG='0'`.

## 8. Qué puedes pedirle a Claude (las 104 herramientas, por tareas)

> Riesgo: **R** solo lee · **W** cambia algo (siempre con tu aprobación) · **W-ui** mueve la pantalla del móvil (nunca cambia un interruptor por su cuenta).

### Ver el móvil y el PC
| Herramienta | Riesgo | Para qué |
|---|---|---|
| `adb_status` | R | adb del PC: dónde está, versión, si hay otro adb molestando |
| `device_list` · `wifi_devices` | R | móviles conectados (USB o Wi-Fi) |
| `device_probe` | R | marca, modelo, capa (MIUI, Realme UI…), Android, usuarios, roles, bloqueo, gestión |
| `device_specs` | R | ficha técnica completa, sin identificadores |
| `device_profile` | R | perfil de su modelo (176 modelos): qué no tocar, qué rompe cada cosa |
| `packages_list` · `package_info` | R | apps instaladas y el detalle de una |
| `usb_diagnose` | R | «está enchufado y no aparece»: qué falta (driver, depuración, cable) |

### Diagnóstico
| Herramienta | Riesgo | Para qué |
|---|---|---|
| `scan_adware` | R | apps sospechosas de adware, con motivos; webs con notificaciones; «✕» trampa detectadas |
| `scan_timeline` | R | «¿por qué se abren webs solas?»: qué pasó justo antes |
| `scan_spyware` · `spyware_advice` | R | apps espía en todos los usuarios (incl. espacio privado), muralla de confianza, indicadores ECHAP y MVT; protocolo si hay stalkerware |
| `scan_firmware` | R | **malware de fábrica** de móviles baratos (Keenadu, Triada, Midnight Mimosa, Cosiloon…): huellas de la librería del sistema, ficheros y propiedades que no existen en Android original, apps de malware conocidas. Si sale, desactivar apps no sirve: hay que instalar el sistema oficial limpio o cambiar de móvil |
| `process_list` · `logcat_read` · `settings_read` · `backup_list` · `device_wait_boot` | R | qué apps están en marcha, los errores de UNA app (con códigos tapados; nunca se borra el registro), leer un ajuste, las copias guardadas en el PC, esperar a que el móvil termine de arrancar |
| `apk_signature` · `apk_contents` · `scan_trackers` | R | firma del APK, SDK de anuncios/rastreo dentro de una app |
| `live_activity` | R | qué usa ahora micro, cámara, ubicación o pantalla, y quién se dibuja encima |
| `settings_audit` · `adb_authorizations` · `install_history` · `scan_wakeups` · `scan_traffic` | R | ajustes peligrosos y quién los cambió, ordenadores autorizados, historial de instalaciones, apps que se despiertan solas, tráfico en segundo plano |
| `scan_channels` · `web_notifications_guide` | R | canales de notificación de promociones; webs que pueden notificar, por navegador |
| `scan_bloat` | R | bloatware según catálogo (555 apps) y Universal Android Debloater |
| `scan_dns` · `scan_health` · `scan_battery` · `scan_storage` | R | DNS privado, si el móvil va justo de memoria o calor, quién gasta batería y **quién lo mantiene despierto**, edad de la batería (ciclos, capacidad), espacio, ficheros grandes, duplicados y **restos de apps desinstaladas** (se borran a mano) |
| `scan_changes` | R | **¿qué ha cambiado desde la última vez?** Compara con la última copia guardada: apps nuevas y de dónde vienen, permisos nuevos, ajustes tocados |
| `scan_scams` | R | **revisión antiestafas**: apps de pago desconocidas (clonan la tarjeta por NFC), control remoto tipo AnyDesk, desvío de llamadas, accesibilidad sospechosa. Si es grave, dice qué hacer primero: llamar al banco desde OTRO teléfono |
| `permissions_review` | R | **permisos de cada app**: cuáles no encajan con lo que es (una linterna que lee los contactos), quién puede leer SMS o saber dónde estás con la app cerrada, y apps que nadie abre y siguen teniendo permisos. Son preguntas para ti, no acusaciones |
| `bugreport_analyze` | R | analizar un informe de errores de Android sin tener el móvil |
| `screen_capture` · `screen_dump` · `screen_record` · `screen_state` · `screen_wait_for` | R | ver la pantalla (captura, lo que hay escrito, vídeo de 30 s), estado y esperar un elemento |

### Medir y optimizar (nada se promete sin números)
| Herramienta | Riesgo | Para qué |
|---|---|---|
| `bench_snapshot` | R | guarda una «foto» con nombre (`antes`, `despues`…): memoria real (¿le falta RAM?), procesos cerrados por falta de memoria, espacio y lentitud de escritura, y **gasto de batería por hora con la pantalla apagada** (del propio historial de Android) |
| `bench_launch` | W-ui | cuánto tarda en abrirse en frío cada app que tú elijas (mediana de varias veces); abre la app y vuelve al inicio |
| `bench_jank` | W-ui | tirones al desplazarse por una app (porcentaje de fotogramas lentos) |
| `bench_compare` | R | antes contra después, con margen de ruido: si no supera el ruido, dice «no se puede decir que haya mejorado» |
| `optimize_audit` | R | ajustes que empeoran el móvil (datos siempre encendidos, «mostrar toques», depurador esperando…), ahorro inteligente apagado, Doze, **apps que no usas** desde hace semanas y cuánto ocupan, con el ajuste reversible que les toca |
| `device_insights` | R | **apps de una operadora que no es la tuya**, apps que otra herramienta dejó suspendidas («no disponible»), miniapps por donde entran anuncios; qué apps se arrancan solas, widgets que se actualizan cada pocos minutos, avisos por app ahora (sin textos), antigüedad del parche de seguridad, WebView y servicios de Google, RAM virtual en la memoria flash, valores forzados en `device_config` |
| `thermal_test` | R (calienta: pide confirmación) | ¿se frena al calentarse? 30 s de carga y frecuencias antes y después; nunca cargando ni por encima de 40 °C |
| `preset_plan` | R | paquetes de ajustes como planes: `movil_viejo`, `bateria`, `fluido`, `mantenimiento`, `privacidad_red` |

### Planes (proponen; no cambian nada)
| Herramienta | Riesgo | Para qué |
|---|---|---|
| `plan_create` | R | qué apps desactivar (anuncios, bloat o todo); con `all_users`, en todos los usuarios abiertos del móvil a la vez (clones, segundo espacio), salvo el perfil de trabajo |
| `tweak_list` · `tweak_plan` | R | ajustes reversibles: 15 del móvil y 15 por app (ver abajo) |
| `cleaning_profile` | R | **una sola elección en vez de muchas filas**: `suave` (solo anuncios), `normal`, `privacidad` o `padres` (móvil de una persona mayor: solo bajo riesgo y nada que se haya abierto en 3 meses). Devuelve los planes ya recortados y lo que se hace a mano |
| `permissions_plan` | R | quitar a una app los permisos que tú digas (contactos, ubicación, micrófono, SMS, fotos…); se deshace con `restore` y la app puede volver a pedirlos |
| `disarm_plan` | R | quitarle los poderes a una app sin desinstalarla |
| `quarantine_plan` | R | desinstalar malware guardando antes el APK en el PC |
| `ui_plan` · `recipe_list` · `settings_entries` | R | cambios por pantalla: apagar canales de notificación, recetas (ID de publicidad de Google, anuncios de Xiaomi y vivo) |
| `upkeep_check` · `upkeep_plan` | R | tras una actualización: qué se deshizo y plan para volver a aplicarlo |
| `selection_export` · `selection_import` | R | «haz lo mismo en otro móvil» (exporta sin identificadores; importar = planes) |

### Cambios (W, siempre con tu aprobación)
| Herramienta | Para qué |
|---|---|
| `backup_create` | copia del estado del móvil en el PC (antes del primer cambio y tras cada actualización) |
| `plan_apply` | aplica SOLO las filas que aprobaste, de cualquier plan |
| `restore` · `restore_from_backup` · `restore_self_test` | deshacer (todo, un plan o una app); por diferencia con la copia; prueba de ida y vuelta |
| `device_reboot` · `device_verify` | reiniciar y comprobar que todo arranca |
| `bisect_start` · `bisect_answer` · `bisect_status` · `bisect_abort` | «algo dejó de funcionar»: encontrar qué app desactivada fue |
| `storage_cleanup` | liberar cachés de apps o código compilado huérfano (se regeneran; no toca tus ficheros); `what=flash`: el mantenimiento nocturno de la memoria ahora, solo cargando |
| `isolate_phone` | modo avión para pruebas (no por Wi-Fi) |
| `adb_lock_down` | apagar la depuración al terminar |
| `wifi_pair_qr` (R) · `wifi_pair_wait` · `wifi_pair_code` · `wifi_connect` · `wifi_disconnect` | conexión por Wi-Fi |

### Pantalla (W-ui, nunca un interruptor suelto)
`screen_tap`, `screen_tap_element`, `screen_scroll`, `screen_key` (teclas permitidas), `screen_text` (sin acentos; nunca en contraseñas), `screen_wake`, `open_settings` (solo páginas conocidas), `app_open`, `popup_dismiss` (cierra pop-ups diciendo «no»; detecta la «✕» trampa), `app_stop` (cerrar una app ahora; nunca las protegidas, de banco, llamadas o SMS), `screen_swipe` y `screen_long_press` (deslizar y pulsación larga, con la misma guarda que un toque), `samsung_routines` (Samsung: señala rutinas que abren webs), `screen_batch` (hasta 20 pasos de pantalla).

### Informes y visor
`report_create` (R) · `journal_show` (R) · `viewer_start` (R) · `history_list` (R: qué se hizo en cada móvil, **sin tenerlo conectado**) · `emergency_guide` (R: qué hacer si el móvil falla, sin móvil conectado).

### Ajustes reversibles disponibles (`tweak_plan`)
- **Del móvil**: `animations` (animaciones a 0,5x), `scans` (búsqueda continua de Wi-Fi/Bluetooth), `phantom` (killer de procesos), `private_dns` (DNS que bloquea anuncios: AdGuard, Quad9…), `ads_xiaomi` (anuncios de MIUI/HyperOS sin tocar apps), `speed_undo` (deshacer «trucos de velocidad» dañinos: ahora 17 comprobaciones, también datos móviles siempre encendidos, «mostrar toques», depurador esperando y ajustes finos cambiados a mano), `battery_defaults` (volver a encender el ahorro inteligente de Android), `battery_saver_auto` (ahorro automático al 30 %), `refresh_60` (pantalla a 60 Hz si tiene más), `data_saver` (sin datos móviles en segundo plano), `cached_freezer` (congelar apps en caché), `captive_portal` (no consultar a Google al conectarse a una Wi-Fi; deja de avisar de Wi-Fi sin Internet), `device_config_undo` (deshacer valores forzados por «trucos»), `block_mic_camera` (bloquear micro y cámara de todo el móvil).
- **Además**: `quick_apps_vivo` (miniapps de vivo/iQOO) y `change_home` (usar otra app como pantalla de inicio; se deshace con `restore`). Las apps de alarmas, sueño o medicación no se pueden silenciar, hibernar ni limitar.
- **Por app**: `silence`, `no_background`, `no_overlay`, `no_clipboard`, `no_wake`, `standby_restricted`, `no_network`, `quarantine_system`, `hide_distractions`, `no_background_data`, `hibernate`, `no_battery_exemption`, `art_profile` (recompilar una app lenta con su perfil de uso; solo si estaba sin compilar), `location_foreground` (ubicación solo mientras se usa la app).
- **Desarmar** (`disarm_plan`): quitar el aviso al abrir, el acceso a notificaciones, la accesibilidad, el autorrelleno, la exención de batería, roles (a una app de fábrica) e hibernar.

### Lo que droidclean sabe detectar: se actualiza solo
**Antes de revisar un móvil**, droidclean mira si hay indicadores nuevos de ECHAP (apps de vigilancia) y MVT (spyware). Como mucho una vez por hora.

| Fuente | Peso |
|---|---|
| ECHAP `ioc.yaml` | 95 KB |
| ECHAP `watchware.yaml` | 7 KB |
| MVT (ZIP completo) | 189 KB |
| **Si no ha cambiado nada** | **0 KB** |

- **Sin Internet la revisión sigue**: usa la última copia buena y Claude te dice de qué fecha es.
- **No se fía a ciegas**: si la lista descargada acusa a WhatsApp o a una app del sistema, o pierde de golpe muchos indicadores, se rechaza entera y se queda la anterior.
- **A mano** (normalmente no hace falta):
```powershell
.\.venv\Scripts\python -I tools\update_iocs.py
```
  Con `--check` solo compara, sin guardar; con `--status` dice qué copias se usan.
- **Dónde está**: `~\.droidclean\ioc\`. Para apagarlo: variable `DROIDCLEAN_IOC_UPDATE=0`.
- **Excepción**: el malware de fábrica (`scan_firmware`) sale de blogs de antivirus sin licencia abierta. No se actualiza solo: se amplía a mano en `data\ioc\firmware.json`, cada dato con su enlace (`--check-firmware` lo comprueba).

## 9. Casos habituales

| Situación | Qué pedir | Qué pasará |
|---|---|---|
| Salen anuncios o webs solas | «mira por qué salen anuncios» | `scan_adware` + `scan_timeline` + canales y webs; plan con las culpables; notificaciones de webs apagadas por pantalla |
| Creo que me espían | «revisa si hay algo espiando» | `scan_spyware` en todos los usuarios; si hay algo, **protocolo**: antes de quitar nada, hablar de seguridad y guardar pruebas |
| Va lento | «¿por qué va lento?» | primero **medir** (`scan_health`, `scan_storage`, `scan_battery`); si la memoria y el calor van bien, te dirá que limpiar **no** lo hará más rápido |
| Tras una actualización | «ha actualizado, revisa lo nuestro» | `upkeep_check` → copia nueva → `upkeep_plan` |
| Algo dejó de funcionar | «desde que limpiamos no va X» | `bisect_*`: enciende mitades y te pregunta «¿ya funciona?» |
| Otro móvil igual | «haz lo mismo en este otro» | `selection_export` en uno, `selection_import` en el otro (solo planes) |
| No aparece al enchufarlo | «no lo detecta» | `usb_diagnose` |
| Quiero deshacer | «deshaz todo» | `restore` (primero simulacro) |
| Quitar permisos a las apps | «¿qué apps saben dónde estoy?» | `permissions_review`, eliges, `permissions_plan` y `plan_apply` |
| «Me han llamado del banco» | «creo que me han estafado» | `scan_scams`; lo primero, llamar al banco desde otro teléfono |
| Móvil que ya revisamos | «¿qué ha cambiado?» | `scan_changes` |
| Móvil de una persona mayor | «limpia el móvil de una persona mayor sin liarla» | `cleaning_profile` con `padres` |
| ¿Qué hicimos en aquel móvil? | «¿qué le hicimos al Redmi?» | `history_list`, aunque no esté conectado |
| **El móvil se cuelga o se reinicia solo** | «el móvil no arranca» | `emergency_guide`; ver §10 |

## 10. Emergencia: el móvil falla después de una limpieza

droidclean no borra nada del sistema, así que casi todo se deshace. Tras cada cambio deja en tu PC la carpeta `devices\sn-…\emergencia\` con cuatro ficheros: `LEEME-EMERGENCIA.txt` (estos pasos), `rescate.ps1`, `restore.ps1` y `restore.sh`.

1. **Enciende pero algo no va**: conéctalo y pide «deshaz lo último». Si no sabes qué fue, `bisect_start` lo busca por mitades.
2. **Se ha colgado**: botón de encendido 10–20 segundos (o encendido + bajar volumen). Suelta al vibrar o salir el logotipo.
3. **Modo seguro**: mantén el dedo en «Apagar» y acepta; si no llega a encender, mantén *bajar volumen* al salir el logotipo. Arranca sin las apps instaladas y desde ahí se puede deshacer por cable.
4. **Se reinicia sin parar**: déjalo conectado a este PC y abre `rescate.ps1` (botón derecho › Ejecutar con PowerShell). Espera a que el móvil responda y vuelve a activar lo último.
5. **Último recurso**: restablecer de fábrica **borra todo** (fotos, chats). Antes, un servicio técnico.

## 11. Dónde guarda las cosas (en tu PC)

Todo en **`.droidclean` dentro de tu carpeta de usuario** (o donde diga la variable `DROIDCLEAN_HOME`):
```text
.droidclean\
├── devices\sn-<clave del móvil>\     un móvil = una carpeta (la clave es un resumen del número de serie, no el serie)
│   ├── journal.json                  todos los cambios y cómo deshacerlos
│   ├── device.json                   marca, modelo y Android (sin serie), para reconocer la carpeta
│   ├── emergencia\                   LEEME-EMERGENCIA.txt, rescate.ps1, restore.ps1, restore.sh (§10)
│   ├── backups\                      copias del estado del móvil (una por versión del sistema)
│   ├── plans\                        planes (caducan a los 30 min)
│   ├── reports\<fecha>\              report.html, hoja-cliente.html/.pdf, informe-completo.pdf, LOG.md,
│   │                                 restore.ps1 / restore.sh, antes.json, quitado.md, evidence.json (si hay espía)
│   ├── quarantine\                   APK guardados antes de desinstalar malware
│   ├── restores\                     informe de cada «restaurar desde la copia»
│   ├── screens\                      capturas (y vídeos)
│   ├── bisect.json · ad_traps.json · signatures.json · system_required.json
├── exports\                          selecciones exportadas (sin identificadores)
├── viewer\events.jsonl               registro del visor (limpio; máx. 5 MB)
├── wifi\                             página del QR mientras dura un emparejamiento (se borra sola)
└── shop.json                         opcional: nombre y logo para la hoja PDF
```
**Deshacer sin droidclean:** cada informe trae `restore.ps1` (PowerShell) y `restore.sh`. Con el móvil conectado: `.\restore.ps1` (o `.\restore.ps1 -Serial <serie>` si hay varios).

## 12. Si algo falla

| Mensaje o síntoma | Qué hacer |
|---|---|
| `unauthorized` | desbloquea el móvil y pulsa «Permitir» en «¿Permitir depuración USB?» |
| `no device` / no sale nada | otro cable (de datos) y otro puerto; pide `usb_diagnose` |
| «El sistema rechaza los toques (INJECT_EVENTS)» | Xiaomi: activa «Depuración USB (ajustes de seguridad)» |
| «La pantalla está bloqueada» | desbloquéala tú; droidclean nunca lo hace |
| «Falta la copia de seguridad» | `backup_create` (también tras cada actualización del sistema) |
| «El plan ha caducado» / «el sistema cambió» | pedir un plan nuevo |
| «Está protegida» / BLOCKED | es a propósito: no se puede tocar |
| «Otra sesión de droidclean está usando la pantalla» | espera a que acabe la otra (CLI o MCP) |
| adb viejo o «otro servidor adb» | cerrar suites de móvil o emuladores; `adb_status` lo detecta |
| Wi-Fi no empareja | misma red, Android 11+, Platform-Tools 31+; o cable |

## 13. Línea de comandos y variables

Sin Claude se puede mirar el móvil (solo lectura). Antes, en la misma ventana: `$env:PYTHONPATH='src'`.
```powershell
.\.venv\Scripts\python -m droidclean status
.\.venv\Scripts\python -m droidclean devices
.\.venv\Scripts\python -m droidclean probe
.\.venv\Scripts\python -m droidclean specs
.\.venv\Scripts\python -m droidclean packages --scope third_party --contains clean
.\.venv\Scripts\python -m droidclean viewer --port 8765
```

| Orden u opción | Para qué |
|---|---|
| `status` | dónde está adb y su versión |
| `devices` | móviles conectados |
| `probe` | marca, modelo, Android, usuarios y roles |
| `specs` | ficha técnica (sin identificadores) |
| `packages` | apps instaladas. `--scope all\|system\|third_party\|disabled\|enabled`, `--user N`, `--contains texto` |
| `viewer` | el visor en vivo. `--port` (por defecto 8765) |
| `-s SERIE`, `--serial SERIE` | qué móvil, si hay varios (va antes de la orden) |
| `--json` | salida para programas (va antes de la orden) |
| `--version` | versión de droidclean |

**Otras utilidades**

| Orden | Para qué |
|---|---|
| `tools\demo_report.py` | PDF de ejemplo con un móvil simulado en estado crítico. `--normal`: uno corriente. `--open`: los abre |
| `tools\update_iocs.py` | actualizar a mano los indicadores de malware. `--check`: solo compara. `--status`: qué copias se usan. `--check-firmware`: valida la lista de malware de fábrica |
| `tools\run_tests.py` | todos los tests (unos 7 min). Con nombres de clase, solo esas. `--workers N`: cuántos a la vez |
| `tools\mcp_smoke.py` | sesión completa por MCP con el móvil simulado |

Se lanzan con `.\.venv\Scripts\python -I` delante.

**Variables de entorno**

| Variable | Para qué |
|---|---|
| `DROIDCLEAN_HOME` | carpeta de datos (por defecto, `.droidclean` en tu carpeta de usuario) |
| `DROIDCLEAN_ADB` | ruta de adb, si no está en el PATH |
| `DROIDCLEAN_BROWSER` | ruta del navegador que imprime los PDF |
| `DROIDCLEAN_VIEWER_LOG=0` | no apuntar nada para el visor |
| `DROIDCLEAN_IOC_UPDATE=0` | no bajar indicadores de malware: cero red |

**Nombre y logo en la hoja del cliente (opcional):** crea `shop.json` en la carpeta de datos:
```json
{"name": "Mi taller", "tagline": "Móviles sin anuncios", "address": "Calle Mayor 1", "contact": "600 000 000", "logo": "logo.png"}
```

## 14. Todas las opciones de cada herramienta

Con Claude no hace falta escribirlas: las rellena según lo que le pidas. `obligatorio` = sin valor por defecto.

**Opciones que se repiten**

| Opción | Qué es |
|---|---|
| `device` | número de serie o modelo del móvil; vacío = el único conectado. En las herramientas W-ui hay que poner el número de serie exacto |
| `user` | usuario de Android: `0` = el principal. Otros: espacio privado, clones, perfil de trabajo |
| `confirm` | `true` solo cuando la persona ha dicho que sí en el chat |
| `dry_run` | `true` = simulacro: enseña lo que haría, sin hacerlo |
| `plan_id` | identificador del plan (caduca a los 30 minutos) |
| `packages` | lista de apps por su nombre técnico (`com.ejemplo.app`); en `plan_apply`, las filas aprobadas |
| `protocol_ok` | `true` solo después de explicar el protocolo de stalkerware |
| `include_all` | enseñar también lo que no es sospechoso |
| `limit`, `lines`, `days` | cuántas filas, líneas o días mirar |

**Valores admitidos**

| Herramienta · opción | Valores |
|---|---|
| `plan_create`, `scan_bloat` · `goal` | `ads` (anuncios), `bloat` (apps de relleno), `all` (todo) |
| `packages_list` · `scope` | `all`, `system`, `third_party`, `disabled`, `enabled` |
| `cleaning_profile` · `profile` | `suave`, `normal`, `privacidad`, `padres`; vacío = los explica |
| `preset_plan` · `preset` | `movil_viejo`, `bateria`, `fluido`, `mantenimiento`, `privacidad_red` |
| `tweak_plan` · `tweaks` | los de §8, «Ajustes reversibles disponibles» |
| `tweak_plan`, `preset_plan`, `cleaning_profile` · `dns_host` | `dns.adguard-dns.com`, `family.adguard-dns.com` (también webs para adultos), `p2.freedns.controld.com`, `adblock.dns.mullvad.net`, `dns.quad9.net` (solo malware, no quita anuncios) |
| `permissions_plan` · `remove` | `paquete:grupo`. Grupos: `sms`, `llamadas`, `contactos`, `ubicacion`, `ubicacion_siempre`, `microfono`, `camara`, `telefono`, `fotos`, `todos_los_archivos`, `calendario`, `salud` |
| `disarm_plan` · `actions` | `warning`, `listener`, `accessibility`, `autofill`, `battery`, `roles`, `hibernate` (todas menos la última, si no se dice nada) |
| `storage_cleanup` · `what` | `art` (código huérfano), `caches` (cachés de apps), `flash` (mantenimiento de la memoria, solo cargando) |
| `device_insights` · `sections` | `operator`, `suspended`, `quick_apps`, `autostart`, `widgets`, `notifications`, `updates`, `virtual_ram`, `device_config` |
| `open_settings` · `entry` | `app_details`, `app_notifications`, `channel`, `default_apps`, `accessibility`, `security`, `overlay`, `notification_listeners`, `usage_access`, `install_unknown`, `apps`, `developer`, `google_ads`, `ad_privacy`, `samsung_routines` y las de la marca (`settings_entries` las lista) |
| `screen_key` · `key` | `back`, `home`, `recents`, `enter`, `tab`, `escape`, `dpad_up`, `dpad_down`, `dpad_left`, `dpad_right`, `dpad_center`, `page_up`, `page_down`, `move_home`, `move_end`, `delete`, `wakeup`, `notifications` |
| `screen_tap`, `screen_swipe`, `screen_long_press` · `mode` | `normalized` (de 0 a 1) o `pixels` |
| `screen_scroll` · `direction` | `down`, `up`, `left`, `right`; `amount` de 0,05 a 0,9 |
| `screen_batch` · `steps` | hasta 20 pasos: `{"step": "tap"}`, `tap_element`, `scroll`, `key`, `text`, `wake`, `wait_for`, `dump`, con sus opciones |
| `logcat_read` · `level` | `V`, `D`, `I`, `W`, `E`, `F` |
| `settings_read` · `namespace` | `global`, `secure`, `system` |
| `report_create` · `paper` | `A4`, `letter` |
| `scan_timeline` · `date`, `around` | `AAAA-MM-DD` y `HH:MM` |
| `bench_*` · `label`, `before`, `after` | el nombre que quieras; por defecto `antes` y `despues` |

**La tabla completa** (generada desde el código)

<!-- tools:start -->
| Herramienta | Riesgo | Opciones (y su valor por defecto) |
|---|---|---|
| `adb_status` | R | — |
| `device_list` | R | — |
| `device_probe` | R | `device` |
| `packages_list` | R | `device`, `scope`='all', `user`=0, `contains` |
| `package_info` | R | `package` (obligatorio), `device` |
| `device_specs` | R | `device` |
| `screen_capture` | R | `device` |
| `screen_dump` | R | `device`, `query`, `clickable_only`=`false`, `kind`, `exact`=`false`, `limit`=80 |
| `scan_adware` | R | `device`, `user`=0, `include_all`=`false` |
| `scan_timeline` | R | `device`, `days`=2, `date`, `around` |
| `scan_dns` | R | `device`, `test_block`=`false` |
| `scan_health` | R | `device` |
| `backup_create` | W | `device` |
| `plan_create` | R | `device`, `goal`='ads', `user`=0, `packages`, `expert`=`false`, `all_users`=`false` |
| `plan_apply` | W | `plan_id` (obligatorio), `packages` (obligatorio), `confirm`=`false`, `device`, `protocol_ok`=`false` |
| `restore` | W | `device`, `plan_id`, `package`, `dry_run`=`true`, `confirm`=`false` |
| `journal_show` | R | `device`, `last`=30 |
| `scan_bloat` | R | `device`, `user`=0, `goal`='all', `expert`=`false` |
| `restore_self_test` | W | `device`, `confirm`=`false` |
| `restore_from_backup` | W | `device`, `user`=0, `packages`, `dry_run`=`true`, `confirm`=`false` |
| `device_verify` | R | `device` |
| `device_reboot` | W | `device`, `confirm`=`false` |
| `scan_spyware` | R | `device`, `signatures`=`true`, `include_all`=`false` |
| `apk_signature` | R | `package` (obligatorio), `device`, `user`=0, `with_hash`=`false` |
| `spyware_advice` | R | `device` |
| `tweak_list` | R | `device` |
| `tweak_plan` | R | `tweaks` (obligatorio), `device`, `packages`, `user`=0, `dns_host` |
| `quarantine_plan` | R | `packages` (obligatorio), `device`, `user`=0 |
| `adb_lock_down` | W | `device`, `confirm`=`false` |
| `report_create` | R | `device`, `title`, `include_scans`=`true`, `pdf`=`true`, `paper`='A4' |
| `disarm_plan` | R | `packages` (obligatorio), `device`, `user`=0, `actions`, `warning_text`, `replacements` |
| `adb_authorizations` | R | `device` |
| `settings_audit` | R | `device` |
| `apk_contents` | R | `package` (obligatorio), `device`, `user`=0 |
| `scan_trackers` | R | `device`, `user`=0, `limit`=60 |
| `live_activity` | R | `device` |
| `scan_wakeups` | R | `device`, `limit`=40 |
| `install_history` | R | `device` |
| `scan_traffic` | R | `device`, `min_mb`=20 |
| `isolate_phone` | W | `device`, `confirm`=`false` |
| `screen_record` | R | `device`, `seconds`=30 |
| `bugreport_analyze` | R | `path`, `capture`=`false`, `device` |
| `storage_cleanup` | W | `device`, `confirm`=`false`, `what`='art' |
| `scan_channels` | R | `device`, `user`=-1, `include_all`=`false` |
| `web_notifications_guide` | R | `device` |
| `settings_entries` | R | `device` |
| `recipe_list` | R | `device` |
| `ui_plan` | R | `device`, `channels`, `recipes` |
| `screen_state` | R | `device` |
| `screen_wait_for` | R | `query` (obligatorio), `device`, `timeout_ms`=8000, `interval_ms`=500 |
| `screen_tap` | W-ui | `device` (obligatorio), `x` (obligatorio), `y` (obligatorio), `mode` (obligatorio) |
| `screen_tap_element` | W-ui | `device` (obligatorio), `query` (obligatorio), `index`=0 |
| `screen_scroll` | W-ui | `device` (obligatorio), `direction`='down', `amount`=0.5 |
| `screen_key` | W-ui | `device` (obligatorio), `key` (obligatorio) |
| `screen_text` | W-ui | `device` (obligatorio), `text` (obligatorio), `submit`=`false` |
| `screen_wake` | W-ui | `device` (obligatorio) |
| `open_settings` | W-ui | `device` (obligatorio), `entry` (obligatorio), `package`, `channel` |
| `app_open` | W-ui | `device` (obligatorio), `package` (obligatorio) |
| `popup_dismiss` | W-ui | `device` (obligatorio) |
| `samsung_routines` | W-ui | `device` (obligatorio) |
| `screen_batch` | W-ui | `device` (obligatorio), `steps` (obligatorio), `continue_on_error`=`false` |
| `usb_diagnose` | R | — |
| `wifi_devices` | R | — |
| `wifi_pair_qr` | R | — |
| `wifi_pair_wait` | W | `pairing` (obligatorio), `confirm`=`false`, `timeout_s`=90 |
| `wifi_pair_code` | W | `address` (obligatorio), `code` (obligatorio), `confirm`=`false` |
| `wifi_connect` | W | `address` (obligatorio) |
| `wifi_disconnect` | W | `address` (obligatorio) |
| `upkeep_check` | R | `device` |
| `upkeep_plan` | R | `device` |
| `bisect_start` | W | `device`, `packages`, `confirm`=`false` |
| `bisect_answer` | W | `works` (obligatorio), `device`, `confirm`=`false` |
| `bisect_status` | R | `device` |
| `bisect_abort` | W | `device`, `confirm`=`false` |
| `scan_storage` | R | `device`, `files`=`true` |
| `scan_battery` | R | `device` |
| `device_profile` | R | `device` |
| `selection_export` | R | `device` |
| `selection_import` | R | `path` (obligatorio), `device` |
| `bench_snapshot` | R | `device`, `label`='antes', `write_test`=`false` |
| `bench_launch` | W-ui | `device` (obligatorio), `packages` (obligatorio), `label`='antes', `runs`=3, `cold`=`true` |
| `bench_jank` | W-ui | `device` (obligatorio), `package` (obligatorio), `label`='antes', `swipes`=8 |
| `bench_compare` | R | `device`, `before`='antes', `after`='despues' |
| `optimize_audit` | R | `device`, `days`=60, `user`=0 |
| `device_insights` | R | `device`, `sections` |
| `thermal_test` | R | `device`, `confirm`=`false` |
| `preset_plan` | R | `preset` (obligatorio), `device`, `packages`, `dns_host`, `user`=0 |
| `scan_firmware` | R | `device` |
| `process_list` | R | `device`, `user_apps_only`=`true` |
| `logcat_read` | R | `package` (obligatorio), `device`, `lines`=200, `level`='E' |
| `settings_read` | R | `namespace` (obligatorio), `key` (obligatorio), `device` |
| `backup_list` | R | `device` |
| `device_wait_boot` | R | `device`, `timeout_s`=180 |
| `app_stop` | W-ui | `device` (obligatorio), `package` (obligatorio) |
| `screen_swipe` | W-ui | `device` (obligatorio), `x1` (obligatorio), `y1` (obligatorio), `x2` (obligatorio), `y2` (obligatorio), `mode` (obligatorio), `ms`=300 |
| `screen_long_press` | W-ui | `device` (obligatorio), `x` (obligatorio), `y` (obligatorio), `mode` (obligatorio), `ms`=800 |
| `scan_scams` | R | `device` |
| `scan_changes` | R | `device`, `backup` |
| `permissions_review` | R | `device`, `user`=0 |
| `permissions_plan` | R | `remove` (obligatorio), `device`, `user`=0 |
| `cleaning_profile` | R | `profile`, `device`, `user`=0, `dns_host` |
| `history_list` | R | `phone` |
| `emergency_guide` | R | `phone` |
| `viewer_start` | R | `port`=8765 |
<!-- tools:end -->

## 15. Límites conocidos

- **Sin probar en un móvil físico.** En emuladores se han probado la lectura (Android 10, 13 y 16) y los cambios con su deshacer (13 y 16). En marcas con mucha capa propia (Xiaomi, OPPO, Samsung…) algún dato puede salir vacío: entonces se dice «no se pudo medir», nunca se inventa.
- Las recetas de pantalla de Xiaomi, vivo, OPPO y Honor están **sin verificar**. La de Google funciona en Android 13; en el emulador de Android 16 no acertó a pulsar. Si algo no coincide, no cambian nada.
- **Nombres de los canales de notificación**: Android solo enseña las tres primeras letras. droidclean lee el nombre entero al abrir la página y, si resulta ser un aviso útil, no lo toca.
- **Hibernar** no sirve con una app que lee las notificaciones o tiene accesibilidad: Android la despierta al momento. Antes hay que quitarle esos accesos (`disarm_plan`).
- **Cerrar una app con accesibilidad** (`app_stop`) le quita ese servicio; se vuelve a encender en Ajustes › Accesibilidad.
- Con el **ahorro de datos**, Android añade solo un botón a los ajustes rápidos, y ahí se queda al deshacer.
- No es un antivirus permanente: revisa cuando conectas el móvil. El spyware de Estado (tipo Pegasus) no se puede detectar con fiabilidad por ADB.
- Wi-Fi solo en Android 11 o más.
- Escribir por pantalla: solo letras sin acentos.
- Archivar apps (`pm archive`) no se hace: no se puede garantizar el deshacer.
- Las descripciones de Universal Android Debloater están en inglés; Claude las explica en español.

## Licencia

[GPL-3.0](LICENSE). Proyectos y datos de terceros: [NOTICE](NOTICE.md).
