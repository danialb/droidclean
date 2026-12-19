# Cómo funciona droidclean por dentro

Para quien quiera saber qué hace con su móvil antes de conectarlo, o leer el código. Para usarlo: [GUIA.md](GUIA.md). Presentación: [README](README.md).

## El recorrido de una orden

```text
Tú  ──►  Claude  ──►  servidor MCP  ──►  núcleo de droidclean  ──►  adb  ──►  móvil
         (habla)      (104 herramientas)  (reglas y guardas)       (USB o Wi-Fi)
```

- **Claude** decide qué mirar y te lo explica. No tiene acceso libre al móvil: solo puede pedir una de las herramientas.
- **El servidor MCP** (`mcp_server/server.py`) ofrece esas herramientas. Se arranca solo cuando Claude lo necesita y habla con él por la entrada y salida estándar, sin abrir ningún puerto.
- **El núcleo** (`src/droidclean/`) es Python sin dependencias. Aquí están las reglas: si algo está prohibido, se niega, diga lo que diga Claude. No hay ninguna opción para saltárselas.
- **adb** es la herramienta oficial de Android. En el móvil no se instala nada.

## Los tres tipos de herramienta

| Marca | Qué hace | Qué pide |
|---|---|---|
| **R** | solo lee | nada |
| **W** | cambia algo, siempre reversible | un plan, tu aprobación y `confirm=true` |
| **W-ui** | mueve la pantalla | pantalla desbloqueada por ti; nunca un interruptor suelto |

## Qué pasa cuando apruebas un cambio

1. **Plan.** Se cruzan las apps instaladas con las listas de droidclean. Cada fila lleva un estado: DISABLE (bajo riesgo), ASK (hay que preguntarte), KEEP (mejor no), BLOCKED (protegida), SKIP (ya estaba) o MISSING (no está). El plan caduca a los 30 minutos o si cambia el sistema del móvil. Claude no puede inventar apps: solo valen las de las listas o las que tú nombres, y tienen que estar instaladas.
2. **Aprobación.** Dices qué filas sí. Solo se aplican esas.
3. **Copia.** Tiene que existir una copia del estado del móvil para esa versión del sistema. Apunta también lo que ya estaba desactivado antes, para no reactivarlo al deshacer.
4. **Guardas.** Se vuelven a comprobar antes de cada lote: móvil de empresa, pantalla bloqueada, teclado, inicio, teléfono, SMS, bancos y apps protegidas.
5. **Journal.** El cambio se apunta **antes** de hacerlo.
6. **Aplicar.** En lotes de cinco como mucho, de una en una. Nunca se borran los datos de una app.
7. **Comprobar.** Se vuelve a leer el móvil: no basta con que diga «Success». Después de cada lote se mira que el inicio, la barra del sistema y el teclado sigan bien; si algo falla, se deshace el lote entero.

**Deshacer** usa lo apuntado en el journal: el tipo de cambio y el valor que había. Si el journal se perdiera, compara con la copia. Cada informe trae además un `restore.ps1` que funciona sin droidclean.

## Cómo decide que algo es sospechoso

| Qué busca | En qué se fija |
|---|---|
| **App espía** | indicadores públicos (nombre, firma y certificado), permisos de vigilancia juntos, accesibilidad, acceso a notificaciones, administrador del dispositivo, icono oculto y de dónde se instaló |
| **Adware** | qué app estaba delante justo antes de que saliera el anuncio, permiso para dibujar encima, notificaciones de webs, rutinas |
| **Malware de fábrica** | apps y rastros conocidos en móviles baratos. Lo detecta, pero no lo quita: está en el sistema |
| **Relleno y rastreadores** | listas propias y de Universal Android Debloater, y los SDK de anuncios que lleva cada app |
| **Estafas** | app de pago sin contacto cambiada, control remoto, reenvío de llamadas |
| **Accesos ajenos** | ordenadores autorizados a depurar el móvil que no son el tuyo |

Siempre da los motivos. «Sospechosa» no es un veredicto: puede haber falsas alarmas y también cosas que no vea.

## Las listas de malware

Vienen dos copias: una con el programa, que funciona sin Internet, y otra que se **baja** sola antes de revisar un móvil, si hay una más nueva. Se descarga solo texto, se valida con un formato estricto y nunca se ejecuta. Es la única parte del programa que usa la red (`updates.py`), y una prueba vigila que siga siendo así. Se apaga con `DROIDCLEAN_IOC_UPDATE=0`.

## Qué ve Claude y qué no

Claude recibe el resultado de las herramientas: modelo del móvil, nombres de apps, textos de la pantalla y capturas, si se piden. Antes de dárselo, droidclean tapa contraseñas, códigos de un solo uso y números de serie, y no abre pantallas de bancos. El registro del visor pasa por el mismo filtro.

## Mapa del código

| Dónde | Qué hay |
|---|---|
| `adb.py` | el único sitio que ejecuta adb: tiempo máximo, nombres validados y órdenes prohibidas que no llegan a salir |
| `device.py` · `specs.py` · `packages.py` | qué móvil es y qué apps tiene |
| `scan/` | los diagnósticos, todos de solo lectura: `adware`, `spyware`, `firmware`, `scams`, `trust`, `channels`, `permissions`, `battery`, `storage`, `bench`… |
| `plan.py` · `cleaning.py` · `presets.py` | los planes y los perfiles de limpieza |
| `guards.py` | lo que nunca se toca |
| `actions.py` · `tweaks.py` | aplicar y deshacer apps y ajustes |
| `quarantine.py` · `disarm.py` | quitar malware guardando antes el APK, o desactivarlo sin desinstalar |
| `backup.py` · `journal.py` · `reboot.py` · `bisect.py` | copia, registro de cambios, comprobación y «¿qué cambio rompió esto?» |
| `ui.py` · `touch.py` · `uiplan.py` · `recipes.py` | leer la pantalla y seguir recetas cerradas en ella |
| `apksig.py` · `arsc.py` · `apk_contents.py` | leer la firma, el nombre y el contenido de una app sin copiarla entera |
| `updates.py` · `iocdata.py` | las listas de malware |
| `viewer.py` · `eventlog.py` · `viewer_static/` | el visor en vivo, solo en tu PC |
| `report.py` · `report_pdf.py` | los informes |
| `data/` | las listas: apps, protegidas, recetas, palabras de cada marca e indicadores |
| `tools/` | pruebas, demo y actualizar datos |

Los números del estilo `F-4.1`, `S-51` o `D-36` que aparecen en los comentarios son referencias a las notas de trabajo del proyecto, que no se publican.

## Comprobar que hace lo que dice

Las pruebas usan un móvil simulado y no necesitan ninguno conectado:
```powershell
.\.venv\Scripts\python -I tools\run_tests.py
```
Tardan unos 7 minutos. Para ver una sesión completa por MCP, en segundos:
```powershell
.\.venv\Scripts\python -I tools\mcp_smoke.py
```
Y para ver en directo cada orden que se manda al móvil, abre el [visor](GUIA.md#7-el-visor-en-vivo-ver-lo-que-hace-claude).
