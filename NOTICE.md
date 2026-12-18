# Atribuciones y licencias de terceros

droidclean se publica bajo **GPL-3.0** ([LICENSE](LICENSE)) porque incluye las listas de Universal Android Debloater, que son GPL-3.0. Las partes de terceros conservan su propia licencia. Los textos completos están en [`licenses/`](licenses), `data/third_party/licenses/` y `data/ioc/mvt/LICENSE`.

## Código y datos incluidos

| Proyecto | Licencia | Qué se usa y dónde |
|---|---|---|
| [cleanyourphone](https://github.com/jparedesDS/cleanyourphone) (CleanYourPhone contributors) | MIT | validación de paquetes, clave del móvil, guardas y catálogos; `wireless.py`, `usbdiag.py`, `bisect.py`, `upkeep.py`, `selection.py`, `brand_hints.py`, `emergency.py`; 176 perfiles de modelo (`data/profiles.json`) |
| [QR Code generator](https://github.com/nayuki/QR-Code-generator) (Project Nayuki) | MIT | `src/droidclean/_vendor/qrcodegen.py`, sin cambios, con su licencia en la cabecera |
| [android-cleanup](https://github.com/nerd-industries/android-cleanup) (Nerd Industries) | MIT | búsqueda de adb, errores de conexión, triaje, informe PDF de una página (`report_pdf.py`), rutinas de Samsung y pasos por navegador (`scan/channels.py`) |
| [NoBS-Android](https://github.com/dengjzy/NoBS-Android) (dengjzy) | MIT | reglas por ROM y lista de apps con «agitar para anuncio» (`scan/adware.py`); textos traducidos (`data/translations/nobs_es.json`) |
| [Android-Debug-Bridge-MCP](https://github.com/TiagoDanin/Android-Debug-Bridge-MCP) (Tiago Danin) | MIT | ideas reimplementadas en Python: elección del móvil, comillas, pantalla |
| [Universal Android Debloater](https://github.com/0x192/universal-android-debloater) (W1nst0n) | GPL-3.0 | lista de paquetes, convertida en `data/third_party/uad.json` con `tools/build_uad.py` |
| [Universal Android Debloater Next Generation](https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation) (Universal Debloater Alliance) | GPL-3.0 | `data/third_party/uad_ng_lists.json`, copia sin cambios de `resources/assets/uad_lists.json` (commit `31e3dea4546c`, 5 nov 2026), fusionada en `uad.json` |
| [stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) (Echap) | CC BY 4.0 | «Stalkerware indicators by Echap», commit `426156175adc`. `data/ioc/echap/*.yaml` sin cambios; `data/ioc/echap.json`: solo cambia el formato. droidclean baja versiones nuevas antes de cada revisión |
| [mvt-indicators](https://github.com/mvt-project/mvt-indicators) (MVT) | MIT | `data/ioc/mvt/` sin cambios y `data/ioc/mvt.json`, conversión. También se actualiza antes de cada revisión |
| [LibChecker-Rules](https://github.com/LibChecker/LibChecker-Rules) | Apache-2.0 | reglas de librerías y componentes, convertidas en `data/third_party/sdk_rules.json` |
| [Blocker general rules](https://github.com/lihenggui/blocker-general-rules) (lihenggui) | Apache-2.0 | prefijos de clase de 539 SDK, en el mismo `sdk_rules.json` |

## Proyectos estudiados que no tienen licencia

De **cleanyourdroid**, **android-adb-debloat**, **cleanyourandroid** y **android-ad-cleaner** (rddmwmddr) **no se ha copiado código ni textos**. Se han tomado ideas, reimplementadas, y hechos sueltos (nombres de paquetes, rutas de menú, nombres de interruptores), con textos propios. Cada fichero de datos indica de dónde sale cada hecho.

## Hechos con su fuente

- **Firmas de apps** (`data/signatures.json`): publicadas por cada fabricante en el `/.well-known/assetlinks.json` de su web; cada entrada lleva su dirección.
- **Malware de fábrica** (`data/ioc/firmware.json`): huellas, dominios y paquetes publicados por Kaspersky Securelist, Sophos, Bitdefender, Avast, Malwarebytes, HUMAN, Trend Micro y Dr.Web; cada dato lleva su enlace.
- **Marcas y menús** (`data/packages.json`, `data/settings_entries.json`, `data/brand_lists.json`): la fuente está en cada fila.

Android es una marca de Google LLC. Las demás marcas son de sus dueños. droidclean no está afiliado a ninguna.

¿Algo mal atribuido? Abre una incidencia y se corrige.
