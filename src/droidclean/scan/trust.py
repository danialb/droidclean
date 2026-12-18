"""The trust wall (S-44…S-50): where each app comes from, computed without Internet.

Levels, strongest first:
  fabrica            on a system partition or an update of a factory app (Android forces the same
                     signature for updates); worth more with verified boot green + locked bootloader;
  tienda_comprobada  installer is a store AND the package that started the install agrees (Android 11+);
  tienda_sin_comprobar installer says store (or phone-to-phone transfer) but the initiator is not shown;
  conocida           installed by hand but signed by a signer in data/signatures.json (S-45);
  desconocida        none of the above (S-46 says how it arrived: ADB, APK file, browser…).
Red flags on top: `tienda_falseada` (installer says store, initiator says otherwise: the
`adb install -i com.android.vending` trick), signature different from the authentic one (S-45),
signature changed since the last scan of this phone (memory on the PC), ECHAP indicator (D-16),
DEBUGGABLE / TEST_ONLY / very low targetSdk / sharedUserId (S-47).
Signer certificates come from apksig.py (full certificate, not the short dumpsys hash).
Writes only on the PC (the per-phone signature memory).
"""
from __future__ import annotations

import json
from datetime import datetime
from functools import lru_cache

from ..guards import DATA
from ..state import device_dir, read_json, write_json
from .adware import BROWSERS, STORES, TRANSFER

INSTALLERS_BY_HAND = {"com.google.android.packageinstaller": "instalador de APK (archivo descargado)",
                      "com.android.packageinstaller": "instalador de APK (archivo descargado)",
                      "com.samsung.android.packageinstaller": "instalador de APK (archivo descargado)",
                      "com.miui.packageinstaller": "instalador de APK (archivo descargado)",
                      "com.android.shell": "ADB (alguien con el móvil conectado a un ordenador)"}
MESSAGING = {"com.whatsapp": "WhatsApp", "org.telegram.messenger": "Telegram", "com.facebook.orca": "Messenger",
             "com.google.android.gm": "Gmail", "com.instagram.android": "Instagram"}
LOW_TARGET_SDK = 26   # below Android 8: old trick to dodge modern permission rules (S-47)


@lru_cache(maxsize=1)
def ioc_index() -> dict:
    """ECHAP (stalkerware, D-16) + mvt-indicators (spyware apps, H-24). `cert` holds SHA-1, SHA-256 and MD5 of
    signer certificates in one map (lengths never collide); `apk` holds SHA-256 of whole APKs."""
    from ..iocdata import load                        # the copy updated before the review, or the shipped one (D-36)
    data = load("echap")
    by_pkg, by_cert, by_apk = {}, {}, {}
    for e in data["entries"]:
        ref = {"name": e["name"], "type": e["type"], "source": "ECHAP"}
        for p in e["packages"]:
            by_pkg.setdefault(p, ref)
        for c in e["cert_sha1"]:
            by_cert.setdefault(c, ref)
    attribution = data["attribution"]
    mvt = load("mvt")
    for e in mvt["entries"]:
        ref = {"name": e["name"], "type": e["type"], "source": "MVT"}
        for p in e["packages"]:
            by_pkg.setdefault(p, ref)
        for hashes in e["cert"].values():
            for h in hashes:
                by_cert.setdefault(h, ref)
        for h in e["apk_sha256"]:
            by_apk.setdefault(h, ref)
    attribution += " " + mvt["attribution"]
    domains = {d.lower(): e["name"] for e in data["entries"] for d in e["c2_domains"]}
    return {"pkg": by_pkg, "cert": by_cert, "apk": by_apk, "domains": domains, "commit": (data["commit"] or "")[:12],
            "attribution": attribution}


@lru_cache(maxsize=1)
def authentic() -> dict[str, set[str]]:
    data = json.loads((DATA / "signatures.json").read_text(encoding="utf-8"))
    out: dict[str, set[str]] = {}
    for e in data["entries"]:
        out.setdefault(e["package"], set()).add(e["cert_sha256"].upper())
    return out


def who(name: str | None) -> str:
    if not name or name == "null":
        return "desconocido"
    for table in (STORES, TRANSFER, BROWSERS, MESSAGING, INSTALLERS_BY_HAND):
        if name in table:
            return table[name]
    return name


def classify(rec: dict, certs: list[dict] | None, boot_ok: bool, memory: dict | None = None) -> dict:
    """Trust level + red flags of one package record from permissions.parse_dump."""
    pkg = rec["package"]
    installer = rec.get("installerPackageName")
    initiator = rec.get("initiatingPackageName")
    origin = rec.get("originatingPackageName")
    flags, reasons = [], []
    sha1 = {c["sha1"] for c in certs or []}
    cert_hashes = sha1 | {c["sha256"] for c in certs or []} | {c["md5"] for c in certs or [] if c.get("md5")}   # H-24
    sha256 = {c["sha256"] for c in certs or []}
    if rec.get("system"):
        level = "fabrica"
        reasons.append("app del sistema" + ("" if boot_ok else " (sin arranque verificado: menos garantía)"))
    elif installer in STORES and initiator and initiator != "null":
        if initiator == installer or initiator in STORES:
            level = "tienda_comprobada"
            reasons.append(f"instalada por {STORES[installer]} y confirmada por quien inició la instalación")
        else:
            level = "desconocida"
            flags.append(("tienda_falseada", 5, f"dice venir de {STORES[installer]} pero la instalación la inició "
                                                f"{who(initiator)} (truco para parecer de la tienda)"))
    elif installer in STORES or installer in TRANSFER:
        level = "tienda_sin_comprobar"
        reasons.append(f"el instalador dice {who(installer)}; Android no muestra quién inició la instalación")
    else:
        level = "desconocida"
    if level == "desconocida" and pkg in authentic() and sha256 & authentic()[pkg]:
        level = "conocida"
        reasons.append("firmada por su desarrollador auténtico (base local de firmas)")
    if level == "desconocida":
        how = who(initiator if initiator and initiator != "null" else installer)
        reasons.append(f"instalada fuera de una tienda; llegó por: {how}" + (f" (desde {who(origin)})" if origin and origin != "null" else ""))
        if (initiator or installer) == "com.android.shell":
            flags.append(("instalada_por_adb", 2, "instalada por ADB: alguien tuvo el móvil conectado a un ordenador"))
    if pkg in authentic() and sha256 and not (sha256 & authentic()[pkg]):
        # I-19: the list holds what the maker publishes on its site; a maker may sign store builds with another key. So an
        # app confirmed by a store or the factory is never accused, and an unconfirmed store one only gets a question.
        if level == "desconocida":
            flags.append(("firma_falsa", 8, "se llama como una app conocida pero NO lleva la firma que publica su fabricante: "
                                            "clon o versión modificada"))
        elif level == "tienda_sin_comprobar":
            flags.append(("firma_distinta", 3, "su firma no es de las que publica el fabricante en su web: comprobar de dónde se instaló"))
    if memory and pkg in memory and sha256 and memory[pkg]["sha256"] not in sha256:
        flags.append(("firma_cambiada", 6, f"la firma ha cambiado desde {memory[pkg]['first_seen']}: se reinstaló desde otro sitio"))
    ioc = ioc_index()
    hit = ioc["pkg"].get(pkg) or next((ioc["cert"][c] for c in cert_hashes if c in ioc["cert"]), None)
    if hit:
        by = "firma" if any(c in ioc["cert"] for c in cert_hashes) else "nombre de paquete"
        if hit["type"] == "watchware":
            flags.append(("vigilancia", 5, f"app de vigilancia conocida ({hit['name']}, por {by}): ¿la instalaste tú?"))
        elif hit["type"] == "forense":
            flags.append(("forense", 6, f"agente de extracción forense ({hit['name']}, indicador de MVT por {by}): alguien "
                                        "volcó los datos de este móvil con una herramienta profesional"))
        elif hit.get("source") == "MVT":
            flags.append(("stalkerware", 10, f"spyware conocido: campaña {hit['name']} (indicador de MVT por {by})"))
        else:
            flags.append(("stalkerware", 10, f"stalkerware conocido: {hit['name']} (indicador de ECHAP por {by})"))
    if "DEBUGGABLE" in rec["flags"] and not rec.get("system"):
        flags.append(("depurable", 2, "versión de depuración (DEBUGGABLE): no es la que publica una tienda"))
    if "TEST_ONLY" in rec["flags"]:
        flags.append(("solo_pruebas", 2, "marcada como solo para pruebas (TEST_ONLY): solo se instala por ADB"))
    try:
        if not rec.get("system") and int(rec.get("targetSdk", "99")) < LOW_TARGET_SDK:
            flags.append(("target_bajo", 1, f"hecha para Android antiguo (targetSdk {rec['targetSdk']}): esquiva permisos modernos"))
    except ValueError:
        pass
    if rec.get("sharedUser") and not rec.get("system"):
        flags.append(("uid_compartido", 1, "comparte identidad (sharedUserId) con otra app"))
    return {"level": level, "reasons": reasons, "flags": [{"id": i, "points": p, "why": w} for i, p, w in flags],
            "installer": installer, "initiator": initiator, "originator": origin,
            "signer_sha256": sorted(sha256), "signer_sha1": sorted(sha1)}


def memory_path(device_key: str):
    return device_dir(device_key) / "signatures.json"


def load_memory(device_key: str) -> dict:
    return read_json(memory_path(device_key), {})


def remember(device_key: str, memory: dict, seen: dict[str, str]) -> None:
    """Keep the first signer seen per package on THIS phone (trust on first use) to spot later swaps."""
    now = datetime.now().isoformat(timespec="seconds")
    for pkg, sha in seen.items():
        if pkg not in memory:
            memory[pkg] = {"sha256": sha, "first_seen": now}
        memory[pkg]["last_seen"] = now
    write_json(memory_path(device_key), memory)


def summary(rows: list[dict]) -> dict:
    """S-50: «De N apps, X de fábrica, Y de tienda comprobada…»."""
    from collections import Counter
    c = Counter(r["trust"]["level"] for r in rows)
    flagged = sum(1 for r in rows if r["trust"]["flags"])
    fab = f"{c['fabrica']} de fábrica, " if c.get("fabrica") else ""
    text = (f"De {len(rows)} apps: {fab}{c.get('tienda_comprobada', 0)} de tienda comprobada, "
            f"{c.get('tienda_sin_comprobar', 0)} de tienda sin comprobar, {c.get('conocida', 0)} instaladas a mano conocidas y "
            f"{c.get('desconocida', 0)} desconocidas; {flagged} con alguna señal roja.")
    return {"counts": dict(c), "flagged": flagged, "text": text}
