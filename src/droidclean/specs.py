"""Full technical sheet of the phone, read-only (S-35, T-1.14).

One shell round trip with section markers; parsing happens here in Python (never `| head`/`grep -m`
on the phone, N-ADC-06). Personal identifiers are never returned: properties are whitelisted and
free text is redacted (IMEI, MAC, IPv4, serials; idea from cleanyourphone scripts/feedback.py:redact, MIT).
"""
from __future__ import annotations

import re

from .adb import Adb, clean_text

MARK = "##DCSEC "
SECTIONS = {
    "props": "getprop",
    "cpuinfo": "cat /proc/cpuinfo",
    "cpufreq": "for c in /sys/devices/system/cpu/cpu[0-9]*; do echo $c $(cat $c/cpufreq/cpuinfo_min_freq 2>/dev/null) $(cat $c/cpufreq/cpuinfo_max_freq 2>/dev/null); done",
    "meminfo": "cat /proc/meminfo",
    "df": "df -k /data",
    "wm_size": "wm size",
    "wm_density": "wm density",
    "display": "dumpsys display",
    "battery": "dumpsys battery",
    "power_supply": "for f in charge_counter charge_full charge_full_design cycle_count; do echo $f=$(cat /sys/class/power_supply/battery/$f 2>/dev/null); done",
    "thermal": "dumpsys thermalservice",
    "sensors": "dumpsys sensorservice",
    "features": "pm list features",
    "kernel": "uname -a",
    "uptime": "cat /proc/uptime",
    "selinux": "getenforce",
    "su": "which su",
    "webview": "dumpsys webviewupdate",
    "pkg_system": "pm list packages -s",
    "pkg_third": "pm list packages -3",
    "pkg_disabled": "pm list packages -d",
    "gms": "cmd package list packages --show-versioncode com.google.android.gms",
}

# Whitelisted properties (never ro.serialno, IMEI, MAC, phone number, accounts).
PROP_KEYS = {
    "brand": "ro.product.brand", "manufacturer": "ro.product.manufacturer", "model": "ro.product.model",
    "device": "ro.product.device", "marketname": "ro.product.marketname",
    "soc_manufacturer": "ro.soc.manufacturer", "soc_model": "ro.soc.model", "platform": "ro.board.platform",
    "hardware": "ro.hardware", "abi": "ro.product.cpu.abi", "abilist": "ro.product.cpu.abilist",
    "egl": "ro.hardware.egl", "vulkan": "ro.hardware.vulkan",
    "android": "ro.build.version.release", "sdk": "ro.build.version.sdk",
    "security_patch": "ro.build.version.security_patch", "vendor_patch": "ro.vendor.build.security_patch",
    "base_os": "ro.build.version.base_os", "build_id": "ro.build.display.id", "build_date": "ro.build.date",
    "build_type": "ro.build.type", "build_tags": "ro.build.tags", "incremental": "ro.build.version.incremental",
    "first_api": "ro.product.first_api_level",
    "verified_boot": "ro.boot.verifiedbootstate", "flash_locked": "ro.boot.flash.locked",
    "vbmeta_state": "ro.boot.vbmeta.device_state", "debuggable": "ro.debuggable", "secure": "ro.secure",
    "crypto_state": "ro.crypto.state", "crypto_type": "ro.crypto.type",
    "treble": "ro.treble.enabled", "vndk": "ro.vndk.version", "slot_suffix": "ro.boot.slot_suffix",
    "dynamic_partitions": "ro.boot.dynamic_partitions",
    "operator": "gsm.operator.alpha", "sim_operator": "gsm.sim.operator.alpha", "network_type": "gsm.network.type",
    "sim_state": "gsm.sim.state", "multisim": "persist.radio.multisim.config",
    "hyperos": "ro.mi.os.version.name", "miui": "ro.miui.ui.version.name", "coloros": "ro.build.version.oplusrom",
    "originos": "ro.vivo.os.version", "oneui": "ro.build.version.oneui", "emui": "ro.build.version.emui",
    "magicos": "ro.build.version.magic",
}

_REDACT = [
    (re.compile(r"\b\d{15}\b"), "<IMEI?>"),
    (re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), "<MAC>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<IP>"),
    (re.compile(r"(?i)(serial(?:no|number)?\s*[=:]\s*)\S+"), r"\1<serial>"),
]


def redact(text: str) -> str:
    for rx, rep in _REDACT:
        text = rx.sub(rep, text)
    return text


def _split(raw: str) -> dict[str, str]:
    out, cur, buf = {}, None, []
    for line in raw.splitlines():
        if line.startswith(MARK):
            if cur:
                out[cur] = "\n".join(buf)
            cur, buf = line[len(MARK):].strip(), []
        elif cur:
            buf.append(line)
    if cur:
        out[cur] = "\n".join(buf)
    return out


def _kv(text: str, sep: str = ":") -> dict[str, str]:
    d = {}
    for line in text.splitlines():
        k, s, v = line.partition(sep)
        if s:
            d[k.strip()] = v.strip()
    return d


def _kb(v: str) -> int | None:
    m = re.match(r"(\d+)", v or "")
    return int(m.group(1)) if m else None


def _mb(kb: int | None) -> float | None:
    return round(kb / 1024, 1) if kb is not None else None


def parse(sections: dict[str, str]) -> dict:
    props = {m.group(1): m.group(2) for m in re.finditer(r"^\[([^\]]+)\]: \[(.*)\]$", sections.get("props", ""), re.M)}
    p = {k: props.get(v, "") for k, v in PROP_KEYS.items() if props.get(v, "")}

    cpuinfo = sections.get("cpuinfo", "")
    cores = len(re.findall(r"^processor\s*:", cpuinfo, re.M))
    hw = re.search(r"^Hardware\s*:\s*(.+)$", cpuinfo, re.M)
    freqs = []
    for line in sections.get("cpufreq", "").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2].isdigit():
            freqs.append(int(parts[2]))
    clusters = sorted({f // 1000 for f in freqs}, reverse=True)

    mem = _kv(sections.get("meminfo", ""))
    total, avail = _kb(mem.get("MemTotal", "")), _kb(mem.get("MemAvailable", ""))

    storage = {}
    df_lines = [l for l in sections.get("df", "").splitlines() if l.strip()]
    if len(df_lines) >= 2:
        f = df_lines[-1].split()
        if len(f) >= 4 and f[1].isdigit():
            storage = {"total_gb": round(int(f[1]) / 1048576, 1), "used_gb": round(int(f[2]) / 1048576, 1),
                       "free_gb": round(int(f[3]) / 1048576, 1)}

    size = re.findall(r"(Physical|Override) size: (\d+x\d+)", sections.get("wm_size", ""))
    dens = re.findall(r"(Physical|Override) density: (\d+)", sections.get("wm_density", ""))
    rates = sorted({round(float(x)) for x in re.findall(r"(?:fps|refreshRate)[=:]\s*([\d.]+)", sections.get("display", ""))
                    if 10 < float(x) < 500}, reverse=True)

    bat = _kv(sections.get("battery", ""))
    ps = _kv(sections.get("power_supply", ""), "=")
    temp = bat.get("temperature")
    battery = {
        "level": bat.get("level"), "status": bat.get("status"), "health": bat.get("health"),
        "temperature_c": round(int(temp) / 10, 1) if temp and temp.lstrip("-").isdigit() else None,
        "voltage_mv": bat.get("voltage"), "technology": bat.get("technology"),
        "charge_counter": ps.get("charge_counter") or None, "charge_full": ps.get("charge_full") or None,
        "charge_full_design": ps.get("charge_full_design") or None, "cycle_count": ps.get("cycle_count") or None,
    }
    warnings = []
    if battery["charge_full"] and battery["charge_full"] == battery["charge_full_design"]:
        warnings.append("La batería dice tener el 100 % de su capacidad de diseño: casi seguro el medidor no lo ha "
                        "aprendido; ese dato no es fiable (android-adb-debloat).")
    if battery["cycle_count"] in ("0", "1"):
        warnings.append("Contador de ciclos a 0/1: suele reiniciarse con el restablecimiento de fábrica; no es fiable.")

    thermal = re.search(r"Thermal Status:\s*(\d+)", sections.get("thermal", ""))
    sensors = len(re.findall(r"^\s*0x[0-9a-fA-F]+\)", sections.get("sensors", ""), re.M))
    features = sorted(re.findall(r"^feature:(\S+)", sections.get("features", ""), re.M))
    uptime = sections.get("uptime", "").split()
    webview = re.search(r"Current WebView package \(name, version\):\s*\(([^)]*)\)", sections.get("webview", ""))
    gms = re.search(r"versionCode:(\d+)", sections.get("gms", ""))

    security = {
        "verified_boot": p.get("verified_boot"),
        "bootloader_locked": {"1": True, "0": False}.get(p.get("flash_locked", "")),
        "vbmeta_state": p.get("vbmeta_state"),
        "selinux": sections.get("selinux", "").strip() or None,
        "debuggable_build": p.get("debuggable") == "1",
        "su_present": bool(sections.get("su", "").strip()),
        "encryption": p.get("crypto_type") or p.get("crypto_state"),
        "security_patch": p.get("security_patch"),
        "build_tags": p.get("build_tags"),
    }
    if security["verified_boot"] and security["verified_boot"] != "green":
        warnings.append(f"Arranque verificado «{security['verified_boot']}»: sistema modificado o bootloader desbloqueado.")
    if security["su_present"]:
        warnings.append("Hay un binario «su»: el móvil parece rooteado.")

    count = lambda k: len(re.findall(r"^package:", sections.get(k, ""), re.M))  # noqa: E731
    return {
        "identity": {k: p.get(k) for k in ("brand", "manufacturer", "model", "marketname", "device") if p.get(k)},
        "soc": {"manufacturer": p.get("soc_manufacturer"), "model": p.get("soc_model"), "platform": p.get("platform"),
                "hardware": p.get("hardware") or (hw.group(1).strip() if hw else None), "cores": cores or len(freqs),
                "max_mhz_by_cluster": clusters, "abi": p.get("abi"), "abilist": p.get("abilist"),
                "gpu_driver": p.get("egl"), "vulkan": p.get("vulkan")},
        "memory": {"total_mb": _mb(total), "available_mb": _mb(avail),
                   "swap_total_mb": _mb(_kb(mem.get("SwapTotal", ""))), "swap_free_mb": _mb(_kb(mem.get("SwapFree", "")))},
        "storage_data": storage,
        "display": {"size": dict(size), "density": dict(dens), "refresh_rates_hz": rates},
        "battery": battery,
        "thermal_status": int(thermal.group(1)) if thermal else None,
        "sensors_count": sensors or None,
        "software": {"android": p.get("android"), "sdk": p.get("sdk"), "first_api": p.get("first_api"),
                     "rom": {k: p[k] for k in ("hyperos", "miui", "coloros", "originos", "oneui", "emui", "magicos") if k in p},
                     "build_id": p.get("build_id"), "build_date": p.get("build_date"), "build_type": p.get("build_type"),
                     "vendor_patch": p.get("vendor_patch"), "base_os": p.get("base_os"),
                     "kernel": redact(clean_text(sections.get("kernel", "").strip(), 300)),
                     "treble": p.get("treble"), "vndk": p.get("vndk"), "ab_slots": bool(p.get("slot_suffix")),
                     "dynamic_partitions": p.get("dynamic_partitions"),
                     "webview": webview.group(1) if webview else None,
                     "play_services_version_code": gms.group(1) if gms else None},
        "security": security,
        "network": {k: p.get(k) for k in ("operator", "sim_operator", "network_type", "sim_state", "multisim") if p.get(k)},
        "features": {"count": len(features),
                     "highlights": [f for f in features if any(x in f for x in (
                         "nfc", "fingerprint", "face", "consumerir", "uwb", "euicc", "5g", "telephony.ims",
                         "wifi.aware", "wifi.direct", "bluetooth_le", "stylus", "strongbox", "hardware.vr"))]},
        "apps": {"system": count("pkg_system"), "third_party": count("pkg_third"), "disabled": count("pkg_disabled")},
        "uptime_hours": round(float(uptime[0]) / 3600, 1) if uptime and re.match(r"[\d.]+$", uptime[0]) else None,
        "warnings": warnings,
        "privacy": "IMEI, número de serie, MAC, número de teléfono y cuentas no se leen o salen tapados.",
    }


def specs(adb: Adb) -> dict:
    script = "; ".join(f"echo '{MARK}{name}'; {cmd} 2>/dev/null" for name, cmd in SECTIONS.items())
    return parse(_split(adb.shell(script, timeout=120)))
