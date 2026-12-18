"""Smoke test of the MCP server over stdio, as Claude uses it (no phone needed by default).

Usage:  .venv\\Scripts\\python -I tools\\mcp_smoke.py          fake phone (tests/fake_adb.py with state)
        .venv\\Scripts\\python -I tools\\mcp_smoke.py --real   real adb: only adb_status / device_list (read-only)
Fake mode runs the full reversible cycle: plan_apply without backup -> backup_create -> plan_create ->
plan_apply -> journal_show -> restore (dry run) -> restore -> scan_bloat -> restore_self_test ->
restore_from_backup -> device_verify -> device_reboot -> scan_spyware -> apk_signature -> spyware_advice ->
tweak_list -> tweak_plan -> plan_apply -> quarantine_plan -> plan_apply -> restore -> disarm_plan -> plan_apply -> restore -> adb_authorizations -> settings_audit -> live_activity -> scan_wakeups -> install_history -> scan_traffic -> scan_trackers -> report_create -> (lote 5, simulated screen FAKE_UI=1) scan_channels ->
web_notifications_guide -> settings_entries -> recipe_list -> screen_state -> ui_plan -> plan_apply -> restore ->
open_settings -> screen_tap_element (switch refused) -> screen_batch -> screen_key without exact device -> (lote 6)
usb_diagnose -> wifi_pair_qr -> wifi_pair_wait without confirm -> wifi_connect (public IP refused) -> wifi_devices ->
upkeep_check -> upkeep_plan -> bisect_start/answer/abort -> scan_storage -> scan_battery -> device_profile ->
selection_export -> selection_import -> storage_cleanup (caches) -> (lote 8) bench_snapshot -> bench_launch ->
bench_jank -> optimize_audit -> preset_plan -> bench_snapshot -> bench_compare -> device_insights -> thermal_test
(refused without confirm) -> storage_cleanup (flash). State goes to a temp folder, never ~/.droidclean.
Note mcp 2.x client attributes are snake_case (server_info, read_only_hint, structured_content).
"""
import asyncio
import json
import os
import sys
import tempfile

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


async def call(s, name, **args):
    r = await s.call_tool(name, args)
    text = " | ".join(getattr(c, "text", None) or f"<{type(c).__name__}>" for c in r.content)
    try:
        return json.loads(text)
    except ValueError:
        return text


async def main(real: bool) -> None:
    env = dict(os.environ)
    if not real:
        keep = os.environ.get("DROIDCLEAN_SMOKE_HOME")          # fixed folder (viewer demo): kept; a temp one is removed
        tmp = keep or tempfile.mkdtemp(prefix="dc-mcp-")
        if not keep:
            import atexit
            import shutil
            atexit.register(shutil.rmtree, tmp, True)
        os.makedirs(tmp, exist_ok=True)
        env.update(DROIDCLEAN_ADB=json.dumps([sys.executable, "-I", os.path.join(ROOT, "tests", "fake_adb.py")]),
                   FAKE_ADB_STATEFILE=os.path.join(tmp, "phone.json"), DROIDCLEAN_HOME=os.path.join(tmp, "home"),
                   FAKE_ADB_SDK="36", DROIDCLEAN_IOC_UPDATE="0", FAKE_UI="1", DROIDCLEAN_USB_LISTING="[]",
                   FAKE_ADB_EXTRA_PKGS=json.dumps(["com.google.android.gms", "com.game.fun", "com.android.chrome"]))
    params = StdioServerParameters(command=sys.executable, args=[os.path.join(ROOT, "mcp_server", "server.py")], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            init = await s.initialize()
            tools = await s.list_tools()
            print("server:", init.server_info.name, init.server_info.version, "| tools:", len(tools.tools))
            print("adb_status ->", await call(s, "adb_status"))
            print("device_list ->", await call(s, "device_list"))
            if real:
                return
            pr = await call(s, "device_probe")
            print("device_probe ->", pr["brand"], pr["model"], "Android", pr["android"])
            print("plan_apply sin backup ->", await call(s, "plan_apply", plan_id="p-00000000", packages=["com.miui.msa.global"], confirm=True))
            print("backup_create ->", (await call(s, "backup_create"))["users"])
            plan = await call(s, "plan_create", goal="ads")
            print("plan_create ->", plan["plan_id"], plan["counts"])
            a = await call(s, "plan_apply", plan_id=plan["plan_id"], packages=["com.miui.msa.global"], confirm=True)
            print("plan_apply ->", a["results"], "done", a["done"])
            print("journal_show ->", [(e["package"], e["state"]) for e in (await call(s, "journal_show"))["entries"]])
            print("restore (dry) ->", (await call(s, "restore"))["would_restore"])
            print("restore ->", (await call(s, "restore", dry_run=False, confirm=True))["restored"])
            b = await call(s, "scan_bloat")
            print("scan_bloat ->", b["counts"], b["by_kind"])
            print("restore_self_test (dry) ->", (await call(s, "restore_self_test"))["package"])
            print("restore_self_test ->", {k: v for k, v in (await call(s, "restore_self_test", confirm=True)).items() if k in ("ok", "package", "way")})
            await call(s, "plan_apply", plan_id=plan["plan_id"], packages=["com.miui.msa.global"], confirm=True)
            print("restore_from_backup (dry) ->", [r["package"] for r in (await call(s, "restore_from_backup"))["would_restore"]])
            v = await call(s, "device_verify")
            print("device_verify ->", v["ok"], v["problems"], v["crashed_since_boot"])
            rb = await call(s, "device_reboot", confirm=True)
            print("device_reboot ->", rb["outcome"], rb.get("boot_s"))
            print("restore_from_backup ->", (await call(s, "restore_from_backup", dry_run=False, confirm=True))["counts"])
            sp = await call(s, "scan_spyware")
            print("scan_spyware ->", sp["wall"]["text"], "| top:", [(x["package"], x["user"], x["score"]) for x in sp["apps"][:3]],
                  "| protocol:", "protocol" in sp)
            print("apk_signature ->", (await call(s, "apk_signature", package="com.whatsapp")).get("error", "ok"))
            print("spyware_advice ->", (await call(s, "spyware_advice"))["indirect_signals"][:2])
            tl = await call(s, "tweak_list")
            print("tweak_list ->", sorted(tl["device_tweaks"]), "| trucos:", len(tl["speed_tricks_found"]))
            tp = await call(s, "tweak_plan", tweaks=["animations", "silence"], packages=["com.free.cleaner.boost"])
            print("tweak_plan ->", tp["counts"])
            ta = await call(s, "plan_apply", plan_id=tp["plan_id"], packages=["animations", "silence:com.free.cleaner.boost"], confirm=True)
            print("plan_apply (tweaks) ->", [(x["row"], x["result"]) for x in ta["results"]])
            qp = await call(s, "quarantine_plan", packages=["com.free.cleaner.boost", "com.miui.home"])
            print("quarantine_plan ->", qp["counts"])
            qa = await call(s, "plan_apply", plan_id=qp["plan_id"], packages=["com.free.cleaner.boost"], confirm=True)
            print("plan_apply (cuarentena) ->", [(x["package"], x["result"]) for x in qa["results"]])
            print("restore (todo) ->", (await call(s, "restore", dry_run=False, confirm=True))["count"])
            dp = await call(s, "disarm_plan", packages=["com.systemservice"])
            print("disarm_plan ->", dp["counts"], [c["action"] for c in dp["rows"][0]["changes"]])
            da = await call(s, "plan_apply", plan_id=dp["plan_id"], packages=["disarm:com.systemservice"], confirm=True, protocol_ok=True)
            print("plan_apply (desarmar) ->", [(x["row"], x["result"]) for x in da["results"]])
            print("restore (desarmar) ->", (await call(s, "restore", dry_run=False, confirm=True))["count"])
            ak = await call(s, "adb_authorizations")
            print("adb_authorizations ->", [(c["computer"], c["this_pc"]) for c in ak["computers"]])
            sa_ = await call(s, "settings_audit")
            print("settings_audit ->", [f["why"][:50] for f in sa_["dangerous"]["findings"] + sa_["writers"]["findings"]])
            la = await call(s, "live_activity")
            print("live_activity ->", [(x["what"], x["installed_by_person"]) for x in la["in_use"]], "| encima:", la["overlays_now"])
            print("scan_wakeups ->", [(x["package"], x["alarm_wakeups"], x["jobs"]) for x in (await call(s, "scan_wakeups"))["apps"][:2]])
            print("install_history ->", [f["why"][:60] for f in (await call(s, "install_history"))["findings"]])
            print("scan_traffic ->", [f["why"][:60] for f in (await call(s, "scan_traffic"))["findings"]])
            st_ = await call(s, "scan_trackers")
            print("scan_trackers ->", [(x["package"], x["ads"], x["error"]) for x in st_["apps"][:3]])
            rc = await call(s, "report_create", title="Prueba", pdf=False)
            print("report_create ->", rc["files"])
            sc = await call(s, "scan_channels")
            print("scan_channels ->", sc["counts"], "| excluidos:", sc["excluded"])
            print("web_notifications_guide ->", (await call(s, "web_notifications_guide"))["active_total"], "webs activas")
            se = await call(s, "settings_entries")
            print("settings_entries ->", se["family"], len(se["entries"]), "entradas")
            print("recipe_list ->", [r["id"] for r in (await call(s, "recipe_list"))["recipes"]])
            ss = await call(s, "screen_state")
            print("screen_state ->", ss["foreground"]["package"], ss["input_ok"], ss["geometry"]["width"], "x", ss["geometry"]["height"])
            up = await call(s, "ui_plan", channels=["com.game.fun:promo"], recipes=["google_ads_personalization"])
            print("ui_plan ->", up["counts"])
            ua = await call(s, "plan_apply", plan_id=up["plan_id"], packages=[r["row"] for r in up["rows"]], confirm=True)
            print("plan_apply (pantalla) ->", [(x["row"], x["result"]) for x in ua["results"]])
            print("restore (pantalla) ->", (await call(s, "restore", plan_id=up["plan_id"], dry_run=False, confirm=True))["failed"])
            dev = (await call(s, "device_list"))["devices"][0]["serial"]
            print("screen_capture ->", str(await call(s, "screen_capture", device=dev))[:40])
            os_ = await call(s, "open_settings", device=dev, entry="google_ads")
            print("open_settings ->", os_["opened"], "| pantalla:", os_["screen"]["switches"])
            print("screen_tap_element (interruptor) ->", (await call(s, "screen_tap_element", device=dev,
                                                                       query="Inhabilitar personalización de anuncios"))["refused"][:60])
            sb = await call(s, "screen_batch", device=dev, steps=[{"step": "key", "key": "back"}, {"step": "dump"},
                                                                  {"step": "plan_apply"}])
            print("screen_batch ->", [(x["step"], x["ok"]) for x in sb["steps"]])
            print("screen_key sin serial exacto ->", (await call(s, "screen_key", device="FAKE", key="home"))["refused"][:50])
            print("usb_diagnose ->", (await call(s, "usb_diagnose"))["code"])
            qr = await call(s, "wifi_pair_qr")
            print("wifi_pair_qr ->", qr["pairing"][:3], "página:", qr["page"].endswith(".html"), "| secreto devuelto:", "password" in qr)
            print("wifi_pair_wait sin confirmar ->", (await call(s, "wifi_pair_wait", pairing=qr["pairing"]))["refused"][:45])
            print("wifi_connect IP pública ->", (await call(s, "wifi_connect", address="8.8.8.8:5555"))["refused"][:45])
            print("wifi_connect ->", (await call(s, "wifi_connect", address="192.168.1.50:41000"))["connected"])
            print("wifi_devices ->", [(d["serial"], d["transport"]) for d in (await call(s, "wifi_devices"))["devices"]])
            print("wifi_disconnect ->", (await call(s, "wifi_disconnect", address="192.168.1.50:41000"))["disconnected"])
            uk = await call(s, "upkeep_check", device="FAKE123")
            print("upkeep_check ->", len(uk["drifted"]), "deshechos | copia para este sistema:", uk["backup_for_this_build"])
            print("upkeep_plan ->", [p_["kind"] for p_ in (await call(s, "upkeep_plan", device="FAKE123"))["plans"]])
            await call(s, "plan_apply", plan_id=plan["plan_id"], packages=["com.miui.msa.global", "com.miui.analytics"], confirm=True, device="FAKE123")
            bs = await call(s, "bisect_start", device="FAKE123", confirm=True)
            print("bisect_start ->", bs["status"], bs["on_now"])
            print("bisect_answer ->", (await call(s, "bisect_answer", works=True, device="FAKE123", confirm=True))["status"])
            print("bisect_abort ->", (await call(s, "bisect_abort", device="FAKE123", confirm=True)).get("aborted"))
            sg = await call(s, "scan_storage", device="FAKE123")
            print("scan_storage ->", len(sg["big_files"]), "grandes,", len(sg["duplicates"]), "duplicados | libre", sg["data"]["free_gb"], "GB")
            print("scan_battery ->", (await call(s, "scan_battery", device="FAKE123"))["verdict"][:60])
            print("device_profile ->", ((await call(s, "device_profile", device="FAKE123"))["profile"] or {}).get("id"))
            ex = await call(s, "selection_export", device="FAKE123")
            print("selection_export ->", ex["packages"], "apps,", ex["changes"], "ajustes")
            print("selection_import ->", [p_["kind"] for p_ in (await call(s, "selection_import", path=ex["path"], device="FAKE123"))["plans"]])
            print("storage_cleanup (cachés) ->", (await call(s, "storage_cleanup", device="FAKE123", confirm=True, what="caches"))["freed_mb"], "MB")
            # lote 8: measure before promising, optimization audit, bundles
            b0 = await call(s, "bench_snapshot", device="FAKE123", label="antes")
            print("bench_snapshot ->", b0["memory"]["verdict"][:40], "| reposo", b0["idle"]["screen_off_pct_per_hour"], "%/h")
            bl = await call(s, "bench_launch", device="FAKE123", packages=["com.whatsapp"], label="antes", runs=2)
            print("bench_launch ->", bl.get("measured", bl))
            print("bench_jank ->", (await call(s, "bench_jank", device="FAKE123", package="com.whatsapp", label="antes")).get("measured"))
            oa = await call(s, "optimize_audit", device="FAKE123")
            print("optimize_audit ->", len(oa["harmful_settings"]), "ajustes dañinos,", oa["unused_count"], "apps sin uso")
            pp = await call(s, "preset_plan", preset="bateria", device="FAKE123")
            print("preset_plan (bateria) ->", [pl["counts"] for pl in pp["plans"]])
            await call(s, "bench_snapshot", device="FAKE123", label="despues")
            print("bench_compare ->", (await call(s, "bench_compare", device="FAKE123"))["summary"][:70])
            di = await call(s, "device_insights", device="FAKE123")
            print("device_insights ->", di["autostart"]["count"], "se arrancan solas | parche", di["updates"]["patch_age_days"], "días")
            print("thermal_test sin confirmar ->", (await call(s, "thermal_test", device="FAKE123")).get("refused", "")[:50])
            print("storage_cleanup (flash) ->", (await call(s, "storage_cleanup", device="FAKE123", confirm=True, what="flash")).get("note", "")[:50])
            # lote 10: permissions per app, cleaning profiles, history and emergency without the phone
            pr = await call(s, "permissions_review", device="FAKE123")
            print("permissions_review ->", pr["ask_count"], "apps con preguntas,", pr["no_questions_count"], "sin ellas")
            pl = await call(s, "permissions_plan", device="FAKE123", remove=["com.whatsapp:contactos"])
            print("permissions_plan ->", [(r["row"], r["status"]) for r in pl["rows"]])
            print("cleaning_profile (lista) ->", [x["profile"] for x in (await call(s, "cleaning_profile"))["profiles"]])
            cp = await call(s, "cleaning_profile", profile="padres", device="FAKE123")
            print("cleaning_profile (padres) ->", len(cp["apps"]["rows"]), "apps propuestas")
            print("scan_scams ->", (await call(s, "scan_scams", device="FAKE123"))["summary"])
            print("scan_changes ->", (await call(s, "scan_changes", device="FAKE123"))["look_first"][:3])
            hi = await call(s, "history_list")
            print("history_list ->", [(c["name"], c["changes"], "cambios") for c in hi["phones"]])
            eg = await call(s, "emergency_guide")
            print("emergency_guide ->", len(eg["steps"]), "pasos, ficheros:", sorted(eg["kits"][0]["files"]))


if __name__ == "__main__":
    asyncio.run(main("--real" in sys.argv))
