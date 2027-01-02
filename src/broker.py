#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PermsGuard broker (M2)
- Web UI:      http://127.0.0.1:27890   (伪装值编辑 / 黑名单 / 审计日志)
- 配置下发:    config/hook-values.ini + config/launcher-rules.ini
- 原生选择器:  UI 点「选择文件夹/文件」→ 本进程弹 Windows 文件管理器对话框
- 审计:        hook.dll 通过 UDP 上报命中 → 内存滚动(默认零写盘;UI「抓取行为落盘」开关控制)
- 弹窗审批:    hook ask.mode=1 时,读取前 TCP POST /api/ask → 本进程弹三选对话框(伪装/放行/拒绝)

仅监听 127.0.0.1。停止:Ctrl+C。
"""
import json
import datetime
import pathlib
import queue
import socket
import threading
import time
import uuid
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import tkinter as tk
from tkinter import filedialog, messagebox

BASE = pathlib.Path(__file__).resolve().parent.parent          # 仓库根目录
CFG = BASE / "config"
LOGS = BASE / "logs"
UI = BASE / "ui"
FAKE_PATH = CFG / "fake-machine.json"
POLICY_PATH = CFG / "policy.json"
INI_PATH = CFG / "hook-values.ini"
PERAPP_PATH = CFG / "perapp.ini"
RULES_PATH = CFG / "launcher-rules.ini"
PRESETS_PATH = CFG / "presets.json"
AUDIT_PATH = LOGS / "audit.jsonl"

HTTP_PORT = 27890
UDP_PORT = 27891

START_TIME = time.time()
_lock = threading.Lock()            # 审计内存队列锁
POLICY_LOCK = threading.RLock()     # policy.json / presets.json 串行化(GPT 报告核心修复)
audit_tail = []          # 内存中的最近审计记录
POLICY_ERROR = ""                   # 最近一次策略文件加载/保存错误(给 UI 显示)
DIALOG_Q = queue.Queue()

# ---------------------------------------------------------------- 预设方案
def _p(name, note, **kw):
    d = {"name": name, "note": note}
    d.update(kw)
    return d

BUILTIN_PRESETS = [
    _p("美区·HUAWEI 定制(默认)", "HUAWEI 品牌 + 美区区域 + Intel 显卡 + 华为芯片(用户统一定义)",
       identity={"username": "Alex", "computer": "HUAWEI-PC", "domain": "HUAWEI-PC",
                 "machineGuid": "d2f1a9c3-8b4e-4f6a-9c2d-1e5f7a8b9c0d",
                 "productId": "00330-80000-00000-AA123", "registeredOwner": "Alex"},
       locale={"localeName": "en-US", "langId": 1033, "geoId": 244,
               "timezoneName": "Eastern Standard Time", "tzBiasMinutes": 300,
               "tzStandardName": "Eastern Standard Time", "tzDaylightName": "Eastern Daylight Time"},
       hardware={"cpuBrand": "Huawei Kunpeng 920S", "cpuVendor": "Huawei",
                 "cpuIdentifier": "Huawei Family 6 Model 0 Stepping 1", "coresLogical": 16,
                 "ramGB": 16, "ramVendor": "Ramaxel (杂牌 8Gx2)",
                 "gpu": "Intel(R) Iris(R) Xe Graphics",
                 "motherboard": "HUAWEI HKF5-WXX9", "boardSerial": "WGC0XKF5Q2P7300184",
                 "biosVendor": "American Megatrends International, LLC.", "biosVersion": "HKF5-WXX9 1.28",
                 "diskModel": "HUAWEI EH50A NVMe 1024GB", "diskSerial": "HWAG50A0Q7X21K336"},
       network={"mac": "0A-1B-2C-3D-4E-5F"}),
    _p("美区·Dell Inspiron 16 (Core Ultra 7)", "美区主流家用机:Dell + Intel Core Ultra 7 155H + Iris Xe",
       identity={"username": "Alex", "computer": "DESKTOP-A1B2C3D", "domain": "DESKTOP-A1B2C3D",
                 "machineGuid": "5c3f8e21-9d47-4b8a-a1c6-0f2e7d9b3a55",
                 "productId": "00342-39000-00000-AA456", "registeredOwner": "Alex"},
       locale={"localeName": "en-US", "langId": 1033, "geoId": 244,
               "timezoneName": "Eastern Standard Time", "tzBiasMinutes": 300,
               "tzStandardName": "Eastern Standard Time", "tzDaylightName": "Eastern Daylight Time"},
       hardware={"cpuBrand": "Intel(R) Core(TM) Ultra 7 155H", "cpuVendor": "GenuineIntel",
                 "cpuIdentifier": "Intel64 Family 6 Model 183 Stepping 1", "coresLogical": 16,
                 "ramGB": 16, "ramVendor": "Micron 8Gx2",
                 "gpu": "Intel(R) Iris(R) Xe Graphics",
                 "motherboard": "Dell Inc. 0Y0RCT", "boardSerial": "/7XKJ4W3/QSocA1",
                 "biosVendor": "Dell Inc.", "biosVersion": "1.16.0",
                 "diskModel": "WDC PC SN810 1024GB", "diskSerial": "24273W800321"},
       network={"mac": "3C-55-76-1A-2B-3D"}),
    _p("国区·华为 MateBook X Pro (Intel)", "国区在售 MateBook X Pro:Intel Core Ultra + Arc 核显 + 中文区域",
       identity={"username": "user", "computer": "HUAWEIMATEBOOK", "domain": "HUAWEIMATEBOOK",
                 "machineGuid": "a9b8c7d6-5e4f-4a3b-8c2d-7e6f5a4b3c2d",
                 "productId": "00330-60000-00000-AA789", "registeredOwner": "user"},
       locale={"localeName": "zh-CN", "langId": 2052, "geoId": 45,
               "timezoneName": "China Standard Time", "tzBiasMinutes": -480,
               "tzStandardName": "China Standard Time", "tzDaylightName": "China Standard Time"},
       hardware={"cpuBrand": "Intel(R) Core(TM) Ultra 9 285H", "cpuVendor": "GenuineIntel",
                 "cpuIdentifier": "Intel64 Family 6 Model 198 Stepping 1", "coresLogical": 16,
                 "ramGB": 32, "ramVendor": "LPDDR5X 板载",
                 "gpu": "Intel(R) Arc(TM) 140T Graphics",
                 "motherboard": "HUAWEI HKF5-XX", "boardSerial": "WGC0XKF5Q2M8900210",
                 "biosVendor": "HUAWEI", "biosVersion": "2.10",
                 "diskModel": "HUAWEI EH50A NVMe 2048GB", "diskSerial": "HWAG50A0Q8X55K901"},
       network={"mac": "34-6B-D3-77-88-9A"}),
    _p("国区·华为 MateBook Pro 鸿蒙(麒麟 X90)", "国区鸿蒙 PC:麒麟 X90 + 马良 920(注意:指令集架构保持真实以免崩溃)",
       identity={"username": "user", "computer": "MATEBOOK-PRO", "domain": "MATEBOOK-PRO",
                 "machineGuid": "f0e1d2c3-b4a5-4678-9a0b-c1d2e3f4a5b6",
                 "productId": "00330-70000-00000-AA246", "registeredOwner": "user"},
       locale={"localeName": "zh-CN", "langId": 2052, "geoId": 45,
               "timezoneName": "China Standard Time", "tzBiasMinutes": -480,
               "tzStandardName": "China Standard Time", "tzDaylightName": "China Standard Time"},
       hardware={"cpuBrand": "Huawei Kirin X90", "cpuVendor": "Huawei",
                 "cpuIdentifier": "Huawei Family 8 Model 0 Stepping 1", "coresLogical": 12,
                 "ramGB": 24, "ramVendor": "LPDDR5X 板载",
                 "gpu": "Maleoon 920 Graphics",
                 "motherboard": "HUAWEI HKG7-XX", "boardSerial": "WGC7XKG7Q3P1100462",
                 "biosVendor": "HUAWEI", "biosVersion": "3.02",
                 "diskModel": "HUAWEI EH510 NVMe 1024GB", "diskSerial": "HWAG510Q1X77K338"},
       network={"mac": "08-EA-4B-51-62-7C"}),
]

DEFAULT_POLICY = {"defaults": {"mode": "spoof"}, "blacklist": []}

FLAG_MAP = {
    "spoofIdentity": "spoof_identity", "spoofLocale": "spoof_locale",
    "spoofHardware": "spoof_hardware", "spoofRegistry": "spoof_registry",
    "spoofNetworkTables": "spoof_networktables", "spoofUserOps": "spoof_userops",
    "breakWmi": "spoof_wmi", "spoofFirmware": "spoof_firmware",
    "injectChildren": "inject_children", "hideModule": "hide_module",
    "spoofProcesses": "spoof_processes",
    "askMode": "ask",     # 特例:写成 ask.mode=... 而非 flags.*
}

# ---------------------------------------------------------------- 工具
def now_iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


def load_json(p, default):
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def load_policy_safe():
    """读策略;损坏时保留原件(.corrupt-<时间戳>)并返回默认,绝不静默覆盖。"""
    global POLICY_ERROR
    try:
        with open(POLICY_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        POLICY_ERROR = ""
        if isinstance(d, dict):
            d.setdefault("blacklist", [])
            d.setdefault("defaults", {"mode": "spoof"})
            d.setdefault("captureDisk", False)
            return d
        raise ValueError("policy is not an object")
    except FileNotFoundError:
        POLICY_ERROR = ""
        return dict(DEFAULT_POLICY)
    except Exception as e:
        POLICY_ERROR = f"policy.json 解析失败({e});已保留原件,当前使用默认值"
        try:
            if POLICY_PATH.exists():
                POLICY_PATH.rename(POLICY_PATH.with_name(
                    "policy.json.corrupt-" + time.strftime("%Y%m%d-%H%M%S")))
        except Exception:
            pass
        return dict(DEFAULT_POLICY)


def save_json_atomic(p, obj):
    """原子写:先写临时文件再 os.replace,避免半截 JSON。"""
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp-" + str(os.getpid()))
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, p)


def save_json_if_changed(p, obj):
    """统一内容变更检测(任何文件内容不变就不动 mtime)。"""
    try:
        new = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
        if p.exists() and p.read_text(encoding="utf-8") == new:
            return False
    except Exception:
        pass
    save_json_atomic(p, obj)
    return True


def save_json(p, obj):
    save_json_atomic(p, obj)


def _write_text_if_changed(p, text):
    """内容没变就不写盘(零写盘原则;仅配置实际变化时落盘)。"""
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        if p.exists() and p.read_text(encoding="utf-8") == text:
            return False
    except Exception:
        pass
    p.write_text(text, encoding="utf-8")
    return True


_capture_cache = None


def capture_on():
    """抓取行为开关(默认关);缓存到内存,避免热路径每条 UDP 都读盘。"""
    global _capture_cache
    if _capture_cache is None:
        _capture_cache = bool(load_json(POLICY_PATH, DEFAULT_POLICY).get("captureDisk", False))
    return _capture_cache


def set_capture(v):
    global _capture_cache
    _capture_cache = bool(v)


def _deep_merge(base, patch):
    """递归合并:patch 里的字段覆盖 base,base 独有的字段保留(防表单未含字段丢失)。"""
    if not isinstance(base, dict) or not isinstance(patch, dict):
        return patch
    out = dict(base)
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def write_hook_ini(fake):
    lines = []
    ident = fake.get("identity", {})
    loc = fake.get("locale", {})
    hw = fake.get("hardware", {})
    fl = fake.get("flags", {})
    misc = fake.get("misc", {})

    def kv(k, v):
        if isinstance(v, bool):
            v = "1" if v else "0"
        s = str(v).replace("\r", " ").replace("\n", " ").replace("\x00", " ")
        lines.append(f"{k}={s}")

    kv("identity.username", ident.get("username", "Alex"))
    kv("identity.computer", ident.get("computer", "HUAWEI-PC"))
    kv("identity.domain", ident.get("domain", "HUAWEI-PC"))
    kv("identity.machineguid", ident.get("machineGuid", "00000000-0000-0000-0000-000000000000"))
    kv("identity.productid", ident.get("productId", "00330-80000-00000-AA123"))
    kv("identity.registeredowner", ident.get("registeredOwner", "Alex"))
    kv("locale.name", loc.get("localeName", "en-US"))
    kv("locale.langid", loc.get("langId", 1033))
    kv("locale.geoid", loc.get("geoId", 244))
    kv("locale.tzname", loc.get("timezoneName", "Eastern Standard Time"))
    kv("locale.tzbias", loc.get("tzBiasMinutes", 300))
    kv("locale.tzstdname", loc.get("tzStandardName", "Eastern Standard Time"))
    kv("locale.tzdayname", loc.get("tzDaylightName", "Eastern Daylight Time"))
    kv("hardware.cpuname", hw.get("cpuBrand", "Huawei Kunpeng 920S"))
    kv("hardware.cpuvendor", hw.get("cpuVendor", "Huawei"))
    kv("hardware.cpuident", hw.get("cpuIdentifier", "Huawei Family 6 Model 0 Stepping 1"))
    kv("hardware.cores", hw.get("coresLogical", 16))
    kv("hardware.ramgb", hw.get("ramGB", 16))
    kv("hardware.gpu", hw.get("gpu", "Intel(R) Iris(R) Xe Graphics"))
    kv("hardware.mac", (fake.get("network", {}) or {}).get("mac", "0A-1B-2C-3D-4E-5F"))
    kv("misc.uptime_ms", misc.get("uptime_ms", 7200000))
    for jk, ik in FLAG_MAP.items():
        v = fl.get(jk, False if ik == "ask" else True)   # ask 审批默认关;其余默认开
        if ik == "ask":
            lines.append(f"ask.mode={1 if v else 0}")
        else:
            lines.append(f"flags.{ik}={1 if v else 0}")
    proc = fake.get("process", {}) or {}
    kv("process.fakepath", proc.get("fakePath", "C:\\Windows\\System32\\svchost.exe"))
    kv("process.fakecount", proc.get("fakeCount", 311))
    kv("debug.logdisk", 1 if capture_on() else 0)
    return _write_text_if_changed(INI_PATH, "\n".join(lines) + "\n")


def write_rules(policy):
    lines = [f"log_udp=127.0.0.1:{UDP_PORT}"]
    for i, e in enumerate(policy.get("blacklist", [])):
        pth = str(e.get('path', '')).replace("\r", " ").replace("\n", " ")
        lines.append(f"blacklist_{i}={pth}")
    return _write_text_if_changed(RULES_PATH, "\n".join(lines) + "\n")


def regen_all():
    fake = load_json(FAKE_PATH, {})
    policy = load_json(POLICY_PATH, DEFAULT_POLICY)
    write_hook_ini(fake)
    write_rules(policy)


def append_audit(ev):
    with _lock:
        audit_tail.append(ev)
        del audit_tail[:-500]
        if not capture_on():
            return        # 默认零落盘:审计仅内存滚动,不写任何文件
        try:
            AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
            with open(AUDIT_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        except Exception:
            pass


# ---------------------------------------------------------------- 原生选择器线程
def dialog_worker():
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    while True:
        item = DIALOG_Q.get()
        try:
            # 统一截止时间:过期的审批直接默认伪装,不弹窗、不占用队列(修复过期项堆积)
            if item.get("deadline") and time.time() > item["deadline"]:
                item["result"] = "spoof"
                item["done"].set()
                continue
            root.update_idletasks()
            if item["mode"] == "folder":
                path = filedialog.askdirectory(title="PermsGuard:选择黑名单文件夹", parent=root)
                item["result"] = path or ""
            elif item["mode"] == "file":
                path = filedialog.askopenfilename(title="PermsGuard:选择黑名单程序", parent=root)
                item["result"] = path or ""
            elif item["mode"] == "ask":
                ans = messagebox.askyesnocancel(item.get("title", "PermsGuard 权限审批"),
                                                item.get("msg", ""), parent=root)
                # 是=喂伪装值  否=放行真实值  取消=拒绝读取
                item["result"] = {True: "spoof", False: "pass", None: "deny"}[ans]
        except Exception as e:
            item["error"] = str(e)
            if item["mode"] == "ask":
                item["result"] = "spoof"   # 弹窗异常时安全默认:伪装
        item["done"].set()


# ---------------------------------------------------------------- UDP 审计
def udp_worker():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", UDP_PORT))
    while True:
        try:
            data, addr = s.recvfrom(2048)
            parts = data.decode("utf-8", "replace").split("|")
            if len(parts) >= 4 and parts[0] == "PG":
                append_audit({"ts": now_iso(), "pid": parts[1], "exe": parts[2],
                              "api": parts[3], "category": parts[4] if len(parts) > 4 else ""})
        except Exception:
            time.sleep(0.2)


# ---------------------------------------------------------------- HTTP
LOOPBACK_HOSTS = ("127.0.0.1:27890", "localhost:27890")
LOOPBACK_ORIGINS = ("http://127.0.0.1:27890", "http://localhost:27890")


class Handler(BaseHTTPRequestHandler):

    def _origin_ok(self):
        """仅本机 UI 可访问:Host 必须是回环地址;带 Origin 头(跨站 fetch)时必须同源。"""
        host = (self.headers.get("Host") or "").lower()
        if host not in LOOPBACK_HOSTS:
            return False
        org = self.headers.get("Origin")
        if org and org.rstrip("/") not in LOOPBACK_ORIGINS:
            return False
        return True
    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def log_message(self, *a):
        pass

    def do_GET(self):
        if not self._origin_ok():
            self._send(403, {"err": "forbidden origin"})
            return
        path = self.path.split("?")[0]
        if path == "/" or path == "/index.html":
            f = UI / "index.html"
            if f.exists():
                self._send(200, f.read_bytes(), "text/html; charset=utf-8")
            else:
                self._send(404, {"error": "ui/index.html missing"})
            return
        if path == "/api/perapp":
            # 读取当前每应用档案文本(修复:此前 GET 分支误引用未定义 body,导致 UI 拿空并清空档案)
            with POLICY_LOCK:
                txt = PERAPP_PATH.read_text(encoding="utf-8") if PERAPP_PATH.exists() else ""
            self._send(200, {"text": txt})
            return
        if path == "/api/presets":
            self._send(200, {"builtin": BUILTIN_PRESETS, "custom": load_json(PRESETS_PATH, [])})
            return
        if path == "/api/audit":
            n = 120
            try:
                qs = self.path.split("?")[1] if "?" in self.path else ""
                for kv in qs.split("&"):
                    if kv.startswith("n="):
                        n = max(1, min(1000, int(kv[2:])))
            except Exception:
                pass
            with _lock:
                items = list(audit_tail[-n:])
            self._send(200, {"items": list(reversed(items))})
            return
        if path == "/api/config":
            self._send(200, {"profile": load_json(FAKE_PATH, {}), "policy": load_json(POLICY_PATH, DEFAULT_POLICY),
                             "httpPort": HTTP_PORT, "udpPort": UDP_PORT})
            return
        if path == "/api/presets":
            self._send(200, {"builtin": BUILTIN_PRESETS, "custom": load_json(PRESETS_PATH, [])})
            return
        if path == "/api/audit":
            n = 120
            try:
                qs = self.path.split("?")[1] if "?" in self.path else ""
                for kv in qs.split("&"):
                    if kv.startswith("n="):
                        n = max(1, min(1000, int(kv[2:])))
            except Exception:
                pass
            with _lock:
                items = list(audit_tail[-n:])
            self._send(200, {"items": list(reversed(items))})
            return
        if path == "/api/status":
            with POLICY_LOCK:
                cap = capture_on()
                persisted = bool(load_json(POLICY_PATH, DEFAULT_POLICY).get("captureDisk", False))
                err = POLICY_ERROR
            self._send(200, {"uptimeSec": int(time.time() - START_TIME),
                             "iniMtime": INI_PATH.stat().st_mtime if INI_PATH.exists() else 0,
                             "auditCount": len(audit_tail),
                             "captureDisk": cap,
                             "capturePersisted": persisted,
                             "policyError": err})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._origin_ok():
            self._send(403, {"err": "forbidden origin"})
            return
        path = self.path.split("?")[0]
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        except Exception:
            self._send(400, {"error": "bad json"})
            return

        if path == "/api/perapp":
            txt = str(body.get("text", ""))
            lines = []
            for ln in txt.splitlines():
                ln = ln.strip()
                if not ln or ln.startswith(("#", ";")):
                    lines.append(ln)
                    continue
                if "|" not in ln or "=" not in ln.split("|", 1)[1]:
                    continue
                keypart = ln.split("|", 1)[1].split("=", 1)[0].strip()
                # 单调性:仅伪装参数与 debug.mask(兼容性)可覆盖
                if not keypart.startswith("flags.") and keypart != "debug.mask":
                    continue
                lines.append(ln)
            with POLICY_LOCK:
                changed = _write_text_if_changed(PERAPP_PATH, "\n".join(lines) + "\n")
            self._send(200, {"ok": True, "lines": len(lines), "changed": changed})
            return

        if path == "/api/config":
            profile = body.get("profile")
            if isinstance(profile, dict) and profile:
                with POLICY_LOCK:
                    # 深合并:保留表单未包含的字段(process/misc 等),避免首次保存丢配置
                    cur = load_json(FAKE_PATH, {})
                    merged = _deep_merge(cur, profile)
                    save_json_if_changed(FAKE_PATH, merged)
                    regen_all()
                self._send(200, {"ok": True, "ini": str(INI_PATH)})
            else:
                self._send(400, {"error": "profile missing"})
            return

        if path == "/api/blacklist":
            with POLICY_LOCK:
                policy = load_policy_safe()
                bl = policy.setdefault("blacklist", [])
                action = body.get("action")
                if action == "add":
                    p = (body.get("path") or "").strip()
                    mode = body.get("mode", "folder")
                    if p and not any(e.get("path") == p for e in bl):
                        bl.append({"id": uuid.uuid4().hex[:12], "mode": mode,
                                   "path": p, "added": now_iso()})
                elif action == "remove":
                    eid = str(body.get("id", ""))
                    epath = str(body.get("path", ""))
                    before = len(bl)
                    bl[:] = [e for e in bl
                             if not (eid and e.get("id") == eid or epath and e.get("path") == epath)]
                    if len(bl) == before:
                        self._send(409, {"error": "entry not found", "policy": policy})
                        return
                policy["captureDisk"] = capture_on()   # 保留当前意图,防止互相覆盖
                save_json_atomic(POLICY_PATH, policy)
                write_rules(policy)
                self._send(200, {"ok": True, "policy": policy})
            return

        if path == "/api/pick":
            item = {"mode": body.get("mode", "folder"), "done": threading.Event(), "result": "", "error": ""}
            DIALOG_Q.put(item)
            item["done"].wait(timeout=300)
            self._send(200, {"path": item["result"], "error": item.get("error", "")})
            return

        if path == "/api/ask":
            # hook.dll 命中敏感读取时的弹窗审批(同步等待用户选择)
            tmo_ms = int(body.get("timeoutMs", 4000) or 4000)
            deadline = time.time() + tmo_ms / 1000.0
            item = {"mode": "ask",
                    "title": "PermsGuard 权限审批",
                    "msg": (f"{body.get('exe','?')}(PID {body.get('pid','?')})想读取「{body.get('cat','?')}」\n"
                            f"API:{body.get('api','?')}\n\n"
                            f"是 = 喂伪装值    否 = 放行真实值    取消 = 拒绝读取\n"
                            f"(超时 {(tmo_ms // 1000)} 秒未选择将默认喂伪装值)"),
                    "deadline": deadline,
                    "done": threading.Event(), "result": "spoof", "error": ""}
            DIALOG_Q.put(item)
            item["done"].wait(timeout=max(0.1, deadline - time.time()) + 1.0)
            act = item["result"] if item["done"].is_set() else "spoof"
            append_audit({"ts": now_iso(), "pid": str(body.get("pid", "")), "exe": body.get("exe", ""),
                          "api": body.get("api", ""), "category": "ask:" + act})
            self._send(200, {"action": act})
            return

        if path == "/api/capture":
            with POLICY_LOCK:
                on = bool(body.get("on"))
                policy = load_policy_safe()
                policy["captureDisk"] = on
                try:
                    save_json_atomic(POLICY_PATH, policy)
                except Exception as e:
                    # 持久化失败:如实告知,内存仍生效但不承诺重启后保持
                    set_capture(on)
                    write_hook_ini(load_json(FAKE_PATH, {}))
                    self._send(500, {"captureDisk": on, "capturePersisted": False,
                                     "error": f"策略文件写入失败:{e}"})
                    return
                set_capture(on)
                write_hook_ini(load_json(FAKE_PATH, {}))   # 同步 debug.logdisk 给 hook.dll
                self._send(200, {"captureDisk": capture_on(), "capturePersisted": True})
            return

        if path == "/api/audit/clear":
            with _lock:
                audit_tail.clear()
            with POLICY_LOCK:
                try:
                    if AUDIT_PATH.exists():
                        AUDIT_PATH.unlink()   # 仅删除我们自己的审计日志文件
                except Exception:
                    pass
            self._send(200, {"ok": True})
            return

        if path == "/api/presets":
            if body.get("action") == "save":
                name = body.get("name") or "自定义方案"
                profile = body.get("profile")
                with POLICY_LOCK:
                    custom = load_json(PRESETS_PATH, [])
                    custom = [c for c in custom if c.get("name") != name]
                    entry = dict(profile or {})
                    entry["name"] = name
                    entry["note"] = body.get("note", "用户保存")
                    custom.append(entry)
                    save_json_if_changed(PRESETS_PATH, custom)
                self._send(200, {"ok": True})
                return
            if body.get("action") == "delete":
                name = body.get("name")
                with POLICY_LOCK:
                    custom = [c for c in load_json(PRESETS_PATH, []) if c.get("name") != name]
                    save_json_if_changed(PRESETS_PATH, custom)
                self._send(200, {"ok": True})
                return
            self._send(400, {"error": "action?"})
            return

        self._send(404, {"error": "not found"})


def main():
    CFG.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    if not FAKE_PATH.exists():
        save_json(FAKE_PATH, BUILTIN_PRESETS[0])
    if not POLICY_PATH.exists():
        save_json(POLICY_PATH, DEFAULT_POLICY)
    regen_all()

    threading.Thread(target=udp_worker, daemon=True).start()
    threading.Thread(target=dialog_worker, daemon=True).start()

    srv = ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), Handler)
    print(f"[PermsGuard] UI  : http://127.0.0.1:{HTTP_PORT}")
    print(f"[PermsGuard] audit udp 127.0.0.1:{UDP_PORT} -> {AUDIT_PATH}")
    print(f"[PermsGuard] ini : {INI_PATH}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[PermsGuard] bye")


if __name__ == "__main__":
    main()
