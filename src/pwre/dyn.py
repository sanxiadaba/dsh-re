"""frida 插桩层（按 frida 16.x 内置 Java bridge 写，不 require 任何 npm 包）：部署 server、起会话跑脚本（frida 惰性 import，缺了给 code=3）。"""
import json, socket, sys, time
from pathlib import Path
from . import engines
from .errors import ReError
from .out import emit
PORT = 27042; REMOTE = "/data/local/tmp/frida-server"
SCRIPT_DIR = Path(__file__).resolve().parent / "frida_scripts"
INSTALL = "pip install frida==16.7.19 frida-tools==13.7.1（Java bridge 内置在 16.x；17 已拆成 npm 包，本簇不用）"
ABI_ALIASES = {"arm64-v8a": "arm64", "armeabi-v7a": "arm", "armeabi": "arm", "arm64": "arm64", "arm": "arm", "x86_64": "x86_64", "x86": "x86"}
def _frida():
    try:
        import frida
    except ImportError as exc:
        raise ReError("没有安装 frida 客户端，插桩不可用", hint=INSTALL, code=3) from exc
    return frida
def ensure_frida() -> tuple[str, str]:
    """(python 客户端版本, server 版本)。缺 frida → code=3；版本不一致直接报错。"""
    frida = _frida()
    host = str(getattr(frida, "__version__", "") or "")
    if not host:
        try:
            from importlib.metadata import version as dist_version
            host = dist_version("frida")
        except Exception:
            host = ""
    if not host:
        raise ReError("读不到 frida 版本号，无法保证与 server 一致", hint=INSTALL, code=3)
    if int(host.split(".")[0]) >= 17: raise ReError("frida 17 把 Java bridge 拆成 npm 包，本簇脚本按 16.x 内置 Java 写", hint="pin frida==16.7.19 / frida-tools==13.7.1，server 也用 16.7.19", code=3)
    root = engines.tools_dir() / "frida-server"
    versions = sorted((p.name for p in root.iterdir() if p.is_dir()), reverse=True) if root.is_dir() else []
    server = host if host in versions or not versions else versions[0]
    if server != host:
        raise ReError(f"frida 版本不一致：python 客户端 {host}，已下载的 server {server}", hint=f"两边必须完全相同：装 {host} 的 server 或 pip install frida=={server}", code=1)
    return host, server
def _normalize_abi(abi) -> str:
    key = str(abi).strip().lower()
    if key not in ABI_ALIASES:
        raise ReError(f"不认识的 ABI：{abi}", hint="frida 支持 x86_64 / arm64 / x86 / arm（arm64-v8a 等会自动归一）", code=2)
    return ABI_ALIASES[key]
def server_path(version, abi) -> Path:
    """%LOCALAPPDATA%\\dsh-re\\tools\\frida-server\\<ver>\\frida-server-<ver>-android-<abi>。"""
    abi = _normalize_abi(abi)
    path = engines.tools_dir() / "frida-server" / str(version) / f"frida-server-{version}-android-{abi}"
    if not path.is_file():
        raise ReError(f"没有 frida-server {version}（{abi}）：{path}", hint=f"从 https://github.com/frida/frida/releases/download/{version}/frida-server-{version}-android-{abi}.xz 取，xz -d 后放到这个路径", code=3)
    return path
def _abi(dev) -> str:
    abi = getattr(dev, "abi", "")
    return _normalize_abi(abi() if callable(abi) else abi)
def deploy(dev) -> str:
    """root + push + chmod + 后台启动 + forward 27042，返回设备上的路径。"""
    _, version = ensure_frida(); abi = _abi(dev); local = server_path(version, abi)
    name = getattr(dev, "name", "?")
    if not dev.booted():
        raise ReError(f"模拟器 {name} 没启动", hint=f"先 `re dev start {name}`，等 boot_completed=1", code=1)
    dev.root()
    dev.adb(["shell", "pkill -f frida-server"], check=False)  # 旧实例还在跑时 push 会 ETXTBSY
    dev.adb(["push", str(local), REMOTE]); dev.adb(["shell", "chmod", "755", REMOTE])
    probe = dev.adb(["shell", REMOTE, "--version"], check=False)
    text = ((probe.stdout or "") + (probe.stderr or "")).strip()
    got = text.splitlines()[-1].strip() if text else ""
    if got != version:
        raise ReError(f"设备上跑不了 frida-server {version}（{abi}），返回：{got or '无输出'}", hint=f"ABI 与版本都必须匹配：换 frida-server-{version}-android-{abi}", code=1)
    dev.adb(["shell", f"nohup {REMOTE} >/dev/null 2>&1 &"], check=False)
    dev.forward(PORT, PORT)
    _wait_port()
    return REMOTE
def _wait_port(timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=0.5):
                return
        except OSError:
            time.sleep(0.25)
    raise ReError(f"frida-server 已推送，但 127.0.0.1:{PORT} 没起来", hint="adb shell 'logcat -d | grep frida' 看原因；确认 ABI 与镜像一致", code=1)
def connect(dev):
    """连 127.0.0.1:27042，重试 3 次；失败说明 server 没部署或没起来。"""
    manager = _frida().get_device_manager()
    last = None
    for _ in range(3):
        try:
            device = manager.add_remote_device(f"127.0.0.1:{PORT}")
            device.enumerate_processes()  # add_remote_device 是惰性的，探活才知道通不通
            return device
        except Exception as exc:
            last = exc; time.sleep(0.5)
    raise ReError(f"连不上 frida-server（{getattr(dev, 'name', dev)} 的 127.0.0.1:{PORT}）：{last}", hint="server 没部署？跑一次 re dyn spawn/attach 会自动部署；确认模拟器已启动且 adb root 成功", code=1)
def _source(script, args) -> str:
    return f"var __RE_ARGS__ = {json.dumps(args or {}, ensure_ascii=False)};\n" + Path(script).read_text(encoding="utf-8")
def _load(device, target, source, messages):
    session = device.attach(target)
    handle = session.create_script(source)
    def on_message(message, data):
        item = {k: v for k, v in message.items() if k in ("type", "payload")}
        if data:
            item["data_len"] = len(data)
        messages.append(item)
    handle.on("message", on_message)
    handle.load()
    return session, handle
def _close(session, handle) -> None:
    for step in (getattr(handle, "unload", None), getattr(session, "detach", None)):
        try: step and step()
        except Exception: pass
def _hold(stay) -> None:
    time.sleep(float(stay) if stay and float(stay) > 0 else 0.3)
def run(dev, target, script, spawn=False, args=None, stay=0) -> dict:
    """spawn/attach 后注入脚本，返回 {pid, messages, result}。"""
    device, messages = connect(dev), []
    if spawn:
        pid = device.spawn([str(target)])
        session, handle = _load(device, pid, _source(script, args), messages)
        try:
            device.resume(pid); _hold(stay)
        finally:
            _close(session, handle)
        return {"pid": pid, "messages": messages, "result": None}
    pid = int(target) if str(target).isdigit() else str(target)
    session, handle = _load(device, pid, _source(script, args), messages)
    try:
        _hold(stay); pid = getattr(session, "pid", pid)
    finally:
        _close(session, handle)
    return {"pid": pid, "messages": messages, "result": None}
def rpc(dev, target, script, method, args=None) -> dict:
    """附加后调脚本导出的 RPC 方法，返回 {pid, messages, result}。"""
    device, messages = connect(dev), []
    session, handle = _load(device, target, _source(script, {}), messages)
    pid = getattr(session, "pid", target)
    try:
        if method not in handle.list_exports_sync():
            raise ReError(f"脚本没有导出 RPC 方法 {method}", hint="用 rpc.exports = { ... } 导出；见 rpc_template.js", code=2)
        result = getattr(handle.exports_sync, method)(*(args or []))
    finally:
        _close(session, handle)
    return {"pid": pid, "messages": messages, "result": result}
def scripts() -> list[Path]:
    return sorted(SCRIPT_DIR.glob("*.js"))
def _resolve_script(value) -> Path:
    path = Path(value)
    if path.is_file():
        return path
    candidate = SCRIPT_DIR / (path.name if path.name.endswith(".js") else f"{path.name}.js")
    if candidate.is_file():
        return candidate
    raise ReError(f"找不到脚本：{value}", hint=f"内置脚本：{', '.join(p.name for p in scripts())}；也可以给 .js 的绝对路径", code=2)
def _ready(name):
    ensure_frida()
    try:
        from . import device
    except ImportError as exc:
        raise ReError("设备层不可用：pwre.device 没有合入", hint="等 R-01 合入；部署/连接都需要它", code=3) from exc
    dev = device.get(name)
    try:
        connect(dev)
    except ReError:
        print(f"部署 frida-server 到 {getattr(dev, 'name', '?')}…", file=sys.stderr)
        deploy(dev)
    return dev
def _call(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except ReError:
        raise
    except Exception as exc:
        raise ReError(f"frida 会话失败：{exc}", hint="确认设备已启动、包名/进程存在、脚本能解析；RE_DEBUG=1 看堆栈", code=1) from exc
def _options(pairs, text):
    if text:
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ReError(f"--args 不是合法 JSON：{exc}", code=2)
        return value if isinstance(value, list) else [value]
    result = {}
    for item in pairs or []:
        if "=" not in item:
            raise ReError(f"--arg 要 K=V 形式：{item}", code=2)
        key, value = item.split("=", 1)
        result[key] = value
    return result
def _emit_run(args, payload) -> None:
    messages = payload.get("messages") or []
    lines = [f"PID      {payload.get('pid')}", f"消息     {len(messages)} 条"]
    if payload.get("result") is not None:
        lines.insert(1, f"结果     {json.dumps(payload['result'], ensure_ascii=False, default=str)}")
    lines.extend("  " + json.dumps(item, ensure_ascii=False, default=str) for item in messages[:50])
    emit(args, lines, payload)
def _cmd_scripts(args):
    found = scripts()
    if not found:
        raise ReError("内置脚本目录是空的", hint=f"{SCRIPT_DIR}（安装包没带上？）", code=3)
    emit(args, [f"{path.name:<20} {path}" for path in found], {"scripts": [{"name": p.name, "path": str(p)} for p in found]})
    return 0
def _cmd_ps(args):
    device = connect(_ready(args.name))
    rows = [{"pid": item.pid, "name": item.name} for item in sorted(_call(device.enumerate_processes), key=lambda i: i.name.lower())]
    emit(args, [f"{row['pid']:>7}  {row['name']}" for row in rows], {"device": args.name, "server": f"127.0.0.1:{PORT}", "processes": rows})
    return 0
def _cmd_spawn(args):
    _emit_run(args, _call(run, _ready(args.name), args.package, _resolve_script(args.script), spawn=True, args=_options(args.arg, None), stay=args.stay))
    return 0
def _cmd_attach(args):
    _emit_run(args, _call(run, _ready(args.name), args.target, _resolve_script(args.script), args=_options(args.arg, None), stay=args.stay))
    return 0
def _cmd_rpc(args):
    _emit_run(args, _call(rpc, _ready(args.name), args.package, _resolve_script(args.script), args.method, _options([], args.args)))
    return 0
def cmd_dyn(args):
    handlers = {"scripts": _cmd_scripts, "ps": _cmd_ps, "spawn": _cmd_spawn, "attach": _cmd_attach, "rpc": _cmd_rpc}
    handler = handlers.get(getattr(args, "dyn_cmd", None))
    if handler is None:
        raise ReError("re dyn 缺少动作", hint="scripts / ps / spawn / attach / rpc", code=2)
    return handler(args)
def add_parser(subparsers) -> None:
    parser = subparsers.add_parser("dyn", help="frida 插桩：部署 server、列进程、spawn/attach、RPC")
    actions = parser.add_subparsers(dest="dyn_cmd", metavar="<动作>")
    p = actions.add_parser("scripts", help="列出内置 frida 脚本")
    p = actions.add_parser("ps", help="列出模拟器上的进程")
    p.add_argument("name", help="AVD 名")
    p = actions.add_parser("spawn", help="冷启动应用并注入脚本")
    p.add_argument("name", help="AVD 名")
    p.add_argument("package", help="包名")
    p.add_argument("--script", required=True, help="脚本名（frida_scripts 里）或 .js 路径")
    p.add_argument("--arg", action="append", default=[], metavar="K=V", help="传给脚本 __RE_ARGS__，可重复")
    p.add_argument("--stay", type=float, default=0.0, help="注入后保持多少秒（默认 0）")
    p = actions.add_parser("attach", help="附加到运行中的进程并注入脚本")
    p.add_argument("name", help="AVD 名")
    p.add_argument("target", help="PID 或进程/包名")
    p.add_argument("--script", required=True, help="脚本名（frida_scripts 里）或 .js 路径")
    p.add_argument("--arg", action="append", default=[], metavar="K=V", help="传给脚本 __RE_ARGS__，可重复")
    p.add_argument("--stay", type=float, default=0.0, help="附加后保持多少秒（默认 0）")
    p = actions.add_parser("rpc", help="调用脚本导出的 RPC 方法")
    p.add_argument("name", help="AVD 名")
    p.add_argument("package", help="进程/包名")
    p.add_argument("--script", required=True, help="脚本名（frida_scripts 里）或 .js 路径")
    p.add_argument("--method", required=True, help="rpc.exports 里的方法名")
    p.add_argument("--args", default=None, help="JSON 数组（位置参数），或单个 JSON 值")
    for child in actions.choices.values():
        child.set_defaults(func=cmd_dyn)
