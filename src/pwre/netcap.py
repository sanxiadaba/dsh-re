"""抓包层：mitmproxy 启停、flow 列表/详情、HAR 导出。

mitmproxy 是可选依赖，import 全部放函数里：顶层 import 失败会被 cli 吞成"尚未实现"骨架。
设备侧代理由 re dev proxy 设，这里只管主机侧。
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .errors import ReError
from .out import emit, human_size

DEFAULT_PORT = 8080
FLOWS = "flows.mitm"
STATE = "state.json"
CA = "mitmproxy-ca-cert.pem"
INSTALL = "在仓库目录执行 .venv\\Scripts\\pip install mitmproxy"
MAX_BODY = 8 << 20  # 导出单条正文的上限

# mitmdump -w 把 flow 攒在 Python 文件缓冲里，抓包期间和硬停时 flows.mitm 都是 0 字节。
# 这个小脚本（-s 加载）在每条 flow 写完后再排一次 flush，`re net flows` 才能边抓边看。
FLUSH = """from mitmproxy import ctx
def _flush(flow):
    def _do():
        save = ctx.master.addons.get("save")
        if save and save.stream:
            save.stream.fo.flush()
    try:
        ctx.master.event_loop.call_soon(_do)
    except Exception:
        _do()
response = error = _flush
"""


def _root(outdir=None) -> Path:
    if outdir:
        return Path(outdir).resolve()
    from .engines import data_dir

    return data_dir() / "netcap"


def _read_state(root: Path) -> dict:
    try:
        data = json.loads((root / STATE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _alive(pid: int) -> bool:
    """进程还活着吗。Windows 不能 kill(pid, 0)，只能查退出码。"""
    if pid <= 0:
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True
    import ctypes

    k32 = ctypes.windll.kernel32
    handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    code = ctypes.c_ulong()
    k32.GetExitCodeProcess(handle, ctypes.byref(code))
    k32.CloseHandle(handle)
    return code.value == 259  # STILL_ACTIVE


def _candidate_mitmdump() -> str | None:
    exe = Path(sys.executable)
    return shutil.which("mitmdump") or next(
        (str(exe.with_name(n)) for n in ("mitmdump.exe", "mitmdump") if exe.with_name(n).is_file()), None)


def ensure_mitmproxy() -> str:
    """mitmdump 路径；没有就 code=3，并给一条能直接抄的安装命令。"""
    found = _candidate_mitmdump()
    if found:
        return found
    try:
        import mitmproxy  # noqa: F401
    except ImportError:
        raise ReError("缺少 mitmproxy（抓包引擎）", hint=INSTALL, code=3) from None
    raise ReError("mitmproxy 已装但找不到 mitmdump", hint="把 .venv\\Scripts 加进 PATH，或重装：" + INSTALL, code=3)


def _port_busy(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.3)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _spawn(cmd: list[str], log: Path) -> subprocess.Popen:
    with open(log, "ab") as handle:
        return subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )


def _terminate(pid: int, timeout: float = 5.0) -> None:
    """Windows 上 mitmdump 只认控制台 Ctrl+C，外部停不掉；flow 已逐条 flush，直接 /F。"""
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=10)
        return
    os.kill(pid, signal.SIGTERM)
    deadline = time.time() + timeout
    while time.time() < deadline and _alive(pid):
        time.sleep(0.1)
    if _alive(pid):
        os.kill(pid, signal.SIGKILL)


def start(port: int = DEFAULT_PORT, outdir=None) -> dict:
    """后台起 mitmdump，返回 {pid, port, outdir, ca_pem, flows, log}。"""
    mitmdump = ensure_mitmproxy()
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise ReError(f"端口不合法：{port}", hint="端口范围 1–65535，例如 --port 8081", code=2)
    root = _root(outdir)
    root.mkdir(parents=True, exist_ok=True)
    previous = _read_state(root)
    if previous and _alive(int(previous.get("pid", 0) or 0)):
        raise ReError(f"已有抓包在跑（pid={previous['pid']}）",
                      hint=f"先停掉：re net capture stop --out {root}", code=2)
    if _port_busy(port):
        raise ReError(f"端口 {port} 已被占用", hint=f"换一个端口：re net capture start --port {port + 1}", code=2)
    confdir = root / ".mitm"
    confdir.mkdir(parents=True, exist_ok=True)
    addon = confdir / "flush.py"
    addon.write_text(FLUSH, encoding="utf-8")
    proc = _spawn([mitmdump, "-q", "-p", str(port), "-w", str(root / FLOWS),
                   "--set", f"confdir={confdir}", "-s", str(addon)], root / "mitmdump.log")
    time.sleep(0.2)
    if proc.poll() is not None:
        raise ReError(f"mitmdump 启动后立刻退出（code={proc.returncode}）",
                      hint=f"看日志：{root / 'mitmdump.log'}", code=3)
    state = {"pid": proc.pid, "port": port, "outdir": str(root), "flows": str(root / FLOWS),
             "log": str(root / "mitmdump.log"), "ca_pem": str(confdir / CA)}
    (root / STATE).write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    return state


def stop(outdir=None) -> bool:
    """停掉后台 mitmdump；本来就没在跑返回 False（幂等）。"""
    root = _root(outdir)
    if not (pid := int(_read_state(root).get("pid", 0) or 0)) or not _alive(pid):
        (root / STATE).unlink(missing_ok=True)
        return False
    _terminate(pid)
    if _alive(pid):
        raise ReError(f"停不掉 pid={pid}", hint="用任务管理器结束它，或重启后再试", code=1)
    (root / STATE).unlink(missing_ok=True)
    return True


def status(outdir=None) -> dict:
    """只读状态文件 + 探活；不 import mitmproxy，缺引擎也能查。"""
    root = _root(outdir)
    state = _read_state(root)
    pid = int(state.get("pid", 0) or 0)
    running = bool(pid and _alive(pid))
    if pid and not running:
        (root / STATE).unlink(missing_ok=True)
    flows_file, ca = root / FLOWS, root / ".mitm" / CA
    return {"running": running, "pid": pid if running else None, "port": state.get("port", DEFAULT_PORT),
            "outdir": str(root), "flows": str(flows_file), "ca_pem": str(ca), "ca_exists": ca.is_file(),
            "flows_size": flows_file.stat().st_size if flows_file.is_file() else 0}


def _read(path: Path) -> list:
    """读 flow 文件。FlowReader 的迭代方式各版本不同，能 stream 就 stream。"""
    try:
        from mitmproxy.io import FlowReader
    except ImportError:
        raise ReError("缺少 mitmproxy（读 flow 需要）", hint=INSTALL, code=3) from None
    collected = []
    try:
        with open(path, "rb") as handle:
            reader = FlowReader(handle)
            if callable(getattr(reader, "stream", None)):
                return list(reader.stream())
            while True:  # 老版本只有 read()，读完抛 EOFError
                try:
                    collected.append(reader.read())
                except EOFError:
                    return collected
    except Exception as exc:  # 文件损坏或版本不兼容：给人话，不吐堆栈
        raise ReError(f"flow 文件读不了：{exc}", hint=f"可能损坏或版本不兼容；重抓：{path}", code=1) from None


def _pairs(headers) -> list[list[str]]:
    try:
        return [[str(k), str(v)] for k, v in headers.items()] if headers else []
    except (AttributeError, TypeError):
        return []


def _body(message) -> bytes:
    """优先 content（解压后，给人看），退到 raw_content。"""
    for attr in ("content", "raw_content"):
        try:
            value = getattr(message, attr, None)
        except Exception:  # mitmproxy 解压失败时属性会抛
            value = None
        if value:
            return bytes(value)
    return b""


def _row(index: int, flow) -> dict:
    request, response = getattr(flow, "request", None), getattr(flow, "response", None)
    return {"id": str(index + 1), "method": getattr(request, "method", "") or "",
            "scheme": getattr(request, "scheme", "") or "", "host": getattr(request, "host", "") or "",
            "path": getattr(request, "path", "") or "", "status": int(getattr(response, "status_code", 0) or 0),
            "size": len(_body(response)) if response is not None else 0,
            "ts": float(getattr(request, "timestamp_start", 0) or 0)}


def flows(outdir=None) -> list[dict]:
    path = _root(outdir) / FLOWS
    return [_row(i, flow) for i, flow in enumerate(_read(path))] if path.is_file() else []


def show(outdir, flow_id, body_limit: int = 8192) -> dict:
    """一条 flow 的请求/响应；正文默认截到 8 KiB，避免刷屏和误存证据。"""
    root = _root(outdir)
    path = root / FLOWS
    if not path.is_file():
        raise ReError("还没有抓到 flow", hint=f"先启动：re net capture start --out {root}", code=2)
    collected = _read(path)
    match = next(((i, f) for i, f in enumerate(collected)
                  if str(flow_id) in (str(i + 1), str(getattr(f, "id", "")))), None)
    if match is None:
        raise ReError(f"没有 id={flow_id} 的 flow", hint=f"共 {len(collected)} 条；re net flows 看列表", code=2)
    row = _row(*match)
    request, response = getattr(match[1], "request", None), getattr(match[1], "response", None)

    def side(message, body: bytes) -> dict:
        return {"headers": _pairs(getattr(message, "headers", None)),
                "body": body[:body_limit].decode("utf-8", "replace"),
                "body_size": len(body), "body_truncated": len(body) > body_limit}

    row["url"] = getattr(request, "pretty_url", None) or f"{row['scheme']}://{row['host']}{row['path']}"
    row["request"] = side(request, _body(request))
    row["response"] = side(response, _body(response)) if response is not None else None
    return row


def _har(detail: dict) -> dict:
    request, response = detail["request"], detail.get("response") or {}
    headers = lambda side: [{"name": k, "value": v} for k, v in (side or {}).get("headers", [])]
    query = [{"name": k, "value": v} for k, v in parse_qsl(urlsplit(detail["url"]).query, keep_blank_values=True)]
    entry = {
        "startedDateTime": datetime.fromtimestamp(detail["ts"] or time.time(), timezone.utc).isoformat(),
        "time": 0,
        "request": {"method": detail["method"], "url": detail["url"], "httpVersion": "HTTP/1.1",
                    "headers": headers(request), "headersSize": -1, "bodySize": request["body_size"],
                    "queryString": query},
        "response": {"status": detail["status"], "statusText": "", "httpVersion": "HTTP/1.1",
                     "headers": headers(response), "redirectURL": "", "headersSize": -1,
                     "bodySize": response.get("body_size", 0),
                     "content": {"size": response.get("body_size", 0), "text": response.get("body", ""),
                                 "mimeType": "application/octet-stream"}},
        "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
    }
    return {"log": {"version": "1.2", "creator": {"name": "pwre", "version": "0.1"}, "entries": [entry]}}


def export(outdir, flow_id, fmt: str = "har") -> Path:
    """把单条 flow 写成 HAR 1.2 或本项目 JSON；返回文件路径。"""
    if fmt not in ("har", "json"):
        raise ReError(f"不支持的导出格式：{fmt}", hint="--format har 或 --format json", code=2)
    detail = show(outdir, flow_id, MAX_BODY)
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in str(flow_id)) or "flow"
    target = _root(outdir) / "export" / f"flow-{safe}.{fmt}"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(detail if fmt == "json" else _har(detail), ensure_ascii=False, indent=2),
                      encoding="utf-8")
    return target


def add_parser(subparsers) -> None:
    """re net 的完整子命令树；由 cli._add_optional 调用。"""
    parser = subparsers.add_parser("net", help="抓包：mitmproxy 启停、flow 列表/详情/HAR 导出")
    operations = parser.add_subparsers(dest="net_cmd", metavar="<操作>")
    capture = operations.add_parser("capture", help="抓包代理：start / stop / status")
    steps = capture.add_subparsers(dest="capture_cmd", metavar="<操作>")

    def leaf(parent, name, help_text):
        child = parent.add_parser(name, help=help_text)
        child.add_argument("--out", default=None, help="抓包目录（默认 %%LOCALAPPDATA%%\\dsh-re\\netcap）")
        child.set_defaults(func=cmd_net)
        return child

    start_p = leaf(steps, "start", "后台启动 mitmdump（写 flows.mitm）")
    start_p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"监听端口（默认 {DEFAULT_PORT}）")
    leaf(steps, "stop", "停止后台 mitmdump")
    leaf(steps, "status", "是否在跑、flow 文件多大、CA 在哪")
    flows_p = leaf(operations, "flows", "列出已抓到的 flow")
    flows_p.add_argument("--limit", type=int, default=50, help="最多显示多少条（默认 50，0 表示全部）")
    show_p = leaf(operations, "show", "看一条 flow 的请求/响应（正文截断）")
    show_p.add_argument("flow_id", help="flow 序号（re net flows 第一列）")
    show_p.add_argument("--body-limit", type=int, default=8192, help="正文最多显示多少字节")
    export_p = leaf(operations, "export", "导出单条 flow 为 har/json")
    export_p.add_argument("flow_id", help="flow 序号")
    export_p.add_argument("--format", choices=["har", "json"], default="har", help="导出格式（默认 har）")
    parser.set_defaults(func=cmd_net)


def cmd_net(args):
    action = getattr(args, "net_cmd", None)
    step = getattr(args, "capture_cmd", None)
    root = _root(getattr(args, "out", None))
    if action == "capture" and step == "start":
        info = start(args.port, root)
        emit(args, [f"抓包已启动 pid={info['pid']} 端口={info['port']}（关终端不会自动停）",
                    f"flow 文件：{info['flows']}", f"CA 证书：{info['ca_pem']}",
                    f"设备代理：re dev proxy --host 127.0.0.1 --port {info['port']}",
                    "导入 CA：re dev ca"], info)
        return 0
    if action == "capture" and step == "stop":
        stopped = stop(root)
        emit(args, ["已停止" if stopped else "没有在跑的抓包"], {"stopped": stopped, "outdir": str(root)})
        return 0
    if action == "capture" and step == "status":
        info = status(root)
        lines = [f"运行中 pid={info['pid']} 端口={info['port']}" if info["running"] else "未运行",
                 f"目录：{info['outdir']}，flow：{info['flows']}（{human_size(info['flows_size'])}）",
                 f"CA：{info['ca_pem']}（{'已生成' if info['ca_exists'] else '等第一次请求后生成'}）"]
        if not info["running"]:
            lines.append(f"启动：re net capture start --port {DEFAULT_PORT} --out {info['outdir']}")
        emit(args, lines, info)
        return 0
    if action == "capture":
        print("用法：re net capture start|stop|status", file=sys.stderr)
        return 2
    if action == "flows":
        rows = flows(root)
        shown = rows[: args.limit] if args.limit and args.limit > 0 else rows
        lines = [f"{'#':>3}  {'时间':<8} {'方法':<6} {'状态':>4}  {'大小':>10}  URL"]
        if not rows:
            lines = ["还没有抓到 flow（先 re net capture start，再让设备发请求）"]
        lines += [f"{r['id']:>3}  {time.strftime('%H:%M:%S', time.localtime(r['ts'])) if r['ts'] else '--:--:--'} "
                  f"{r['method']:<6} {r['status']:>4}  {human_size(r['size']):>10}  "
                  f"{r['scheme']}://{r['host']}{r['path']}" for r in shown]
        if len(rows) > len(shown):
            lines.append(f"… 共 {len(rows)} 条，只显示前 {len(shown)} 条（--limit 调整）")
        emit(args, lines, {"count": len(rows), "flows": shown})
        return 0
    if action == "show":
        detail = show(root, args.flow_id, args.body_limit)
        lines = [f"#{detail['id']} {detail['method']} {detail['url']}",
                 f"状态 {detail['status']}  大小 {human_size(detail['size'])}  时间 "
                 f"{time.strftime('%H:%M:%S', time.localtime(detail['ts'])) if detail['ts'] else '--:--:--'}"]
        for label, side in (("请求", detail["request"]), ("响应", detail["response"])):
            if side is None:
                continue
            lines.append(f"--- {label}头（{len(side['headers'])}） ---")
            lines += [f"  {k}: {v}" for k, v in side["headers"]]
            if side["body_size"]:
                cut = "，已截断" if side["body_truncated"] else ""
                lines.append(f"--- {label}正文 {human_size(side['body_size'])}{cut} ---")
                lines += side["body"].splitlines()
        emit(args, lines, detail)
        return 0
    if action == "export":
        target = export(root, args.flow_id, args.format)
        emit(args, [f"已导出：{target}"], {"path": str(target), "format": args.format})
        return 0
    print(f"未知操作：{action}", file=sys.stderr)
    return 2
