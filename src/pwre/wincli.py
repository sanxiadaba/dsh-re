"""re win：运行时窗口/进程观测。

窗口层不做第二份实现——全部通过 desk.exe 的 JSON 契约拿数据（硬依赖，缺了就报错）。
这里只负责把结果整理成给人看的紧凑文本，以及 --json 的原样透传。
"""

from __future__ import annotations

from . import deskproc
from .out import emit


def add_parser(subparsers) -> None:
    """由 cli.build_parser 调用：注册 `re win`。"""
    parser = subparsers.add_parser(
        "win",
        help="运行时窗口：列窗口、看变化、判卡死（走 desk 的硬依赖）",
    )
    parser.add_argument("--all", action="store_true", help="连隐藏窗口一起列（默认只要可见的）")
    parser.add_argument("--pid", type=int, default=None, help="只看这个进程的窗口")
    parser.add_argument("--title", default=None, help="按标题子串过滤")
    parser.add_argument("--watch", type=float, default=None, metavar="秒",
                        help="采样这段时间，只输出变化事件（含出现顺序与卡死）")
    parser.add_argument("--interval-ms", type=int, default=200, help="采样间隔（默认 200ms）")
    parser.add_argument("--state", action="store_true", help="看响应性/线程数/挂死，而不是列窗口")
    parser.add_argument("--window", default=None, help="配合 --state：只看这个窗口 id（w-xxxx）")
    parser.set_defaults(func=cmd_win)


def _where(row: dict) -> str:
    if not row.get("visible", True):
        return "隐藏"
    if row.get("minimized"):
        return "最小化"
    return "可见"


def _line(row: dict) -> str:
    hwnd = row.get("hwnd")
    hwnd_text = f"0x{hwnd:X}" if isinstance(hwnd, int) else str(hwnd or "?")
    bits = [
        hwnd_text,
        f"{_where(row):<3}",
        f"pid {row.get('pid', '?'):<6}",
    ]
    if row.get("hung"):
        bits.append("未响应")
    if row.get("ghost"):
        bits.append("幽灵窗")
    if row.get("topmost"):
        bits.append("置顶")
    rect = row.get("rect") or {}
    if rect:
        width = rect.get("w", rect.get("width", 0))
        height = rect.get("h", rect.get("height", 0))
        bits.append(f"{rect.get('x', 0)},{rect.get('y', 0)} {width}x{height}")
    bits.append(str(row.get("class", "")))
    bits.append(f"[{row.get('title', '')}]")
    return "  ".join(part for part in bits if part)


def _cmd_list(args) -> int:
    rows = deskproc.windows(all_windows=args.all, pid=args.pid, title=args.title)
    hidden = sum(1 for row in rows if not row.get("visible", True))
    hung = sum(1 for row in rows if row.get("hung"))
    head = f"窗口 {len(rows)} 个"
    if hidden:
        head += f"（隐藏 {hidden}）"
    if hung:
        head += f"（未响应 {hung}）"
    lines = [head]
    for row in rows:
        lines.append("  " + _line(row))
    if not rows:
        lines.append("  没有匹配的窗口")
    emit(args, lines, {"count": len(rows), "hidden": hidden, "hung": hung, "windows": rows})
    return 0


def _cmd_watch(args) -> int:
    data = deskproc.watch(args.watch, interval_ms=args.interval_ms, pid=args.pid,
                          title=args.title, all_windows=args.all)
    events = list(data.get("events") or [])
    lines = [f"窗口变化 {args.watch:g}s 采样，{len(events)} 个事件"]
    for ev in events[:60]:
        stamp = float(ev.get("t_ms", 0)) / 1000.0
        kind = str(ev.get("kind", "?"))
        title = str(ev.get("title", ""))[:56]
        extra = ""
        if ev.get("pid") is not None:
            extra = f"  pid {ev['pid']}"
        lines.append(f"  +{stamp:6.2f}s  {kind:<7}{extra}  [{title}]")
    if len(events) > 60:
        lines.append(f"  … 只列前 60 条（共 {len(events)}）")
    final = data.get("final") or []
    if final:
        lines.append(f"结束时 {len(final)} 个窗口")
    emit(args, lines, data)
    return 0


def _cmd_state(args) -> int:
    data = deskproc.state(pid=args.pid, window=args.window)
    lines: list[str] = []

    window = data.get("window")
    if isinstance(window, dict) and window:
        lines.append(f"窗口     {window.get('title', '')}  {window.get('class', '')}")
        lines.append(f"进程     pid {window.get('pid', '?')}  {window.get('exe', '')}")
        lines.append(f"判定     {'未响应（挂死）' if window.get('hung') else '响应正常'}"
                     f"{'，幽灵窗' if window.get('ghost') else ''}"
                     f"{'，前台' if window.get('foreground') else ''}")

    processes = data.get("processes")
    if isinstance(processes, list):
        lines.append(f"进程     {len(processes)} 个")
        for proc in processes:
            mark = "未响应" if not proc.get("responding", True) else "正常"
            extra = []
            if proc.get("hung"):
                extra.append(f"挂死 {proc['hung']}")
            if proc.get("hidden"):
                extra.append(f"隐藏 {proc['hidden']}")
            lines.append(f"  pid {proc.get('pid', '?'):<7} {mark:<4} 线程 {proc.get('threads', '?')}"
                         f"  窗口 {proc.get('windows_total', '?')}"
                         + ("  " + "，".join(extra) if extra else "")
                         + f"  {proc.get('exe', '')}")
    elif "responding" in data or "hung" in data:
        responding = data.get("responding")
        lines.append(f"状态     {'响应正常' if responding else '未响应（挂死）'}")
        for key in ("pid", "exe", "threads", "windows_total", "windows_visible", "windows_hidden", "windows_hung"):
            if data.get(key) is not None:
                lines.append(f"{key:<8} {data[key]}")
        if data.get("ghost"):
            lines.append("注意     存在幽灵窗口：进程已挂或已退出，窗口由 DWM 代管")
    else:
        for key, value in data.items():
            if isinstance(value, (str, int, float, bool)) or value is None:
                lines.append(f"{key:<8} {value}")
    if not lines:
        lines.append("没有拿到状态字段")
    emit(args, lines, data)
    return 0


def cmd_win(args) -> int:
    if args.watch is not None:
        return _cmd_watch(args)
    if args.state:
        return _cmd_state(args)
    return _cmd_list(args)
