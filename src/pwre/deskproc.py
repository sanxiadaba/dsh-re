"""desktop 的调用层：窗口/进程的运行时观测一律走 desk.exe，不在这里重复实现。

约定（见 dsh-desktop 的 README）：`desk <命令> --json` 输出
`{"ok": true, "command": "...", "data": {...}}`；`ok=false` 时 `error.code/message`。

这是**硬依赖**：找不到 desk.exe 就抛 ReError，不做降级——免得调用方以为拿到了
窗口数据，实际什么都没看到。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from .errors import ReError

DESK_ENV = "RE_DESK"
DEFAULT_TIMEOUT = 20.0


def candidate_paths() -> list[Path]:
    """按优先级列出可能的 desk.exe。"""
    found: list[Path] = []
    override = os.environ.get(DESK_ENV)
    if override:
        found.append(Path(override))
    # Windows 上 shutil.which("desk") 会命中 system32\desk.cpl（控制面板小程序），
    # 所以只认真正的可执行文件
    on_path = shutil.which("desk.exe") or shutil.which("desk")
    if on_path and Path(on_path).suffix.lower() in (".exe", ""):
        found.append(Path(on_path))
    home = Path.home()
    found.append(home / ".dsh" / "skills" / "desktop" / "desk.exe")
    found.append(Path(r"D:\repo\z_code\Git\dsh-desktop\desk.exe"))
    return found


def desk_path() -> Path:
    """找到 desk.exe；找不到就报错，并给出修法。"""
    for path in candidate_paths():
        if path.is_file():
            return path
    tried = "\n".join(f"  {p}" for p in candidate_paths())
    raise ReError(
        "找不到 desk.exe：窗口/进程观测算不了",
        hint=f"设置 {DESK_ENV}=<desk.exe 路径>，或构建 dsh-desktop（build.cmd）。已尝试：\n{tried}",
        code=3,
    )


def _invoke(args: list[str], timeout: float = DEFAULT_TIMEOUT) -> dict:
    """跑一条 desk 命令，返回 data；失败抛 ReError。"""
    exe = desk_path()
    cmd = [str(exe), *args, "--json"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise ReError(
            f"desk 超时（{timeout:g}s）：{' '.join(args)}",
            hint="目标可能挂死；先用 re win 看窗口是否响应",
            code=3,
        ) from None
    except OSError as exc:
        raise ReError(f"desk 启动失败：{exc}", hint="确认 desk.exe 能在命令行直接运行", code=3) from None

    text = (proc.stdout or "").strip()
    if not text:
        detail = (proc.stderr or "").strip().splitlines()
        tail = detail[-1] if detail else f"退出码 {proc.returncode}"
        raise ReError(f"desk 没有输出：{tail}", hint="desk.exe --help 看用法", code=3)
    try:
        payload = json.loads(text.splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise ReError(
            f"desk 输出不是 JSON：{exc}",
            hint="确认 desk 版本包含 windows/watch/state 三个命令",
            code=3,
        ) from None
    if not payload.get("ok", False):
        err = payload.get("error") or {}
        raise ReError(
            f"desk {args[0]} 失败：{err.get('message', '未知错误')}",
            hint=f"错误码 {err.get('code', '?')}；desk {args[0]} --help 看参数",
            code=3,
        )
    return payload.get("data") or {}


def windows(*, all_windows: bool = False, pid: int | None = None,
            title: str | None = None) -> list[dict]:
    """列顶层窗口（默认只要可见的；all_windows 连隐藏的也要）。"""
    args = ["windows"]
    if all_windows:
        args.append("--all")
    if pid is not None:
        args += ["--pid", str(pid)]
    if title:
        args += ["--title", title]
    data = _invoke(args)
    if not isinstance(data, dict) or "windows" not in data:
        raise ReError(
            "desk 的 windows 输出不是 {count, windows[]} 契约",
            hint="重建 dsh-desktop（build.cmd）；旧版裸数组形态已不再支持",
            code=3,
        )
    return list(data.get("windows") or [])


def watch(seconds: float, *, interval_ms: int = 200, pid: int | None = None,
          title: str | None = None, all_windows: bool = False) -> dict:
    """把窗口集合采一段时间，只返回变化事件。"""
    args = ["watch", "--seconds", f"{seconds:g}", "--interval-ms", str(interval_ms)]
    if all_windows:
        args.append("--all")
    if pid is not None:
        args += ["--pid", str(pid)]
    if title:
        args += ["--title", title]
    return _invoke(args, timeout=seconds + DEFAULT_TIMEOUT)


def state(*, pid: int | None = None, window: str | None = None) -> dict:
    """进程/窗口的响应性、线程数、挂死与幽灵窗判定。"""
    args = ["state"]
    if pid is not None:
        args += ["--pid", str(pid)]
    if window:
        args += ["--window", window]
    return _invoke(args)
