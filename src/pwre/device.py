"""设备层：AVD 生命周期、root、装包、转发、代理、CA。

找不到 SDK / 工具 / AVD / 串口一律报错并给下一条命令；不静默挑一个，
不用 sleep 冒充启动完成（必须等到 sys.boot_completed=1）。
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import time
from pathlib import Path

from . import engines, out
from .errors import ReError

BATCH = ".bat" if os.name == "nt" else ""
EXE = ".exe" if os.name == "nt" else ""


class DeviceError(ReError):
    """设备层错误：message 是现象，hint 是下一条命令。"""


# ---------------------------------------------------------------- SDK 定位


def _default_sdk_candidates() -> list[Path]:
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        return [Path(r"C:\Android\Sdk")] + ([Path(local) / "Android" / "Sdk"] if local else [])
    return [Path.home() / "Android" / "Sdk"]


def sdk_root() -> Path:
    """ANDROID_SDK_ROOT → ANDROID_HOME → 默认路径。变量指错目录也算错，不回落。"""
    for key in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        value = os.environ.get(key)
        if not value:
            continue
        root = Path(value)
        if not root.is_dir():
            raise DeviceError(f"{key} 指向的目录不存在：{root}",
                              hint="改正这个环境变量，或删掉它改用默认 C:\\Android\\Sdk", code=3)
        return root
    for candidate in _default_sdk_candidates():
        if candidate.is_dir():
            return candidate
    raise DeviceError("找不到 Android SDK",
                      hint="设 ANDROID_SDK_ROOT（或把 SDK 装到 C:\\Android\\Sdk）", code=3)


def _cmdline_tool(name: str) -> Path:
    root = sdk_root()
    found = [root / "cmdline-tools" / "latest" / "bin" / f"{name}{BATCH}"]
    found += sorted((root / "cmdline-tools").glob(f"*/bin/{name}{BATCH}"), reverse=True)
    for path in found:
        if path.is_file():
            return path
    raise DeviceError(
        f"SDK 里没有 {name}：{root}",
        hint="把 commandlinetools 解压到 cmdline-tools\\latest（developer.android.com/studio#command-tools）",
        code=3,
    )


def sdkmanager_path() -> Path:
    return _cmdline_tool("sdkmanager")


def avdmanager_path() -> Path:
    return _cmdline_tool("avdmanager")


def _sdk_file(relative: str, package: str) -> Path:
    path = sdk_root() / Path(relative)
    if not path.is_file():
        raise DeviceError(f"SDK 里没有 {path.name}：{path}",
                          hint=f'sdkmanager --install "{package}"', code=3)
    return path


def emulator_path() -> Path:
    return _sdk_file(f"emulator/emulator{EXE}", "emulator")


def adb_path() -> Path:
    return _sdk_file(f"platform-tools/adb{EXE}", "platform-tools")


def avd_home() -> Path:
    base = os.environ.get("ANDROID_AVD_HOME")
    if base:
        return Path(base)
    user = os.environ.get("ANDROID_USER_HOME")
    return (Path(user) if user else Path.home() / ".android") / "avd"


def list_avds() -> list[str]:
    """扫描 AVD 目录：<名字>.ini + <名字>.avd 目录成对才算一个可用 AVD。"""
    home = avd_home()
    if not home.is_dir():
        return []
    return sorted(path.stem for path in home.glob("*.ini") if (home / f"{path.stem}.avd").is_dir())


# ---------------------------------------------------------------- 进程与 adb


def _command(cmd) -> str:
    return " ".join(f'"{item}"' if " " in str(item) else str(item) for item in cmd)


def _tail(result, limit=6) -> str:
    text = (result.stdout or "") + (result.stderr or "")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return " / ".join(lines[-limit:]) or "（没有输出）"


def _run(cmd, timeout=60, env=None, check=True, input_text=None):
    """不需要 stdin 就交给 engines.run（超时 + 杀树）。

    sdkmanager 的许可证确认、avdmanager 的硬件 profile 只能靠 stdin 回答，
    而 engines.run 写死 stdin=DEVNULL，所以这两类走 _run_stdin，超时清理
    复用同一个 engines._kill_tree。
    """
    cmd = [str(item) for item in cmd]
    if input_text is None:
        result = engines.run(cmd, timeout=timeout, env=env)
    else:
        result = _run_stdin(cmd, timeout, env, input_text)
    if check and result.returncode != 0:
        raise DeviceError(f"命令失败（退出码 {result.returncode}）：{_command(cmd)}",
                          hint=f"输出：{_tail(result)}；要手工跑就复制这条命令", code=1)
    return result


def _run_stdin(cmd, timeout, env, input_text):
    cmd, wrapper = engines._batch_wrapper(cmd)
    try:
        process = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=env, text=True,
                                   encoding="utf-8", errors="replace")
        try:
            stdout, stderr = process.communicate(input=input_text, timeout=timeout)
        except subprocess.TimeoutExpired:
            engines._kill_tree(process)
            raise DeviceError(f"命令超时（{timeout}s）：{_command(cmd)}",
                              hint="网络慢就重跑同一条命令（sdkmanager 会续传）；进程树已强制结束",
                              code=1)
    except OSError as exc:
        raise DeviceError(f"启动不了 {cmd[0]}：{exc}", hint="先跑 re dev doctor 确认工具还在", code=3)
    finally:
        if wrapper is not None:
            wrapper.unlink(missing_ok=True)
    return subprocess.CompletedProcess(cmd, process.returncode, stdout, stderr)


def _env(require_java: bool = True) -> dict:
    """子进程环境：sdkmanager/avdmanager 要 JDK 17+，JAVA_HOME 指向 engines 的 JDK。"""
    env = dict(os.environ)
    if require_java:
        try:
            java = engines.require("java")
        except ReError as exc:
            raise DeviceError(exc.message, exc.hint or "运行 re setup --java", code=3)
        version = engines.java_version(java)
        if version and version < 17:
            raise DeviceError(f"sdkmanager/avdmanager 要 JDK 17+，engines 里的是 {version}",
                              hint="re setup --java 装 JDK 25 后重跑", code=3)
        env["JAVA_HOME"] = str(Path(java).parent.parent)
        env["PATH"] = str(Path(java).parent) + os.pathsep + env.get("PATH", "")
    env.setdefault("ANDROID_SDK_ROOT", str(sdk_root()))
    env.setdefault("ANDROID_HOME", str(sdk_root()))
    return env


def _avd_for_serial(serial: str) -> str | None:
    result = _run([adb_path(), "-s", serial, "emu", "avd", "name"], timeout=30, check=False)
    for line in (result.stdout or "").splitlines():
        text = line.strip()
        if text and text != "OK":
            return text
    return None


def list_running() -> list[dict]:
    """只认 emulator-NNNN；物理设备不在设备层职责里，不猜。"""
    result = _run([adb_path(), "devices", "-l"], timeout=30)
    rows = []
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or not re.fullmatch(r"emulator-\d+", parts[0]):
            continue
        rows.append({"serial": parts[0], "avd": _avd_for_serial(parts[0]), "state": parts[1]})
    return rows


def running_serial(name: str) -> str | None:
    for row in list_running():
        if row["avd"] == name:
            return row["serial"]
    return None


def _log_path(name: str) -> Path:
    directory = engines.data_dir() / "logs"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"emulator-{name}.log"


def _as_int(text: str | None) -> int | None:
    try:
        return int(text) if text else None
    except ValueError:
        return None


# ---------------------------------------------------------------- 一台 AVD


class AvdDevice:
    """一台 AVD。serial 用时才解析，启动前不猜串口。"""

    def __init__(self, name: str, serial: str | None = None):
        self.name = name
        self.serial = serial

    def _serial(self) -> str:
        if self.serial:
            return self.serial
        self.serial = running_serial(self.name)
        if not self.serial:
            raise DeviceError(f"AVD {self.name} 没有在运行",
                              hint=f"re dev start {self.name} 起一台；re dev list 看有哪些", code=1)
        return self.serial

    def adb(self, args, timeout=60, check=True):
        return _run([adb_path(), "-s", self._serial(), *[str(item) for item in args]],
                    timeout=timeout, check=check)

    def _prop(self, key: str) -> str | None:
        return (self.adb(["shell", "getprop", key], check=False).stdout or "").strip() or None

    def booted(self) -> bool:
        serial = running_serial(self.name)
        if not serial:
            return False
        self.serial = serial
        return self._prop("sys.boot_completed") == "1"

    def wait_boot(self, timeout=180) -> None:
        serial = self._serial()
        _run([adb_path(), "-s", serial, "wait-for-device"], timeout=timeout)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._prop("sys.boot_completed") == "1":
                return
            time.sleep(2)
        raise DeviceError(f"{self.name} 在 {timeout}s 内没有 sys.boot_completed=1",
                          hint=f"看模拟器日志 {_log_path(self.name)}；re dev status {self.name} 看串口",
                          code=1)

    def abi(self) -> str:
        value = self._prop("ro.product.cpu.abi")
        if not value:
            raise DeviceError(f"读不到 {self.name} 的 ABI", hint="先 re dev status 确认已启动完成", code=1)
        return value

    def status(self) -> dict:
        serial = running_serial(self.name)
        self.serial = serial
        if not serial:
            return {"name": self.name, "serial": None, "booted": False, "abi": None, "api": None}
        booted = self._prop("sys.boot_completed") == "1"
        return {"name": self.name, "serial": serial, "booted": booted,
                "abi": self._prop("ro.product.cpu.abi") if booted else None,
                "api": _as_int(self._prop("ro.build.version.sdk")) if booted else None}

    def create(self, api=35, abi="x86_64", tag="google_apis", ram=4096, force=False) -> None:
        package = f"system-images;android-{api};{tag};{abi}"
        image = sdk_root() / "system-images" / f"android-{api}" / tag / abi / "system.img"
        if not image.is_file():
            out.warn(f"缺系统镜像 {package}，开始 sdkmanager 下载（最多 3600s，断点可续）")
            _run([sdkmanager_path(), "--install", package], timeout=3600, env=_env(),
                 input_text="y\n" * 30)
            if not image.is_file():
                raise DeviceError(f"sdkmanager 装完仍没有 {image}",
                                  hint=f'手动跑：sdkmanager --install "{package}"', code=1)
        if self.name in list_avds() and not force:
            raise DeviceError(f"AVD {self.name} 已存在",
                              hint="重建加 --force（覆盖同名 AVD），或换个名字", code=2)
        _run([avdmanager_path(), "create", "avd", "-n", self.name, "-k", package,
              "-d", "pixel_6", "--force"], timeout=300, env=_env(), input_text="no\n")
        config = avd_home() / f"{self.name}.avd" / "config.ini"
        _patch_config(config, ram)
        print(f"AVD {self.name} 已创建：{config}")

    def start(self, wait=180, headless=False) -> None:
        if self.booted():
            out.warn(f"{self.name} 已在运行（{self._serial()}），只等启动完成")
            self.wait_boot(wait)
            return
        if self.name not in list_avds():
            raise DeviceError(f"没有名为 {self.name} 的 AVD",
                              hint=f"现有：{', '.join(list_avds()) or '（无）'}；re dev create {self.name}",
                              code=2)
        cmd = [emulator_path(), "-avd", self.name, "-gpu", "host", "-no-boot-anim",
               "-no-audio", "-netdelay", "none", "-netspeed", "full"]
        if headless:
            cmd.append("-no-window")
        log = _log_path(self.name)
        with open(log, "wb") as handle:
            process = subprocess.Popen([str(item) for item in cmd], stdin=subprocess.DEVNULL,
                                       stdout=handle, stderr=subprocess.STDOUT,
                                       env=_env(require_java=False))
        out.warn(f"模拟器已拉起 pid={process.pid}，日志 {log}")
        self.wait_boot(wait)

    def stop(self) -> None:
        serial = running_serial(self.name)
        if not serial:
            out.warn(f"{self.name} 没有在运行")
            return
        _run([adb_path(), "-s", serial, "emu", "kill"], timeout=60)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if not any(row["serial"] == serial for row in list_running()):
                self.serial = None
                return
            time.sleep(1)
        raise DeviceError(f"{self.name}（{serial}）60s 内没停掉",
                          hint="进程可能卡住：taskkill /F /PID <日志里的 emulator pid>", code=1)

    def root(self) -> None:
        serial = self._serial()
        result = self.adb(["root"], check=False)
        text = ((result.stdout or "") + (result.stderr or "")).lower()
        if "cannot run as root" in text or "not allowed" in text:
            raise DeviceError(f"{self.name} 的镜像不允许 adb root",
                              hint="google_play 镜像锁死 root；用 google_apis 镜像重建 AVD", code=1)
        _run([adb_path(), "-s", serial, "wait-for-device"], timeout=60)
        ident = self.adb(["shell", "id"], check=False)
        if "uid=0" not in (ident.stdout or ""):
            raise DeviceError(f"adb root 后仍不是 root：{(ident.stdout or result.stdout or '').strip()[:120]}",
                              hint="re dev status 看串口；必要时 adb kill-server 后重试", code=1)

    def install(self, apk: Path) -> None:
        path = Path(apk)
        if not path.is_file():
            raise DeviceError(f"APK 不存在：{path}", hint="检查路径；re dev install NAME <apk>", code=2)
        result = self.adb(["install", "-r", "-g", path], timeout=300, check=False)
        text = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 0 or "Success" not in text:
            raise DeviceError(f"装 {path.name} 失败：{text.strip()[:160]}",
                              hint="看上面 adb 的报错；签名冲突先 adb uninstall <包名>", code=1)

    def forward(self, local: int, remote: int) -> None:
        if not all(isinstance(port, int) and 1 <= port <= 65535 for port in (local, remote)):
            raise DeviceError(f"端口不合法：{local}/{remote}", hint="给 1–65535 的整数", code=2)
        _run([adb_path(), "-s", self._serial(), "forward", f"tcp:{local}", f"tcp:{remote}"],
             timeout=60)

    def proxy(self, hostport: str | None) -> None:
        if hostport is None:
            self.adb(["shell", "settings", "put", "global", "http_proxy", ":0"])
            self.adb(["shell", "settings", "delete", "global", "http_proxy"], check=False)
            return
        if not re.fullmatch(r"[^:\s]+:\d{1,5}", hostport):
            raise DeviceError(f"代理地址要 HOST:PORT，收到 {hostport!r}",
                              hint="例如 re dev proxy NAME 10.0.2.2:8080", code=2)
        self.adb(["shell", "settings", "put", "global", "http_proxy", hostport])

    def ca(self, pem: Path) -> None:
        path = Path(pem)
        if not path.is_file():
            raise DeviceError(f"证书不存在：{path}", hint="先导出 PEM 格式的 CA 证书", code=2)
        remote = f"/data/local/tmp/{path.name}"
        self.adb(["push", path, remote], timeout=120)
        for line in (f"证书已推到 {remote}（Android 14+ 只信系统证书，App 不认用户证书）",
                     "装成系统证书（需要可写 /system 或 Magisk 模块，hash 用 subject_hash_old）：",
                     f"  adb shell su -c 'cp {remote} /system/etc/security/cacerts/<hash>.0'",
                     "  adb shell su -c 'chmod 644 /system/etc/security/cacerts/<hash>.0'",
                     "  adb reboot"):
            print(line)

    def snapshot_save(self, tag: str) -> None:
        self._snapshot("save", tag)

    def snapshot_load(self, tag: str) -> None:
        self._snapshot("load", tag)

    def _snapshot(self, action: str, tag: str) -> None:
        tag = (tag or "").strip()
        if not tag or re.search(r"\s", tag):
            raise DeviceError(f"快照名不合法：{tag!r}", hint="不含空白，例如 clean / pre-hook", code=2)
        self.adb(["emu", "avd", "snapshot", action, tag], timeout=180)


def _patch_config(config: Path, ram: int) -> None:
    """config.ini 这几项决定模拟器"能不能用"：内存、GPU host、8G data、键盘、无边框。"""
    if not config.is_file():
        raise DeviceError(f"建完没有 config.ini：{config}", hint="avdmanager 没跑成功，看上面的输出", code=1)
    wanted = {"hw.ramSize": str(ram), "hw.gpu.enabled": "yes", "hw.gpu.mode": "host",
              "disk.dataPartition.size": "8G", "hw.keyboard": "yes", "showDeviceFrame": "no"}
    kept, seen = [], set()
    for line in config.read_text(encoding="utf-8", errors="replace").splitlines():
        key = line.split("=", 1)[0].strip()
        if key == "disk.dataPartition.path":
            continue  # <temp> 的临时 data 分区，快照留不住
        if key in wanted:
            seen.add(key)
            kept.append(f"{key} = {wanted[key]}")
        elif line.strip():
            kept.append(line)
    kept += [f"{key} = {value}" for key, value in wanted.items() if key not in seen]
    config.write_text("\n".join(kept) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- 入口


def get(name: str | None = None) -> AvdDevice:
    if name:
        if name not in list_avds():
            raise DeviceError(f"没有名为 {name} 的 AVD",
                              hint=f"现有：{', '.join(list_avds()) or '（无）'}；re dev create {name}",
                              code=2)
        return AvdDevice(name, running_serial(name))
    running = [row for row in list_running() if row["avd"]]
    if not running:
        raise DeviceError("没有正在运行的模拟器",
                          hint="re dev list 看有哪些 AVD；re dev start <名字> 起一台", code=2)
    if len(running) > 1:
        names = ", ".join(row["avd"] for row in running)
        raise DeviceError(f"有 {len(running)} 台模拟器在跑：{names}",
                          hint="明确指定名字：re dev status <名字>", code=2)
    return AvdDevice(running[0]["avd"], running[0]["serial"])


def _accel_check() -> tuple[bool, str]:
    try:
        exe = emulator_path()
        result = _run([exe, "-accel-check"], timeout=60, check=False)
    except DeviceError as exc:
        return False, exc.message
    lines = [line.strip() for line in ((result.stdout or "") + (result.stderr or "")).splitlines()
             if line.strip()]
    detail = [line for line in lines if line.lower() not in ("accel:", "accel") and not line.isdigit()]
    return result.returncode == 0, (detail[-1] if detail else (lines[-1] if lines else "（无输出）"))


def _doctor_items() -> list[dict]:
    def row(name, path, hint, ok=None):
        return {"item": name, "path": str(path) if path else None,
                "ok": bool(path) if ok is None else ok, "hint": None if path else hint}

    items: list[dict] = []
    try:
        items.append(row("sdk", sdk_root(), ""))
    except DeviceError as exc:
        return [{"item": "sdk", "path": None, "ok": False, "hint": exc.hint}]
    for name, getter, hint in (
        ("adb", adb_path, "sdkmanager --install platform-tools"),
        ("emulator", emulator_path, "sdkmanager --install emulator"),
        ("sdkmanager", sdkmanager_path, "解压 commandlinetools 到 cmdline-tools\\latest"),
        ("avdmanager", avdmanager_path, "解压 commandlinetools 到 cmdline-tools\\latest"),
    ):
        try:
            items.append(row(name, getter(), hint))
        except DeviceError:
            items.append(row(name, None, hint))
    image = sdk_root() / "system-images/android-35/google_apis/x86_64/system.img"
    items.append(row("image", image if image.is_file() else None,
                     'sdkmanager --install "system-images;android-35;google_apis;x86_64"'))
    accel_ok, accel_text = _accel_check()
    items.append({"item": "accel", "path": accel_text, "ok": accel_ok,
                  "hint": None if accel_ok else "启用 Windows 虚拟机监控程序平台（WHPX）"})
    names = list_avds()
    items.append(row("avd", ", ".join(names) if names else None, "re dev create <名字>"))
    for name, module, hint in (("frida", "frida", "pip install frida-tools"),
                               ("mitmproxy", "mitmproxy", "pip install mitmproxy")):
        found = importlib.util.find_spec(module) is not None
        items.append({"item": name, "path": module if found else None, "ok": found,
                      "hint": None if found else hint})
    for name, getter, hint in (("jadx", engines.jadx_path, "装 jadx 到 dsh-re tools 目录"),
                               ("apktool", engines.apktool_path, "装 apktool 到 dsh-re tools 目录"),
                               ("build-tools", engines.buildtools_path, "re setup --buildtools")):
        items.append(row(name, getter(), hint))
    return items


def _cmd_doctor(args) -> int:
    items = _doctor_items()
    lines = []
    for item in items:
        lines.append(f"{'OK  ' if item['ok'] else '缺  '}{item['item']:<12} {item['path'] or '—'}")
        if item["hint"]:
            lines.append(f"    -> {item['hint']}")
    broken = [item["item"] for item in items
              if item["item"] in ("sdk", "adb", "emulator") and not item["ok"]]
    lines.append(f"设备层不可用，缺：{', '.join(broken)}" if broken
                 else "设备层可用：能建 AVD、起模拟器、adb root、装包")
    out.emit(args, lines, {"items": items, "ok": not broken})
    return 3 if broken else 0


def _cmd_list(args) -> int:
    names = list_avds()
    try:
        running = list_running()
    except DeviceError as exc:
        out.warn(f"adb 不可用，只列 AVD：{exc.message}")
        running = []
    by_name = {row["avd"]: row for row in running if row["avd"]}
    lines = [f"AVD      {len(names)} 个（{avd_home()}）"]
    for name in names:
        item = by_name.get(name)
        lines.append(f"  {name:<14} {item['serial']:<16} {item['state']}" if item
                     else f"  {name:<14} {'-':<16} 未运行")
    for row in running:
        if not row["avd"]:
            lines.append(f"  {'?':<14} {row['serial']:<16} {row['state']}（读不到 AVD 名）")
    payload = {"avds": [{"name": name,
                         "serial": by_name[name]["serial"] if name in by_name else None,
                         "state": by_name[name]["state"] if name in by_name else "stopped"}
                        for name in names],
               "running": running}
    out.emit(args, lines, payload)
    return 0


def _cmd_status(args, dev: AvdDevice) -> int:
    info = dev.status()
    lines = [f"AVD      {info['name']}", f"串口     {info['serial'] or '未运行'}",
             f"booted   {'是' if info['booted'] else '否'}",
             f"ABI      {info['abi'] or '-'}", f"API      {info['api'] or '-'}"]
    out.emit(args, lines, info)
    return 0


def cmd_dev(args) -> int:
    action = getattr(args, "dev_action", None)
    if action == "doctor":
        return _cmd_doctor(args)
    if action == "list":
        return _cmd_list(args)
    if action == "create":
        AvdDevice(args.name).create(api=args.api, abi=args.abi, tag=args.tag,
                                    ram=args.ram, force=args.force)
        return 0
    if action not in ("start", "stop", "status", "snapshot", "root", "install", "proxy", "ca"):
        raise DeviceError("dev 需要子命令",
                          hint="re dev list | create | start | stop | status | snapshot | root "
                               "| install | proxy | ca | doctor", code=2)
    dev = get(args.name)
    if action == "start":
        dev.start(wait=args.wait, headless=args.headless)
        print(f"{dev.name} 已启动：{dev.serial}")
    elif action == "stop":
        dev.stop()
        print(f"{dev.name} 已停止")
    elif action == "status":
        return _cmd_status(args, dev)
    elif action == "snapshot":
        if args.snap_action == "save":
            dev.snapshot_save(args.tag)
        else:
            dev.snapshot_load(args.tag)
        print(f"快照 {args.snap_action} {args.tag} 完成")
    elif action == "root":
        dev.root()
        print(f"{dev.name} 已是 root")
    elif action == "install":
        dev.install(Path(args.apk))
        print(f"已安装 {Path(args.apk).name}")
    elif action == "proxy":
        if args.off and args.hostport:
            raise DeviceError("--off 和 HOST:PORT 只能给一个", hint="关代理只给 --off", code=2)
        if not args.off and not args.hostport:
            raise DeviceError("proxy 要给 HOST:PORT 或 --off",
                              hint="re dev proxy NAME 10.0.2.2:8080 | re dev proxy NAME --off", code=2)
        dev.proxy(None if args.off else args.hostport)
        print(f"代理{'已关闭' if args.off else '设为 ' + args.hostport}")
    elif action == "ca":
        dev.ca(Path(args.pem))
    return 0


def add_parser(subparsers) -> None:
    parser = subparsers.add_parser("dev", help="设备/模拟器：AVD 生命周期、root、装包、代理")
    parser.set_defaults(func=cmd_dev)
    sub = parser.add_subparsers(dest="dev_cmd", metavar="<子命令>")

    def branch(action, text):
        child = sub.add_parser(action, help=text)
        child.set_defaults(dev_action=action)
        return child

    branch("list", "列出 AVD 与运行中的模拟器")
    q = branch("create", "创建 AVD（缺系统镜像先装）")
    q.add_argument("name")
    q.add_argument("--api", type=int, default=35, help="API 级别（默认 35）")
    q.add_argument("--abi", default="x86_64", help="ABI（默认 x86_64）")
    q.add_argument("--tag", default="google_apis", help="镜像 tag（默认 google_apis，可 root）")
    q.add_argument("--ram", type=int, default=4096, help="内存 MB（默认 4096）")
    q.add_argument("--force", action="store_true", help="覆盖同名 AVD")
    q = branch("start", "启动模拟器并等到 boot_completed")
    q.add_argument("name")
    q.add_argument("--wait", type=int, default=180, help="等启动完成的秒数（默认 180）")
    q.add_argument("--headless", action="store_true", help="不开窗口（-no-window）")
    q = branch("stop", "停止模拟器（adb emu kill）")
    q.add_argument("name")
    q = branch("status", "一台 AVD 的串口、boot、ABI、API")
    q.add_argument("name")
    q = branch("snapshot", "快照 save / load")
    q.add_argument("snap_action", choices=("save", "load"))
    q.add_argument("name")
    q.add_argument("tag")
    q = branch("root", "adb root 并确认 uid=0")
    q.add_argument("name")
    q = branch("install", "装 APK（adb install -r -g）")
    q.add_argument("name")
    q.add_argument("apk")
    q = branch("proxy", "设备全局 http_proxy（--off 关闭）")
    q.add_argument("name")
    q.add_argument("hostport", nargs="?", default=None, help="HOST:PORT，例如 10.0.2.2:8080")
    q.add_argument("--off", action="store_true", help="关掉代理")
    q = branch("ca", "CA 证书推到设备并打印装系统证书步骤")
    q.add_argument("name")
    q.add_argument("pem")
    branch("doctor", "体检：SDK/adb/emulator/镜像/加速/AVD/工具")
