"""APK 结构：壳、框架、权限、原生库、SDK 线索。

`re unpack` 只把 APK 当 zip 摊开，拿不到"这是什么 App、有没有壳、逻辑在哪"。
这个模块补的就是第一眼要看的结论：包名/版本、框架（Flutter/RN/Unity…）、
加固特征、原生库与资产清单、以及能对上的第三方 SDK。
"""

import os
import zipfile
import zlib
from collections import Counter
from pathlib import Path

from . import arsc, axml, engines
from .detect import entropy
from .errors import ReError
from .out import emit, human_size, warn

FRAMEWORKS = [
    ("Flutter", ("libflutter.so", "libapp.so", "assets/flutter_assets/")),
    ("React Native", ("libreactnativejni.so", "assets/index.android.bundle")),
    ("Unity", ("libunity.so", "assets/bin/Data/")),
    ("Cocos", ("libcocos2djs.so", "libcocos2d.so", "assets/src/cocos2d-jsb.js")),
    ("Xamarin", ("assemblies/", "libmonodroid.so")),
    ("Cordova", ("assets/www/cordova.js",)),
    ("Capacitor", ("assets/public/capacitor.config.json",)),
    ("Kotlin Multiplatform", ("libshared.so",)),
]

PACKERS = {
    "libjiagu.so": "360 加固",
    "libjiagu_art.so": "360 加固",
    "libjiagu_x86.so": "360 加固",
    "libsgmain.so": "阿里聚安全",
    "libsgsecuritybody.so": "阿里聚安全",
    "libshell.so": "腾讯乐固",
    "libshellx.so": "腾讯乐固",
    "libDexHelper.so": "梆梆加固",
    "libDexHelper-x86.so": "梆梆加固",
    "libnesec.so": "网易易盾",
    "libnsaferonly.so": "网易易盾",
    "libexec.so": "爱加密",
    "libexecmain.so": "爱加密",
    "libmobisec.so": "阿里加固",
    "libbaiduprotect.so": "百度加固",
    "libprotectClass.so": "盛大加固",
}

SDK_HINTS = [
    ("华为 Ads-Identifier（OAID）", "ads-identifier"),
    ("MSA OAID", "com.bun.miitmdid"),
    ("Google AdMob", "com.google.android.gms.ads"),
    ("穿山甲 Pangle", "com.bytedance.sdk.openadsdk"),
    ("腾讯优量汇 GDT", "com.qq.e"),
    ("快手广告", "com.kwad"),
    ("Sigmob", "com.sigmob"),
    ("Mintegral", "com.mbridge"),
    ("友盟统计", "com.umeng"),
    ("Bugly", "com.tencent.bugly"),
    ("极光推送", "cn.jpush"),
    ("支付宝支付", "com.alipay"),
    ("微信开放 SDK", "com.tencent.mm.opensdk"),
    ("MMKV 存储", "com.tencent.mmkv"),
    ("ffmpeg-kit", "com.arthenica.ffmpegkit"),
    ("InAppWebView", "com.pichillilorenzo.flutter_inappwebview"),
]

# 只扫这些样本，避免把 30MB 的 so 全读进内存
SCAN_LIMIT = 4 << 20
MAX_ARSC = 256 << 20  # resources.arsc 正常只有几 MB；超过这个数不整读


def _read_sample(zf: zipfile.ZipFile, name: str, limit: int = SCAN_LIMIT) -> bytes:
    with zf.open(name) as fh:
        return fh.read(limit)


def load_table(zf: zipfile.ZipFile) -> dict:
    """读 resources.arsc 并解析；没有这个条目返回空表（不算错误）。"""
    try:
        info = zf.getinfo("resources.arsc")
    except KeyError:
        return {}
    if info.file_size > MAX_ARSC:
        raise ReError(f"resources.arsc 太大（{human_size(info.file_size)}），不整读",
                      hint="资源表正常只有几 MB；用 apktool 处理这个包")
    try:
        with zf.open(info) as fh:
            data = fh.read(MAX_ARSC + 1)
    except (zipfile.BadZipFile, OSError, RuntimeError, zlib.error) as exc:
        raise ReError(f"resources.arsc 读不出来：{exc}")
    if len(data) > MAX_ARSC:
        raise ReError("resources.arsc 解压后超过上限，不整读")
    return arsc.parse(data)


def app_label(zf, manifest: dict, table: dict) -> str | None:
    """应用名：字符串就用；资源 id 就查 arsc；查不到回落 0x%08x，不返回裸数字。"""
    label = manifest.get("app_label")
    if isinstance(label, str):
        return label or None
    if not isinstance(label, int):
        return None
    return arsc.resolve(label, table) or f"0x{label:08x}"


def _framework(names: set[str]) -> tuple[str, str]:
    basenames = {Path(name).name for name in names}
    for label, marks in FRAMEWORKS:
        for mark in marks:
            if mark.endswith("/"):
                hit = mark if any(name.startswith(mark) for name in names) else None
            else:
                hit = mark if (mark in names or mark in basenames) else None
            if hit:
                return label, mark
    return "", ""


def _packer(names: set[str], manifest: dict, dex_sizes: list[int], total: int) -> str:
    libs = {Path(name).name for name in names if name.startswith("lib/")}
    for lib, label in PACKERS.items():
        if lib in libs:
            return label
    factory = str(manifest.get("app_component_factory") or "")
    # 标准 AndroidX 工厂是正常配置，不是壳
    if factory and "androidx.core.app.CoreComponentFactory" not in factory:
        return f"自定义壳（appComponentFactory={factory}）"
    if dex_sizes and max(dex_sizes) < 64 << 10 and total > 8 << 20:
        return f"疑似壳（classes.dex 只有 {human_size(max(dex_sizes))}，包却有 {human_size(total)}）"
    return ""


def analyze(path: Path) -> dict:
    path = Path(path)
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ReError(
            f"{path.name} 读不了（{exc}）",
            hint="包可能截断或损坏；文件可能下载不完整（PK 头但无 EOCD），对比字节数；换个来源重下",
        )
    with zf:
        infos = [info for info in zf.infolist() if not info.is_dir()]
        names = {info.filename for info in infos}
        sizes = {info.filename: info.file_size for info in infos}
        if "AndroidManifest.xml" not in names:
            raise ReError(f"{path.name} 里没有 AndroidManifest.xml，不是 APK")

        try:
            raw = _read_sample(zf, "AndroidManifest.xml", 8 << 20)
        except (zipfile.BadZipFile, OSError, RuntimeError, zlib.error) as exc:
            raise ReError(f"AndroidManifest.xml 读不出来：{exc}", hint="压缩数据损坏，可能是被改坏的包")
        manifest = axml.manifest_summary(axml.parse(raw))

        table: dict = {}
        try:
            table = load_table(zf)
        except ReError as exc:
            warn(f"resources.arsc 解析失败，应用名降级：{exc.message}")
        if table.get("warnings"):
            warn(f"resources.arsc：跳过 {len(table['warnings'])} 个复杂资源（bag/map）")
        manifest["app_label"] = app_label(zf, manifest, table) or ""

        dex = sorted(
            ((name, sizes[name]) for name in names if name.startswith("classes") and name.endswith(".dex")),
            key=lambda item: item[0],
        )
        libs = {}
        for name in names:
            if name.startswith("lib/"):
                parts = name.split("/")
                if len(parts) >= 3:
                    libs.setdefault(parts[1], []).append(parts[2])

        assets = []
        for name in names:
            if name.startswith("assets/") and name.count("/") == 1:
                assets.append((name, sizes[name]))

        blobs = []
        for name in list(names):
            if not name.startswith("assets/") or name.endswith((".txt", ".json", ".xml", ".png", ".webp")):
                continue
            if sizes.get(name, 0) < 256 << 10:
                continue
            try:
                data = _read_sample(zf, name, 1 << 20)
            except (zipfile.BadZipFile, OSError, zlib.error):
                continue
            level = entropy(data)
            if level > 7.5:
                blobs.append({"name": name, "size": sizes[name], "entropy": round(level, 2)})
        blobs.sort(key=lambda item: -item["size"])

        sample = b""
        pick = [n for n in sorted(names) if n.startswith("classes") and n.endswith(".dex")][:1]
        app_so = next((n for n in sorted(names) if n.endswith("libapp.so")), None)
        for name in pick + ([app_so] if app_so else []):
            try:
                sample += _read_sample(zf, name, 4 << 20)
            except (zipfile.BadZipFile, OSError, RuntimeError, zlib.error):
                # 单个条目坏不该让整条命令崩：跳过它，结论仍然给
                continue

    text = sample.decode("latin-1", "replace")

    sdks = []
    for label, mark in SDK_HINTS:
        if mark in text or mark.replace(".", "/") in text:
            sdks.append(label)

    framework, mark = _framework(names)
    return {
        "path": str(path),
        "size": path.stat().st_size,
        "entries": len(infos),
        "manifest": manifest,
        "framework": framework,
        "framework_mark": mark,
        "packer": _packer(names, manifest, [size for _, size in dex], path.stat().st_size),
        "dex": [{"name": name, "size": size} for name, size in dex],
        "abis": {abi: sorted(files) for abi, files in libs.items()},
        "assets": sorted(assets, key=lambda item: -item[1])[:8],
        "blobs": blobs,
        "sdks": sdks,
    }


def report(path: Path) -> tuple[list[str], dict]:
    data = analyze(path)
    manifest = data["manifest"]
    lines = [f"文件     {path.name}  {human_size(data['size'])}  {data['entries']} 条目"]
    lines.append(
        f"包名     {manifest['package']}  版本 {manifest['version_name']} ({manifest['version_code']})  "
        f"minSdk {manifest['min_sdk']} / targetSdk {manifest['target_sdk']}"
    )
    if manifest.get("app_label"):
        lines.append(f"应用名   {manifest['app_label']}")
    if data["framework"]:
        lines.append(f"框架     {data['framework']}（{data['framework_mark']}）")
    if data["packer"]:
        lines.append(f"加固     {data['packer']}")
    perms = manifest["permissions"]
    if perms:
        lines.append(f"权限     {len(perms)} 个：{', '.join(perms[:8])}{' …' if len(perms) > 8 else ''}")
    comps = manifest["components"]
    if comps:
        lines.append("组件     " + " / ".join(f"{name} {count}" for name, count in sorted(comps.items())))
    dex = data["dex"]
    if dex:
        total = sum(item["size"] for item in dex)
        lines.append(f"dex      {len(dex)} 个，共 {human_size(total)}" + (
            f"（最大的 {dex[0]['name']} 只有 {human_size(dex[0]['size'])}，逻辑多半不在 Java 层）"
            if dex[0]["size"] < 128 << 10 else ""))
    for abi, files in data["abis"].items():
        lines.append(f"原生库   {abi}：{len(files)} 个 — {', '.join(files[:6])}{' …' if len(files) > 6 else ''}")
    if data["sdks"]:
        lines.append(f"SDK      {', '.join(data['sdks'])}")
    for blob in data["blobs"][:3]:
        lines.append(f"可疑资产 {blob['name']}  {human_size(blob['size'])}  熵 {blob['entropy']}（高熵：加密或压缩）")
    return lines, data


# ------------------------------------------------------------ 反编译（jadx / apktool）


def _java_env(java: str) -> dict:
    """把 engines 找到的 JDK 同时塞进 JAVA_HOME/PATH：jadx.bat 只认 PATH 上的 java。"""
    binary = Path(java).resolve()
    env = os.environ.copy()
    env["JAVA_HOME"] = str(binary.parent.parent)
    env["PATH"] = str(binary.parent) + os.pathsep + env.get("PATH", "")
    return env


def _run_tool(args, cmd: list, tool: str, out_dir: Path, env=None) -> int:
    result = engines.run(cmd, timeout=1800, env=env)
    if result.returncode != 0:
        for line in (result.stderr or result.stdout or "").strip().splitlines()[-8:]:
            warn(line)
        raise ReError(f"{tool} 退出码 {result.returncode}",
                      hint=f"看上面原始输出；{out_dir} 可能不完整，先删掉再重跑")
    files = [item for item in out_dir.rglob("*") if item.is_file()] if out_dir.is_dir() else []
    if not files:
        raise ReError(f"{tool} 没有产出文件（{out_dir}）", hint="看上面原始输出；确认样本没被加固或少 dex")
    emit(args, [f"输出     {out_dir}（{len(files)} 个文件）"],
         {"apk": str(args.path), "out": str(out_dir), "tool": tool, "files": len(files)})
    return 0


def cmd_apk_java(args) -> int:
    tool = engines.jadx_path()
    if not tool:
        raise ReError("缺少引擎 jadx：dex → Java 源码", code=3,
                      hint=f"把 jadx 解压到 {engines.tools_dir() / 'jadx'}（要 bin/jadx.bat），装好后重跑")
    java = engines.require("java")
    version = engines.java_version(java)
    if version and version < 11:
        raise ReError(f"jadx 需要 Java 11+，当前 java 是 {version}", code=3,
                      hint="运行 `re setup --java` 装引擎自带 JDK，或把 JAVA_HOME/PATH 指向 JDK 11+")
    out_dir = Path(args.out) if getattr(args, "out", None) else Path.cwd() / f"{Path(args.path).stem}.java"
    cmd = [tool, "-d", str(out_dir)]
    if getattr(args, "no_res", False):
        cmd.append("--no-res")
    cmd.append(str(args.path))
    return _run_tool(args, cmd, "jadx", out_dir, env=_java_env(java))


def cmd_apk_smali(args) -> int:
    jar = engines.apktool_path()
    if not jar:
        raise ReError("缺少引擎 apktool：APK → smali + 资源", code=3,
                      hint=f"把 apktool.jar 放到 {engines.tools_dir() / 'apktool' / 'apktool.jar'}，装好后重跑")
    java = engines.require("java")
    out_dir = Path(args.out) if getattr(args, "out", None) else Path.cwd() / f"{Path(args.path).stem}.smali"
    base = [java, "-jar", str(jar)] if str(jar).lower().endswith(".jar") else [str(jar)]
    cmd = base + ["d", "-f", "-o", str(out_dir), str(args.path)]
    return _run_tool(args, cmd, "apktool", out_dir)

