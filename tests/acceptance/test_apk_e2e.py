"""APK 端到端验收：真模拟器（re-api35）+ 真样本 kiss.apk。RE_E2E=1 才跑。

断言失败都带可复现命令；不重启已在跑的 AVD，装的是示例包，不碰用户数据。
"""

import hashlib, json, os, subprocess, sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
AVD = os.environ.get("RE_AVD", "re-api35")
CANDIDATES = [os.environ.get("RE_APK"), r"D:\test\android-tools\apk\kiss.apk",
              str(Path.home() / "Downloads" / "kiss.apk")]

pytestmark = pytest.mark.skipif(os.environ.get("RE_E2E") != "1",
                                reason="端到端要真模拟器：设 RE_E2E=1 才跑")

def apk_path() -> Path:
    for item in CANDIDATES:
        if item and Path(item).is_file():
            return Path(item)
    pytest.skip(f"没有 kiss.apk 样本；可用 RE_APK 指定（找过：{CANDIDATES}）")

def run(*args, timeout=600):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONUTF8="1")
    return subprocess.run([sys.executable, "-m", "pwre", *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env, cwd=ROOT, timeout=timeout)

def detail(done, *args) -> str:
    return (f"复现：re {' '.join(map(str, args))}\n退出码 {done.returncode}\n"
            f"stdout:\n{done.stdout[-3000:]}\nstderr:\n{done.stderr[-3000:]}")

def test_apk_end_to_end(tmp_path):
    apk = apk_path()
    assert (done := run("doctor", "--domain", "apk")).returncode == 0, detail(
        done, "doctor", "--domain", "apk")
    assert "APK 域可用" in done.stdout, detail(done, "doctor", "--domain", "apk")
    missing = [i for i in ("sdk", "adb", "emulator", "image", "avd", "frida", "mitmproxy", "jadx", "apktool")
               if i not in done.stdout]
    assert not missing, f"doctor --domain apk 没列出：{missing}\n" + detail(done, "doctor", "--domain", "apk")
    assert (done := run("dev", "doctor")).returncode == 0, detail(done, "dev", "doctor")
    status = run("dev", "status", AVD)
    if status.returncode != 0:  # 没跑才起；已在跑就不动它
        started = run("dev", "start", AVD, timeout=900)
        assert started.returncode == 0, detail(started, "dev", "start", AVD)
        status = run("dev", "status", AVD)
    assert status.returncode == 0 and "booted   是" in status.stdout, detail(status, "dev", "status", AVD)
    assert (done := run("dev", "install", AVD, str(apk), timeout=900)).returncode == 0, detail(
        done, "dev", "install", AVD, str(apk))
    assert (done := run("dyn", "ps", AVD, "--json", timeout=900)).returncode == 0, detail(
        done, "dyn", "ps", AVD, "--json")
    assert json.loads(done.stdout)["processes"], detail(done, "dyn", "ps", AVD, "--json")
    netdir = tmp_path / "netcap"
    started = run("net", "capture", "start", "--port", "18080", "--out", str(netdir))
    assert started.returncode == 0 and "pid=" in started.stdout, detail(
        started, "net", "capture", "start", "--port", "18080", "--out", str(netdir))
    try:
        running = run("net", "capture", "status", "--out", str(netdir))
        assert running.returncode == 0 and "运行中" in running.stdout, detail(
            running, "net", "capture", "status", "--out", str(netdir))
    finally:
        stopped = run("net", "capture", "stop", "--out", str(netdir))
    assert "已停止" in stopped.stdout, detail(stopped, "net", "capture", "stop", "--out", str(netdir))
    out = tmp_path / "java"
    assert (done := run("apk", str(apk), "--java", "-o", str(out), timeout=1800)).returncode == 0, detail(
        done, "apk", str(apk), "--java", "-o", str(out))
    assert list(out.rglob("*.java")), f"jadx 没产出 .java（{out}）\n" + detail(
        done, "apk", str(apk), "--java", "-o", str(out))
    cases = tmp_path / "cases"
    assert (done := run("case", "init", str(apk), "--dir", str(cases), "--json")).returncode == 0, detail(
        done, "case", "init", str(apk), "--dir", str(cases))
    case_dir = Path(json.loads(done.stdout)["dir"])
    assert (done := run("case", "report", "--dir", str(case_dir))).returncode == 0, detail(
        done, "case", "report", "--dir", str(case_dir))
    text = (case_dir / "report.md").read_text(encoding="utf-8")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    assert digest in text and "SHA256" in text, detail(done, "case", "report", "--dir", str(case_dir))
    assert "工具版本" in text and "findings" in text, f"{case_dir / 'report.md'} 缺工具版本/findings"
