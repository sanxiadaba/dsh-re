"""R-01 设备层单测：不发真下载、不启真模拟器，全部走假 SDK 树 + 假 _run。"""

import argparse
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pwre import device  # noqa: E402


class Fake:
    """替身 _run：记录调用、按 handler 返回，check=True 时复刻真实现的报错。"""

    def __init__(self, handler=None):
        self.calls = []
        self.handler = handler or (lambda cmd, kw: (0, "", ""))

    def __call__(self, cmd, timeout=60, env=None, check=True, input_text=None):
        cmd = [str(item) for item in cmd]
        self.calls.append({"cmd": cmd, "timeout": timeout, "env": env,
                           "check": check, "input": input_text})
        code, stdout, stderr = self.handler(cmd, {"timeout": timeout, "input": input_text})
        if check and code != 0:
            raise device.DeviceError(f"命令失败（退出码 {code}）", code=1)
        return subprocess.CompletedProcess(cmd, code, stdout, stderr)

    def find(self, *needles):
        return [call for call in self.calls if all(n in call["cmd"] for n in needles)]


@pytest.fixture
def sdk(tmp_path, monkeypatch):
    root = tmp_path / "sdk"
    for rel in ("cmdline-tools/latest/bin", "emulator", "platform-tools"):
        (root / rel).mkdir(parents=True)
    for name in ("sdkmanager", "avdmanager"):
        (root / "cmdline-tools/latest/bin" / f"{name}{device.BATCH}").write_text("")
    (root / "emulator" / f"emulator{device.EXE}").write_text("")
    (root / "platform-tools" / f"adb{device.EXE}").write_text("")
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(root))
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    return root


@pytest.fixture
def avd_home(tmp_path, monkeypatch):
    home = tmp_path / "avd"
    home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(home))
    return home


def make_avd(home: Path, name: str, extra: str = "") -> Path:
    (home / f"{name}.avd").mkdir()
    (home / f"{name}.ini").write_text("")
    config = home / f"{name}.avd" / "config.ini"
    config.write_text(f"hw.ramSize = 1536M\n{extra}")
    return config


def test_sdk_root_rejects_broken_env(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(tmp_path / "nope"))
    with pytest.raises(device.DeviceError) as err:
        device.sdk_root()
    assert err.value.code == 3


def test_list_avds_needs_ini_and_avd_dir(avd_home):
    make_avd(avd_home, "b")
    make_avd(avd_home, "a")
    (avd_home / "loose.ini").write_text("")  # 没有 .avd 目录的残片不算
    assert device.list_avds() == ["a", "b"]


def test_list_running_only_emulators(sdk, monkeypatch):
    def handler(cmd, _kw):
        if cmd[1:3] == ["devices", "-l"]:
            return 0, ("List of devices attached\n"
                       "emulator-5554\tdevice product:sdk_gphone64_x86_64\n"
                       "R58M1234\tdevice\n"), ""
        return 0, "pixel_api35\nOK\n", ""

    monkeypatch.setattr(device, "_run", Fake(handler))
    assert device.list_running() == [
        {"serial": "emulator-5554", "avd": "pixel_api35", "state": "device"}
    ]


def test_adb_failure_raises_with_code_1(sdk, monkeypatch):
    monkeypatch.setattr(device, "_run", Fake(lambda cmd, kw: (1, "", "error: device offline")))
    with pytest.raises(device.DeviceError) as err:
        device.AvdDevice("pixel", serial="emulator-5554").adb(["shell", "id"])
    assert err.value.code == 1


def test_create_installs_missing_image_then_patches_config(sdk, avd_home, tmp_path, monkeypatch):
    image = sdk / "system-images/android-35/google_apis/x86_64/system.img"
    monkeypatch.setattr(device.engines, "require", lambda name: str(tmp_path / "jdk/bin/java.exe"))
    monkeypatch.setattr(device.engines, "java_version", lambda path=None: 25)

    def handler(cmd, kw):
        if "--install" in cmd:
            assert kw["input"].startswith("y")
            image.parent.mkdir(parents=True, exist_ok=True)
            image.write_bytes(b"img")
        if "create" in cmd:
            make_avd(avd_home, "pixel")
        return 0, "", ""

    fake = Fake(handler)
    monkeypatch.setattr(device, "_run", fake)
    device.AvdDevice("pixel").create(api=35, ram=4096)

    sdk_call = fake.find("--install")[0]
    assert "system-images;android-35;google_apis;x86_64" in sdk_call["cmd"]
    assert sdk_call["timeout"] == 3600
    assert sdk_call["env"]["JAVA_HOME"] == str(tmp_path / "jdk")
    avd_call = fake.find("create", "avd", "pixel")[0]
    assert "-d" in avd_call["cmd"] and "pixel_6" in avd_call["cmd"]
    text = (avd_home / "pixel.avd/config.ini").read_text()
    assert "hw.ramSize = 4096" in text and "hw.gpu.mode = host" in text
    assert "disk.dataPartition.size = 8G" in text and "showDeviceFrame = no" in text
    assert "1536M" not in text


def test_create_refuses_existing_avd_without_force(sdk, avd_home, monkeypatch):
    make_avd(avd_home, "pixel")
    image = sdk / "system-images/android-35/google_apis/x86_64/system.img"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"img")
    fake = Fake()
    monkeypatch.setattr(device, "_run", fake)
    with pytest.raises(device.DeviceError) as err:
        device.AvdDevice("pixel").create()
    assert err.value.code == 2
    assert not fake.calls  # 已存在就不该碰 avdmanager


def test_start_builds_emulator_command_and_waits(sdk, avd_home, tmp_path, monkeypatch):
    make_avd(avd_home, "pixel")
    monkeypatch.setattr(device, "running_serial", lambda name: None)
    monkeypatch.setattr(device, "_log_path", lambda name: tmp_path / "emu.log")
    popped, waited = {}, {}
    monkeypatch.setattr(device.subprocess, "Popen",
                        lambda cmd, **kw: (popped.update(cmd=cmd, kw=kw), type("P", (), {"pid": 4321})())[1])
    dev = device.AvdDevice("pixel")
    monkeypatch.setattr(dev, "wait_boot", lambda timeout=180: waited.update(timeout=timeout))
    dev.start(wait=90, headless=True)
    assert "-no-window" in popped["cmd"] and "host" in popped["cmd"]
    assert str(popped["kw"]["stdout"].name).endswith("emu.log")
    assert popped["kw"]["stderr"] is subprocess.STDOUT
    assert waited["timeout"] == 90


def test_wait_boot_requires_boot_completed(sdk, monkeypatch):
    fake = Fake(lambda cmd, kw: (0, "0\n", ""))
    monkeypatch.setattr(device, "_run", fake)
    with pytest.raises(device.DeviceError) as err:
        device.AvdDevice("pixel", serial="emulator-5554").wait_boot(timeout=0)
    assert err.value.code == 1
    assert "boot_completed" in err.value.message
    fake = Fake(lambda cmd, kw: (0, "1\n", ""))
    monkeypatch.setattr(device, "_run", fake)
    device.AvdDevice("pixel", serial="emulator-5554").wait_boot(timeout=5)
    assert fake.find("wait-for-device")


def test_stop_kills_only_this_avd(sdk, monkeypatch):
    monkeypatch.setattr(device, "running_serial", lambda name: "emulator-5554")
    monkeypatch.setattr(device, "list_running", lambda: [])
    fake = Fake()
    monkeypatch.setattr(device, "_run", fake)
    device.AvdDevice("pixel").stop()
    assert fake.find("emu", "kill")[0]["cmd"][:3][1:] == ["-s", "emulator-5554"]
    monkeypatch.setattr(device, "running_serial", lambda name: None)
    device.AvdDevice("pixel").stop()  # 没运行就只报警告，不抛


def test_status_is_honest_when_not_running(sdk, monkeypatch):
    monkeypatch.setattr(device, "running_serial", lambda name: None)
    assert device.AvdDevice("pixel").status() == {
        "name": "pixel", "serial": None, "booted": False, "abi": None, "api": None
    }


def test_proxy_on_off_and_validation(sdk, monkeypatch):
    fake = Fake()
    monkeypatch.setattr(device, "_run", fake)
    dev = device.AvdDevice("pixel", serial="emulator-5554")
    dev.proxy("10.0.2.2:8080")
    assert fake.calls[0]["cmd"][-2:] == ["http_proxy", "10.0.2.2:8080"]
    fake.calls.clear()
    dev.proxy(None)
    assert fake.calls[0]["cmd"][-1] == ":0"
    with pytest.raises(device.DeviceError) as err:
        dev.proxy("10.0.2.2")
    assert err.value.code == 2


def test_forward_maps_tcp(sdk, monkeypatch):
    fake = Fake()
    monkeypatch.setattr(device, "_run", fake)
    device.AvdDevice("pixel", serial="emulator-5554").forward(8080, 8080)
    assert fake.calls[0]["cmd"][-3:] == ["forward", "tcp:8080", "tcp:8080"]
    with pytest.raises(device.DeviceError) as err:
        device.AvdDevice("pixel", serial="emulator-5554").forward(0, 80)
    assert err.value.code == 2


def test_install_checks_path_and_success(sdk, tmp_path, monkeypatch):
    fake = Fake(lambda cmd, kw: (0, "Performing Streamed Install\nSuccess\n", ""))
    monkeypatch.setattr(device, "_run", fake)
    dev = device.AvdDevice("pixel", serial="emulator-5554")
    with pytest.raises(device.DeviceError) as err:
        dev.install(tmp_path / "missing.apk")
    assert err.value.code == 2
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    dev.install(apk)
    assert fake.find("install")[0]["cmd"][-1] == str(apk)
    monkeypatch.setattr(device, "_run", Fake(lambda cmd, kw: (0, "Failure [INSTALL_FAILED_OLDER_SDK]", "")))
    with pytest.raises(device.DeviceError) as err:
        dev.install(apk)
    assert err.value.code == 1


def test_root_reports_locked_image(sdk, monkeypatch):
    monkeypatch.setattr(device, "_run",
                        Fake(lambda cmd, kw: (1, "", "adbd cannot run as root in production builds")))
    with pytest.raises(device.DeviceError) as err:
        device.AvdDevice("pixel", serial="emulator-5554").root()
    assert "root" in err.value.message


def test_ca_pushes_and_prints_manual_steps(sdk, tmp_path, monkeypatch, capsys):
    pem = tmp_path / "ca.pem"
    pem.write_text("x")
    fake = Fake()
    monkeypatch.setattr(device, "_run", fake)
    device.AvdDevice("pixel", serial="emulator-5554").ca(pem)
    assert fake.find("push")[0]["cmd"][-1] == "/data/local/tmp/ca.pem"
    assert "cacerts" in capsys.readouterr().out


def test_snapshot_save_and_load(sdk, monkeypatch):
    fake = Fake()
    monkeypatch.setattr(device, "_run", fake)
    dev = device.AvdDevice("pixel", serial="emulator-5554")
    dev.snapshot_save("clean")
    dev.snapshot_load("clean")
    assert fake.calls[0]["cmd"][-3:] == ["snapshot", "save", "clean"]
    assert fake.calls[1]["cmd"][-3:] == ["snapshot", "load", "clean"]
    with pytest.raises(device.DeviceError) as err:
        dev.snapshot_save("bad tag")
    assert err.value.code == 2


def test_get_refuses_to_guess_between_devices(sdk, monkeypatch):
    monkeypatch.setattr(device, "list_avds", lambda: ["a", "b"])
    monkeypatch.setattr(device, "list_running", lambda: [
        {"serial": "emulator-5554", "avd": "a", "state": "device"},
        {"serial": "emulator-5556", "avd": "b", "state": "device"},
    ])
    with pytest.raises(device.DeviceError) as err:
        device.get()
    assert err.value.code == 2
    assert device.get("a").serial == "emulator-5554"


def test_extras_need_real_java(sdk, avd_home, monkeypatch):
    image = sdk / "system-images/android-35/google_apis/x86_64/system.img"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"img")
    monkeypatch.setattr(device.engines, "require",
                        lambda name: (_ for _ in ()).throw(device.ReError("缺少引擎 java", "re setup --java")))
    with pytest.raises(device.DeviceError) as err:
        device.AvdDevice("pixel").create()
    assert err.value.code == 3


def test_doctor_exit_3_without_core_tools(tmp_path, monkeypatch, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(empty))
    monkeypatch.setenv("ANDROID_AVD_HOME", str(tmp_path / "avd_missing"))
    code = device.cmd_dev(argparse.Namespace(dev_action="doctor", json=False))
    assert code == 3
    out_text = capsys.readouterr().out
    assert "缺  adb" in out_text and "缺  emulator" in out_text


def test_doctor_exit_0_when_core_tools_ready(sdk, avd_home, monkeypatch, capsys):
    make_avd(avd_home, "pixel")
    monkeypatch.setattr(device, "_run", Fake(lambda cmd, kw: (0, "accel:\n0\nWHPX is installed and usable.\n", "")))
    assert device.cmd_dev(argparse.Namespace(dev_action="doctor", json=False)) == 0
    text = capsys.readouterr().out
    assert "WHPX is installed and usable." in text and "accel:" not in text


def test_list_shows_avds_and_running_state(sdk, avd_home, monkeypatch, capsys):
    make_avd(avd_home, "pixel")
    make_avd(avd_home, "arm28")
    monkeypatch.setattr(device, "list_running", lambda: [
        {"serial": "emulator-5554", "avd": "pixel", "state": "device"},
    ])
    assert device.cmd_dev(argparse.Namespace(dev_action="list", json=False)) == 0
    text = capsys.readouterr().out
    assert "arm28" in text and "未运行" in text and "emulator-5554" in text


def test_parser_registers_contract_commands():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    device.add_parser(sub)
    args = parser.parse_args(["dev", "start", "pixel", "--headless", "--wait", "10"])
    assert args.func is device.cmd_dev and args.dev_action == "start" and args.wait == 10
    for line in (["dev", "list"], ["dev", "stop", "x"], ["dev", "status", "x"],
                 ["dev", "root", "x"], ["dev", "install", "x", "a.apk"],
                 ["dev", "proxy", "x", "--off"], ["dev", "ca", "x", "c.pem"],
                 ["dev", "snapshot", "save", "x", "t"], ["dev", "doctor"]):
        assert parser.parse_args(line).func is device.cmd_dev
    with pytest.raises(device.DeviceError) as err:
        device.cmd_dev(parser.parse_args(["dev"]))
    assert err.value.code == 2
