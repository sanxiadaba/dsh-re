"""dyn 插桩层单测：全程 mock，不依赖 frida、不依赖真设备。"""
import sys
import types
from unittest.mock import MagicMock
import pytest
from pwre import dyn
from pwre.errors import ReError
EXPECTED = ["emulator_bypass.js", "root_bypass.js", "rpc_template.js", "ssl_unpinning.js", "trace_methods.js"]
def test_scripts_resolve_and_server_path(tmp_path, monkeypatch):
    monkeypatch.setenv("DSH_RE_DATA", str(tmp_path))
    assert [p.name for p in dyn.scripts()] == EXPECTED
    custom = tmp_path / "custom.js"; custom.write_text("// x\n", encoding="utf-8")
    assert dyn._resolve_script(str(custom)) == custom and dyn._resolve_script("ssl_unpinning").name == "ssl_unpinning.js"
    with pytest.raises(ReError) as caught:
        dyn._resolve_script("nope")
    assert caught.value.code == 2
    base = tmp_path / "tools" / "frida-server" / "16.1.0"; base.mkdir(parents=True)
    local = base / "frida-server-16.1.0-android-x86_64"; arm = base / "frida-server-16.1.0-android-arm64"
    local.write_bytes(b"elf"); arm.write_bytes(b"elf")
    assert dyn.server_path("16.1.0", "x86_64") == local and dyn.server_path("16.1.0", "arm64-v8a") == arm
    with pytest.raises(ReError) as caught:
        dyn.server_path("16.0.0", "x86_64")
    assert caught.value.code == 3 and "github.com/frida/frida/releases" in caught.value.hint
def test_missing_frida_and_version_check(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "frida", None)
    with pytest.raises(ReError) as caught:
        dyn._frida()
    assert caught.value.code == 3 and "frida==16.7.19" in caught.value.hint
    monkeypatch.setenv("DSH_RE_DATA", str(tmp_path))
    monkeypatch.setattr(dyn, "_frida", lambda: types.SimpleNamespace(__version__="16.1.0"))
    (tmp_path / "tools" / "frida-server" / "16.1.0").mkdir(parents=True)
    assert dyn.ensure_frida() == ("16.1.0", "16.1.0")
    (tmp_path / "tools" / "frida-server" / "16.0.0").mkdir(); (tmp_path / "tools" / "frida-server" / "16.1.0").rmdir()
    with pytest.raises(ReError) as caught:
        dyn.ensure_frida()
    assert caught.value.code == 1 and "16.0.0" in caught.value.message
    monkeypatch.setattr(dyn, "_frida", lambda: types.SimpleNamespace(__version__="17.0.0"))
    with pytest.raises(ReError) as caught:
        dyn.ensure_frida()
    assert caught.value.code == 3
def test_deploy_push_forward_and_version_mismatch(tmp_path, monkeypatch):
    monkeypatch.setenv("DSH_RE_DATA", str(tmp_path))
    local = tmp_path / "tools" / "frida-server" / "16.1.0" / "frida-server-16.1.0-android-x86_64"
    local.parent.mkdir(parents=True)
    local.write_bytes(b"elf")
    monkeypatch.setattr(dyn, "ensure_frida", lambda: ("16.1.0", "16.1.0"))
    monkeypatch.setattr(dyn, "_wait_port", lambda timeout=8.0: None)
    dev = MagicMock(abi=MagicMock(return_value="x86_64"), booted=MagicMock(return_value=True))
    dev.adb.side_effect = lambda args, **kw: types.SimpleNamespace(stdout="16.1.0\n" if args[-1] == "--version" else "", stderr="")
    assert dyn.deploy(dev) == dyn.REMOTE
    calls = [call.args[0] for call in dev.adb.call_args_list]
    assert ["push", str(local), dyn.REMOTE] in calls and any("nohup" in " ".join(call) for call in calls)
    assert dev.forward.call_args.args == (27042, 27042)
    dev.adb.side_effect = lambda args, **kw: types.SimpleNamespace(stdout="16.0.0\n", stderr="")
    with pytest.raises(ReError) as caught:
        dyn.deploy(dev)
    assert caught.value.code == 1 and "16.0.0" in caught.value.message
def _frida_device():
    script = MagicMock()
    script.exports_sync = types.SimpleNamespace(call=lambda *a: {"echo": list(a)})
    script.list_exports_sync.return_value = ["call"]
    session = MagicMock(pid=321)
    session.create_script.return_value = script
    device = MagicMock(spawn=MagicMock(return_value=321), attach=MagicMock(return_value=session))
    return device, session, script
def test_run_spawn_and_attach(tmp_path, monkeypatch):
    path = tmp_path / "probe.js"
    path.write_text("// probe\n", encoding="utf-8")
    device, session, script = _frida_device()
    def fake_load():
        handler = script.on.call_args[0][1]
        handler({"type": "send", "payload": {"hook": "ok"}}, None)
        handler({"type": "send", "payload": {"blob": True}}, b"xx")
    script.load.side_effect = fake_load
    monkeypatch.setattr(dyn, "connect", lambda dev: device)
    monkeypatch.setattr(dyn, "_hold", lambda stay: None)
    payload = dyn.run(None, "com.app", path, spawn=True, args={"class": "X"})
    device.spawn.assert_called_once_with(["com.app"])
    device.resume.assert_called_once_with(321)
    assert payload["pid"] == 321 and payload["messages"][0] == {"type": "send", "payload": {"hook": "ok"}} and payload["messages"][1]["data_len"] == 2
    assert session.create_script.call_args[0][0].startswith('var __RE_ARGS__ = {"class": "X"};')
    session.pid = 4321
    assert dyn.run(None, "4321", path)["pid"] == 4321
    device.attach.assert_called_with(4321)
def test_rpc_calls_exported_method(tmp_path, monkeypatch):
    path = tmp_path / "rpc.js"
    path.write_text("// rpc\n", encoding="utf-8")
    device, session, script = _frida_device()
    session.pid = 777
    monkeypatch.setattr(dyn, "connect", lambda dev: device)
    payload = dyn.rpc(None, "com.app", path, "call", [1, "x"])
    assert payload["result"] == {"echo": [1, "x"]} and payload["pid"] == 777
    with pytest.raises(ReError) as caught:
        dyn.rpc(None, "com.app", path, "missing")
    assert caught.value.code == 2
def test_parser_and_cli(monkeypatch):
    import contextlib, io
    from pwre.cli import build_parser, main
    args = build_parser().parse_args(["dyn", "spawn", "a", "p", "--script", "ssl_unpinning", "--arg", "k=v", "--stay", "2"])
    assert args.func is dyn.cmd_dyn and args.dyn_cmd == "spawn" and args.arg == ["k=v"] and args.stay == 2.0
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        assert main(["dyn", "scripts"]) == 0
        monkeypatch.setitem(sys.modules, "frida", None)
        assert main(["dyn", "ps", "re-api35"]) == 3
    assert all(name in out.getvalue() for name in EXPECTED)
    assert "frida==16.7.19" in err.getvalue() and "尚未实现" not in err.getvalue()
