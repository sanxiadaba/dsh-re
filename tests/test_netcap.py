"""netcap 回归：缺 mitmproxy 的诚实报错、启停状态机、flow 读取与导出。

本机不装 mitmproxy，真 FlowReader 的往返不在单测里跑；_read 换成假 flow。
"""

import argparse
import importlib.util
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pwre import cli, netcap  # noqa: E402
from pwre.errors import ReError  # noqa: E402


def make_flow(fid="u1", method="GET", path="/v1/ping?x=1", status=200, body=b'{"ok":1}',
              req_body=b"", ts=1700000000.0):
    request = SimpleNamespace(
        method=method, scheme="https", host="api.test", path=path,
        headers={"Host": "api.test", "User-Agent": "re-test"},
        content=req_body, raw_content=req_body, timestamp_start=ts,
    )
    response = None
    if status:
        response = SimpleNamespace(
            status_code=status, content=body, raw_content=body,
            headers={"Content-Type": "application/json; charset=utf-8"},
        )
    return SimpleNamespace(id=fid, request=request, response=response)


class Proc:
    pid = 4242
    returncode = None

    def poll(self):
        return None


class NetcapTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.flows_file = self.root / netcap.FLOWS
        self.flows_file.write_bytes(b"fake")

    def tearDown(self):
        self._tmp.cleanup()

    def read_fake(self, *flows):
        return mock.patch.object(netcap, "_read", return_value=list(flows))

    def test_ensure_mitmproxy_returns_found_path(self):
        with mock.patch.object(netcap, "_candidate_mitmdump", return_value=r"C:\x\mitmdump.exe"):
            self.assertEqual(netcap.ensure_mitmproxy(), r"C:\x\mitmdump.exe")

    def test_ensure_mitmproxy_missing_is_code3_with_install_hint(self):
        with mock.patch.object(netcap, "_candidate_mitmdump", return_value=None), \
                mock.patch.dict(sys.modules, {"mitmproxy": None}):
            with self.assertRaises(ReError) as ctx:
                netcap.ensure_mitmproxy()
        self.assertEqual(ctx.exception.code, 3)
        self.assertIn("pip install mitmproxy", ctx.exception.hint)

    def test_start_port_conflict_gives_port_hint(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            with mock.patch.object(netcap, "ensure_mitmproxy", return_value="mitmdump"):
                with self.assertRaises(ReError) as ctx:
                    netcap.start(port=sock.getsockname()[1], outdir=self.root)
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--port", ctx.exception.hint)

    def test_start_status_stop_roundtrip(self):
        state = {"alive": True}
        commands = []

        def spawn(cmd, log):
            commands.append(cmd)
            return Proc()

        def terminate(pid):
            state["alive"] = False

        with mock.patch.object(netcap, "ensure_mitmproxy", return_value="mitmdump"), \
                mock.patch.object(netcap, "_port_busy", return_value=False), \
                mock.patch.object(netcap, "_alive", side_effect=lambda pid: state["alive"]), \
                mock.patch.object(netcap, "_spawn", side_effect=spawn), \
                mock.patch.object(netcap, "_terminate", side_effect=terminate) as killed:
            info = netcap.start(port=18081, outdir=self.root)
            self.assertEqual((info["pid"], info["port"]), (4242, 18081))
            self.assertTrue(info["ca_pem"].endswith(netcap.CA))
            self.assertIn("confdir=", " ".join(commands[0]))
            self.assertIn("-s", commands[0])
            self.assertTrue((self.root / ".mitm" / "flush.py").is_file())
            self.assertTrue(netcap.status(self.root)["running"])
            self.assertTrue(netcap.stop(self.root))
            killed.assert_called_once_with(4242)
            self.assertFalse((self.root / netcap.STATE).exists())
            state["alive"] = False
            self.assertFalse(netcap.status(self.root)["running"])

    def test_status_drops_stale_pid_file(self):
        (self.root / netcap.STATE).write_text(json.dumps({"pid": 4, "port": 8080}), encoding="utf-8")
        with mock.patch.object(netcap, "_alive", return_value=False):
            info = netcap.status(self.root)
        self.assertFalse(info["running"])
        self.assertFalse((self.root / netcap.STATE).exists())

    def test_flows_maps_fields(self):
        with self.read_fake(make_flow(), make_flow(fid="u2", method="POST", path="/v2/order?y=2", status=404)):
            rows = netcap.flows(self.root)
        self.assertEqual([row["id"] for row in rows], ["1", "2"])
        self.assertEqual((rows[0]["method"], rows[0]["scheme"], rows[0]["host"]), ("GET", "https", "api.test"))
        self.assertEqual((rows[0]["status"], rows[0]["size"]), (200, 8))
        self.assertEqual(rows[1]["status"], 404)
        self.flows_file.unlink()
        self.assertEqual(netcap.flows(self.root), [])

    def test_show_truncates_body_and_reports_size(self):
        flow = make_flow(body=b"x" * 100)
        with self.read_fake(flow):
            detail = netcap.show(self.root, "1", body_limit=10)
            self.assertEqual(len(detail["response"]["body"]), 10)
            self.assertEqual(detail["response"]["body_size"], 100)
            self.assertTrue(detail["response"]["body_truncated"])
            self.assertEqual(detail["request"]["headers"][0], ["Host", "api.test"])
            with self.assertRaises(ReError) as ctx:
                netcap.show(self.root, "99")
        self.assertEqual(ctx.exception.code, 2)

    def test_export_har_and_json(self):
        with self.read_fake(make_flow()):
            har = json.loads(netcap.export(self.root, "1", "har").read_text(encoding="utf-8"))
            entry = har["log"]["entries"][0]
            self.assertEqual(entry["request"]["url"], "https://api.test/v1/ping?x=1")
            self.assertEqual(entry["response"]["status"], 200)
            self.assertEqual(entry["request"]["queryString"], [{"name": "x", "value": "1"}])
            saved = json.loads(netcap.export(self.root, "1", "json").read_text(encoding="utf-8"))
            self.assertEqual(saved["method"], "GET")
            with self.assertRaises(ReError) as ctx:
                netcap.export(self.root, "1", "xml")
        self.assertEqual(ctx.exception.code, 2)

    def test_parser_registers_capture_flows_show_export(self):
        parser = argparse.ArgumentParser()
        netcap.add_parser(parser.add_subparsers(dest="cmd"))
        for argv in (["net"], ["net", "capture"], ["net", "capture", "start", "--port", "18082"],
                     ["net", "flows", "--out", str(self.root)], ["net", "show", "1"],
                     ["net", "export", "1", "--format", "json"]):
            with self.subTest(argv=argv):
                args = parser.parse_args(argv)
                self.assertIs(args.func, netcap.cmd_net)
        self.assertEqual(parser.parse_args(["net"]).func(parser.parse_args(["net"])), 2)

    def test_corrupt_flow_file_is_reported_not_raised(self):
        # 没有 mitmproxy 时 _read 会先报“缺少 mitmproxy”，解析失败分支根本走不到，
        # 这条用例只在装了 mitmproxy 的机器上有意义。
        if importlib.util.find_spec("mitmproxy") is None:
            self.skipTest("没装 mitmproxy，无法进入 flow 解析失败分支")
        with self.assertRaises(ReError) as ctx:
            netcap.flows(self.root)
        self.assertIn(ctx.exception.code, (1, 3))
        self.assertIn("flow 文件读不了", ctx.exception.message)

    def test_cli_net_roundtrip(self):
        # w-r00 的映射是 net -> pwre.netcap；映射合入前用 sys.modules 注入同一条路径。
        self.flows_file.unlink()
        with mock.patch.dict(sys.modules, {"pwre.net": netcap}):
            self.assertEqual(cli.main(["net", "capture", "status", "--out", str(self.root)]), 0)
            self.assertEqual(cli.main(["net", "flows", "--out", str(self.root)]), 0)
            self.assertEqual(cli.main(["net"]), 2)
