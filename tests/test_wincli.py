"""re win 的输出层回归：不依赖 desk.exe，全部 mock 掉 deskproc。"""

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from pwre import cli, deskproc, wincli
from pwre.errors import ReError


ROWS = [
    {"hwnd": 0x1234, "title": "主界面", "class": "LVDChild", "visible": True,
     "minimized": False, "pid": 42, "exe": "RealTest.exe", "hung": False,
     "rect": {"x": 10, "y": 20, "width": 800, "height": 600}},
    {"hwnd": 0x5678, "title": "注册", "class": "LVDChild", "visible": False,
     "minimized": False, "pid": 42, "exe": "RealTest.exe", "hung": True,
     "rect": {"x": 0, "y": 0, "width": 300, "height": 200}},
]


class WinListTests(unittest.TestCase):
    def _run(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(argv)
        return code, buf.getvalue()

    def test_text_lists_visible_and_hidden(self):
        with mock.patch.object(deskproc, "windows", return_value=ROWS):
            code, out = self._run(["win", "--all"])
        self.assertEqual(code, 0)
        self.assertIn("窗口 2 个", out)
        self.assertIn("隐藏 1", out)
        self.assertIn("未响应 1", out)
        self.assertIn("主界面", out)
        self.assertIn("0x1234", out)

    def test_json_payload_is_structured(self):
        with mock.patch.object(deskproc, "windows", return_value=ROWS):
            code, out = self._run(["win", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["count"], 2)
        self.assertEqual(len(payload["windows"]), 2)

    def test_missing_desk_propagates_code3(self):
        with mock.patch.object(deskproc, "windows", side_effect=ReError("找不到 desk.exe", code=3)):
            code, _ = self._run(["win"])
        self.assertEqual(code, 3)


class WinStateTests(unittest.TestCase):
    def test_state_reads_responding(self):
        data = {"pid": 42, "responding": False, "hung": True, "threads": 69,
                "windows_total": 3, "windows_hung": 1, "ghost": False}
        with mock.patch.object(deskproc, "state", return_value=data):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(wincli.cmd_win(_args(state=True, pid=42)), 0)
        out = buf.getvalue()
        self.assertIn("未响应", out)
        self.assertIn("threads", out)


class WinStateSchemaTests(unittest.TestCase):
    def test_new_processes_schema(self):
        data = {"count": 1, "window": None, "processes": [
            {"pid": 42, "exe": "RealTest.exe", "responding": False, "threads": 69,
             "windows_total": 5, "hidden": 3, "hung": 1},
        ]}
        with mock.patch.object(deskproc, "state", return_value=data):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(wincli.cmd_win(_args(state=True, pid=42)), 0)
        out = buf.getvalue()
        self.assertIn("pid 42", out)
        self.assertIn("未响应", out)
        self.assertIn("隐藏 3", out)

    def test_window_view(self):
        data = {"window": {"title": "主界面", "class": "LVDChild", "pid": 42,
                            "exe": "RealTest.exe", "hung": True, "ghost": True,
                            "foreground": False}, "processes": []}
        with mock.patch.object(deskproc, "state", return_value=data):
            buf = io.StringIO()
            with redirect_stdout(buf):
                wincli.cmd_win(_args(state=True, window="w-1"))
        out = buf.getvalue()
        self.assertIn("未响应", out)
        self.assertIn("幽灵窗", out)


class WinWatchTests(unittest.TestCase):
    def test_watch_prints_events(self):
        data = {"events": [
            {"t_ms": 0, "kind": "add", "title": "登录", "pid": 42},
            {"t_ms": 1200, "kind": "hung", "title": "主界面", "pid": 42},
        ], "final": ROWS}
        with mock.patch.object(deskproc, "watch", return_value=data):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(wincli.cmd_win(_args(watch=1.5)), 0)
        out = buf.getvalue()
        self.assertIn("0.00s", out)
        self.assertIn("1.20s", out)
        self.assertIn("hung", out)


def _args(**kwargs):
    """构造 wincli.cmd_win 需要的参数命名空间。"""
    defaults = dict(watch=None, interval_ms=200, pid=None, title=None, all=False,
                    state=False, window=None, json=False)
    defaults.update(kwargs)
    return mock.Mock(**defaults)


if __name__ == "__main__":
    unittest.main()
