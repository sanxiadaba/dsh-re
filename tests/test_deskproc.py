"""deskproc 的回归：契约解析、缺失 desk 的硬报错、失败信封。

不依赖真的 desk.exe——所有用例都 mock 掉子进程，这样 CI 里也能跑。
"""

import json
import subprocess
import unittest
from unittest import mock

from pwre import deskproc
from pwre.errors import ReError


class _Proc:
    def __init__(self, stdout="", stderr="", code=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = code


class DeskPathTests(unittest.TestCase):
    def test_missing_desk_is_hard_error_with_hint(self):
        with mock.patch.object(deskproc, "candidate_paths", return_value=[__import__("pathlib").Path(r"Z:\nope\desk.exe")]):
            with self.assertRaises(ReError) as ctx:
                deskproc.desk_path()
        self.assertEqual(ctx.exception.code, 3)
        self.assertIn("desk.exe", ctx.exception.message)
        self.assertIn("RE_DESK", ctx.exception.hint)

    def test_env_override_wins(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "desk.exe"
            fake.write_bytes(b"MZ")
            with mock.patch.dict("os.environ", {"RE_DESK": str(fake)}):
                self.assertEqual(deskproc.desk_path(), fake)

    def test_first_existing_candidate_wins(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a.exe", Path(tmp) / "b.exe"
            b.write_bytes(b"MZ")
            with mock.patch.object(deskproc, "candidate_paths", return_value=[a, b]):
                self.assertEqual(deskproc.desk_path(), b)


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.exe = mock.patch.object(deskproc, "desk_path", return_value=__import__("pathlib").Path("desk.exe"))
        self.exe.start()
        self.addCleanup(self.exe.stop)

    def _run(self, proc):
        return mock.patch.object(deskproc.subprocess, "run", return_value=proc)

    def test_ok_envelope_returns_data(self):
        payload = {"ok": True, "command": "windows", "data": {"count": 1, "windows": [{"hwnd": "0x1"}]}}
        with self._run(_Proc(stdout=json.dumps(payload))):
            rows = deskproc.windows()
        self.assertEqual(rows, [{"hwnd": "0x1"}])

    def test_args_are_passed_through(self):
        payload = {"ok": True, "data": {"windows": []}}
        with self._run(_Proc(stdout=json.dumps(payload))) as run:
            deskproc.windows(all_windows=True, pid=42, title="Real")
        cmd = run.call_args[0][0]
        self.assertIn("--all", cmd)
        self.assertIn("--pid", cmd)
        self.assertIn("42", cmd)
        self.assertIn("--json", cmd)

    def test_legacy_list_payload_is_rejected(self):
        payload = {"ok": True, "data": [{"hwnd": 1}]}
        with self._run(_Proc(stdout=json.dumps(payload))):
            with self.assertRaises(ReError) as ctx:
                deskproc.windows()
        self.assertIn("契约", ctx.exception.message)

    def test_error_envelope_is_code3(self):
        payload = {"ok": False, "error": {"code": "BAD_ARGS", "message": "参数不对"}}
        with self._run(_Proc(stdout=json.dumps(payload))):
            with self.assertRaises(ReError) as ctx:
                deskproc.windows()
        self.assertEqual(ctx.exception.code, 3)
        self.assertIn("参数不对", ctx.exception.message)

    def test_empty_output_is_reported(self):
        with self._run(_Proc(stdout="", stderr="boom", code=1)):
            with self.assertRaises(ReError) as ctx:
                deskproc.windows()
        self.assertIn("没有输出", ctx.exception.message)

    def test_non_json_output_is_reported(self):
        with self._run(_Proc(stdout="not json")):
            with self.assertRaises(ReError) as ctx:
                deskproc.windows()
        self.assertIn("不是 JSON", ctx.exception.message)

    def test_timeout_is_reported(self):
        with mock.patch.object(deskproc.subprocess, "run", side_effect=subprocess.TimeoutExpired("desk", 1)):
            with self.assertRaises(ReError) as ctx:
                deskproc.state(pid=1)
        self.assertIn("超时", ctx.exception.message)

    def test_watch_passes_seconds(self):
        payload = {"ok": True, "data": {"events": [], "final": []}}
        with self._run(_Proc(stdout=json.dumps(payload))) as run:
            out = deskproc.watch(1.5, interval_ms=100)
        self.assertEqual(out["events"], [])
        cmd = run.call_args[0][0]
        self.assertIn("--seconds", cmd)
        self.assertIn("1.5", cmd)
        self.assertIn("--interval-ms", cmd)


if __name__ == "__main__":
    unittest.main()
