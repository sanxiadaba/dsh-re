"""case 证据链回归：目录/哈希/时间线/findings/report/list。"""
import hashlib, json, sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pwre import case as case_mod  # noqa: E402
from pwre import cli  # noqa: E402
from pwre.errors import ReError  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

@pytest.fixture()
def work(tmp_path):
    sample = tmp_path / "sample.apk"
    sample.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
    return sample, tmp_path / "cases"
def test_init_meta_hash_and_idempotent(work):
    sample, root = work
    case = case_mod.init(sample, root)
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    meta = json.loads((case.dir / "meta.json").read_text(encoding="utf-8"))
    assert (case.dir.name, case.dir.parent) == (f"sample-{digest[:8]}", root)
    assert (meta["sha256"], meta["size"], meta["tool"]["name"]) == (digest, sample.stat().st_size, "pwre")
    assert (case.dir / "log").is_dir() and (case.dir / "artifacts").is_dir()
    assert json.loads(case.findings_path.read_text(encoding="utf-8"))["findings"][0]["key"] == "样本格式"
    assert not (case.dir / "sample.apk").exists()  # 不复制样本
    again = case_mod.init(sample, root)
    assert (again.dir, again.meta["created"]) == (case.dir, case.meta["created"])
    with pytest.raises(ReError):
        case_mod.init(root.parent / "nope.bin", root)

def test_record_finding_report_list(work):
    sample, root = work
    case = case_mod.init(sample, root)
    case_mod.record(case, ["id", "a"], 0, 12)
    case_mod.record(case, ["dis", "a"], 1, 3)
    rows = [json.loads(line) for line in case.log_path.read_text(encoding="utf-8").splitlines()]
    assert [(row["argv"], row["exit_code"]) for row in rows] == [(["id", "a"], 0), (["dis", "a"], 1)]
    case_mod.finding(case, "包名", "a.b", "manifest", "确认")
    case_mod.finding(case, "包名", "a.b", "复核", "确认")
    found = json.loads(case.findings_path.read_text(encoding="utf-8"))["findings"]
    assert [row["key"] for row in found].count("包名") == 1 and found[1]["evidence"] == "复核"
    with pytest.raises(ReError):
        case_mod.finding(case, "x", "y", "z", "拍脑袋")
    case_mod.record(case, ["dis", str(sample)], 2, 4)
    case_mod.finding(case, "结论", "还没验", "初步观察", "推断")
    text = case_mod.report(case).read_text(encoding="utf-8")
    for needle in ("SHA256", case.meta["sha256"], "工具版本", "命令时间线", "findings", "未闭环",
                   "exit 2", "还没验"):
        assert needle in text
    listed = case_mod.list_cases(root)
    assert (len(listed), listed[0]["commands"], listed[0]["findings"]) == (1, 3, 3)
    (root.parent / "plain").mkdir()
    with pytest.raises(ReError):
        case_mod.load(root.parent / "plain")
    assert '"frida_scripts/*.js"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")

def test_cli_case_records(work):
    sample, root = work
    case_dir = case_mod.init(sample, root).dir
    assert cli.main(["--case", str(case_dir), "id", str(sample)]) == 0
    assert cli.main(["id", str(sample), "--case", str(case_dir)]) == 0  # 放子命令后也认
    rows = [json.loads(line) for line in
            (case_dir / "log" / "commands.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [row["argv"][0] for row in rows] == ["id", "id"]
    assert all("--case" not in row["argv"] for row in rows)  # 时间线不重复写 --case
