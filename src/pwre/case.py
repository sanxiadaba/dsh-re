"""证据链：case = 样本哈希 + 命令时间线 + findings + report.md（样本只记路径/哈希，不复制）。"""
import hashlib, json, platform, sys, time
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .detect import sniff
from .errors import ReError
from .out import emit

SCHEMA = 1; DEFAULT_ROOT = Path(".dsh-work") / "cases"; CONFIDENCE = ("确认", "推断", "待验证")

@dataclass
class Case:
    dir: Path
    meta: dict
    log_path: Path
    findings_path: Path

def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")
def _digest(path: Path) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()
def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name).strip("._")[:40] or "sample"
def _write_json(path: Path, payload) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    tmp.replace(path)
def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default
def init(sample: Path, root: Path | None = None) -> Case:
    sample = Path(sample).expanduser().resolve()
    if not sample.is_file():
        raise ReError(f"样本不存在或不是文件：{sample}", hint="re case init 要给真实文件的路径", code=2)
    stat, digest = sample.stat(), _digest(sample)
    case_dir = (Path(root) if root else DEFAULT_ROOT) / f"{_safe(sample.stem)}-{digest[:8]}"
    for name in ("log", "artifacts"):
        (case_dir / name).mkdir(parents=True, exist_ok=True)
    old = _read_json(case_dir / "meta.json", {})
    meta = {"schema": SCHEMA, "sample": str(sample), "name": sample.name, "sha256": digest,
            "size": stat.st_size, "mtime": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(stat.st_mtime)),
            "tool": {"name": "pwre", "version": __version__}, "os": {
                "platform": platform.platform(), "python": sys.version.split()[0],
                "machine": platform.machine()},
            "created": old.get("created") or _now(), "updated": _now()}
    _write_json(case_dir / "meta.json", meta)
    case = Case(case_dir, meta, case_dir / "log" / "commands.jsonl", case_dir / "findings.json")
    if not case.findings_path.is_file():
        _write_json(case.findings_path, {"schema": SCHEMA, "findings": []})
    case.log_path.touch()
    try:
        info = sniff(sample)
        finding(case, "样本格式", f"{info.kind}（{info.label}）",
                f"detect.sniff 读前 4 KiB magic；文件 {stat.st_size:,} 字节", "确认")
    except Exception as exc:  # 格式只是线索，认不出不该挡住建 case
        finding(case, "样本格式", "未识别", f"detect.sniff 失败：{type(exc).__name__}: {exc}", "推断")
    return case

def load(path: Path) -> Case:
    case_dir = Path(path).expanduser()
    meta = _read_json(case_dir / "meta.json", None)
    if not isinstance(meta, dict) or not meta.get("sha256"):
        raise ReError(f"不是一个 case 目录：{case_dir}", hint="先 re case init <样本>；--dir 指向 case 目录", code=2)
    return Case(case_dir, meta, case_dir / "log" / "commands.jsonl", case_dir / "findings.json")
def record(case: Case, argv: list[str], exit_code: int, duration_ms: int) -> None:
    case.log_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"ts": _now(), "epoch": round(time.time(), 3), "argv": list(argv),
             "exit_code": int(exit_code), "duration_ms": int(duration_ms)}
    case.log_path.open("a", encoding="utf-8").write(json.dumps(entry, ensure_ascii=False) + "\n")
def finding(case: Case, key: str, value, evidence: str, confidence: str = "推断") -> None:
    if confidence not in CONFIDENCE:
        raise ReError(f"confidence 只能是 {'/'.join(CONFIDENCE)}：{confidence}", code=2)
    payload = _read_json(case.findings_path, {"schema": SCHEMA, "findings": []})
    rows = payload.setdefault("findings", [])
    fresh = {"key": key, "value": value, "evidence": evidence, "confidence": confidence}
    match = next((row for row in rows if row.get("key") == key), None)
    if match is None:
        rows.append(dict(fresh, created=_now()))
    else:
        match.update(fresh, updated=_now())
    payload["schema"] = SCHEMA
    _write_json(case.findings_path, payload)
def _commands(case: Case) -> list[dict]:
    try:
        return [json.loads(l) for l in case.log_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    except (OSError, ValueError):
        return []

def report(case: Case) -> Path:
    cell = lambda v: str(v).replace("|", "\\|").replace("\n", " ").strip()
    cmd = lambda argv: " ".join(f'"{a}"' if " " in str(a) else str(a) for a in argv)
    meta, commands = case.meta, _commands(case)
    findings = _read_json(case.findings_path, {"findings": []}).get("findings", [])
    tool, osm, size = meta.get("tool") or {}, meta.get("os") or {}, meta.get("size")
    size_line = f"{size:,} 字节" if isinstance(size, int) else size
    timeline = ["| # | 时间 | 退出码 | 耗时 ms | 命令 |", "|---|---|---|---|---|"]
    timeline += [f"| {i} | {r.get('ts')} | {r.get('exit_code')} | {r.get('duration_ms')} "
                 f"| `{cmd(r.get('argv', []))}` |" for i, r in enumerate(commands, 1)]
    table = ["| 键 | 结论 | 置信 | 证据 |", "|---|---|---|---|"]
    table += [f"| {cell(r.get('key'))} | {cell(r.get('value'))} | {cell(r.get('confidence'))} "
              f"| {cell(r.get('evidence'))} |" for r in findings]
    pending = [f"- 待验证 {r.get('key')}：{r.get('value')}"
               for r in findings if r.get("confidence") != "确认"]
    pending += [f"- 失败命令 exit {r.get('exit_code')}：`{cmd(r.get('argv', []))}`"
                for r in commands if r.get("exit_code")]
    blocks = [f"# 证据报告 {meta.get('name')}",
              f"## 样本\n- 路径：{meta.get('sample')}\n- SHA256：{meta.get('sha256')}\n"
              f"- 大小：{size_line}\n- mtime：{meta.get('mtime')}",
              f"## 工具版本\n- re {tool.get('version')}\n- python {osm.get('python')}\n"
              f"- 平台 {osm.get('platform')}（{osm.get('machine')}）",
              "## 命令时间线\n" + ("\n".join(timeline) if commands else "（无）"),
              "## findings\n" + ("\n".join(table) if findings else "（无）"),
              "## 未闭环\n" + ("\n".join(pending) if pending else "（无）")]
    path = case.dir / "report.md"
    path.write_text("\n\n".join(blocks) + "\n", encoding="utf-8")
    return path

def list_cases(root: Path | None = None) -> list[dict]:
    base = Path(root) if root else DEFAULT_ROOT
    if not base.is_dir():
        return []
    rows = []
    for child in sorted(base.iterdir()):
        meta = _read_json(child / "meta.json", None) if child.is_dir() else None
        if not isinstance(meta, dict):
            continue
        probe = Case(child, meta, child / "log" / "commands.jsonl", child / "findings.json")
        rows.append({"dir": str(child.resolve()), "name": meta.get("name"), "sample": meta.get("sample"),
                     "sha256": meta.get("sha256"), "size": meta.get("size"),
                     "created": meta.get("created"), "commands": len(_commands(probe)),
                     "findings": len(_read_json(probe.findings_path, {}).get("findings", []))})
    return sorted(rows, key=lambda row: row.get("created") or "", reverse=True)

def cmd_case(args) -> int:
    action = getattr(args, "case_action", None)
    if action == "init":
        case = init(Path(args.sample), Path(args.dir) if args.dir else None)
        emit(args, [f"case     {case.dir}", f"SHA256   {case.meta['sha256']}",
                    f"样本     {case.meta['sample']}（{case.meta['size']:,} 字节）"],
             {"dir": str(case.dir), "sha256": case.meta["sha256"], "sample": case.meta["sample"]})
        return 0
    if action == "report":
        rows = list_cases() if not args.dir else []
        case = load(Path(args.dir)) if args.dir else (load(Path(rows[0]["dir"])) if rows else None)
        if case is None:
            raise ReError("还没有 case 可出报告", hint="先 re case init <样本>", code=2)
        path, commands = report(case), _commands(case)
        findings = _read_json(case.findings_path, {"findings": []}).get("findings", [])
        emit(args, [f"报告     {path}", f"SHA256   {case.meta.get('sha256')}",
                    f"命令     {len(commands)} 条；findings {len(findings)} 条"],
             {"report": str(path), "case": str(case.dir), "commands": len(commands),
              "findings": len(findings)})
        return 0
    if action == "list":
        rows = list_cases(Path(args.dir) if args.dir else None)
        lines = [f"  {r['created']}  {r['name']}  {str(r['sha256'])[:12]}  "
                 f"命令 {r['commands']} / findings {r['findings']}  {r['dir']}" for r in rows]
        emit(args, lines or ["还没有 case（re case init <样本>）"], {"cases": rows})
        return 0
    raise ReError("re case 需要子命令", hint="init / report / list", code=2)

def add_parser(subparsers) -> None:
    parser = subparsers.add_parser("case", help="证据链：样本哈希、命令日志、findings、report.md")
    parser.set_defaults(func=cmd_case)
    sub = parser.add_subparsers(dest="case_cmd", metavar="<子命令>")
    q = sub.add_parser("init", help="建 case 目录：<样本名>-<sha256[:8]>")
    q.add_argument("sample")
    q.add_argument("--dir", default=None, help="cases 根目录（默认 .dsh-work/cases）")
    q.set_defaults(case_action="init")
    q = sub.add_parser("report", help="生成 report.md")
    q.add_argument("--dir", default=None, help="case 目录（默认最新一个）")
    q.set_defaults(case_action="report")
    q = sub.add_parser("list", help="列出所有 case")
    q.add_argument("--dir", default=None, help="cases 根目录（默认 .dsh-work/cases）")
    q.set_defaults(case_action="list")
