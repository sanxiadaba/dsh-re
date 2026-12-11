"""re lv：LabVIEW 打包产物（LLB / VI / 打包进 exe 的 RSRC 容器）。

只做这次实证过的自研最小集：
- RSRC 容器（LVAR / LVIN / LVCC ...）块表解析
- LLB 的 LVzp：LabVIEW 的 XOR 流 + ZIP，解出整个 VI 树
- 单个 VI 的 VICD：取编译后的 x86 代码（LV13/i386：u32 明文长度 + zlib，44 字节头）

不支持块图/前面板重建；要改 VI 内容请走 pylabview 那条外部路线。
"""

from __future__ import annotations

from pathlib import Path

from . import labview, peres
from .errors import ReError
from .out import emit, human_size

RSRC_MAGIC = b"RSRC\r\n"


def add_parser(subparsers) -> None:
    parser = subparsers.add_parser(
        "lv",
        help="LabVIEW 产物：RSRC 块表、LLB 解包、VI 的 VICD 机器码",
    )
    parser.add_argument("path", help="LLB/VI/exe；exe 会自动找里面以 RSRC 开头的资源")
    parser.add_argument("--extract", metavar="DIR", default=None, help="把 LLB 里的条目解到目录")
    parser.add_argument("--vi", metavar="NAME", default=None,
                        help="看目录里某个 VI 的块表（配合 --extract 后的目录名，或直接用 vi 文件）")
    parser.add_argument("--code", action="store_true", help="导出 VICD 编译代码（需要 --vi 或直接给 vi 文件）")
    parser.add_argument("--out", default=None, help="配合 --code：写到文件")
    parser.add_argument("--no-entries", action="store_true", help="只看容器结构，不解 LVzp（大文件快）")
    parser.set_defaults(func=cmd_lv)


def _load(path: Path) -> tuple[bytes, str]:
    """读文件；如果是 exe/dll，就把里面最大的 RSRC 资源当容器。"""
    data = path.read_bytes()
    if data[:2] == b"MZ":
        try:
            rows = peres.list_resources(data)
        except ReError:
            rows = []
        cands = [row for row in rows if bytes.fromhex(row.get("head", ""))[:6] == RSRC_MAGIC]
        if not cands:
            raise ReError(
                f"{path.name} 是 PE，但资源里没有以 RSRC 开头的 LabVIEW 容器",
                hint="先 re res 看资源清单；LabVIEW 的负载通常是一个很大的 RCDATA",
            )
        best = max(cands, key=lambda row: row.get("size", 0))
        payload = peres.extract_resource(data, best["type"], best.get("name"), best.get("lang"))
        return payload, f"PE 资源 {best.get('type_name', best['type'])}#{best.get('name')}（{human_size(best['size'])}）"
    return data, "文件本身"


def _container_lines(container, source: str, path: Path) -> list[str]:
    lines = [f"容器     {container.file_type}  fmtver {container.fmtver}  ({source})"]
    lines.append(f"块       {len(container.blocks)} 个：" +
                 "  ".join(f"{block.ident}({len(block.sections)})" for block in container.blocks))
    return lines


def _vi_summary(path: Path, data: bytes, args) -> int:
    blocks = labview.vi_blocks(data)
    parts = labview.vicd_parts(data)
    lines = [f"VI       {path.name}  {human_size(len(data))}  块 {len(blocks)} 个"]
    for ident, size in blocks[:20]:
        lines.append(f"  {ident:<6} {human_size(size):>9}")
    if len(blocks) > 20:
        lines.append(f"  … 只列前 20 块（共 {len(blocks)}）")
    if parts["code"] and args.code:
        if args.out:
            Path(args.out).write_bytes(parts["code"])
            lines.append(f"导出     {len(parts['code']):,} 字节机器码 -> {args.out}")
        else:
            lines.append(f"代码     {len(parts['code']):,} 字节（加 --out 落盘）")
            lines.append(f"头 16    {parts['code'][:16].hex(' ')}")
        emit(args, lines, {"path": str(path), "code_size": len(parts["code"]),
                           "out": args.out, "code_offset": parts["code_offset"]})
        return 0
    if parts["code"]:
        lines.append(f"VICD     {len(parts['code']):,} 字节机器码（section 内偏移 {parts['code_offset']:#x}）")
        lines.append(f"符号表   {'有，' + str(len(parts['map'].splitlines())) + ' 行' if parts.get('map') else '无'}")
        if parts["code"][:1] == b"\x55":
            lines.append("入口特征 push ebp（像标准 cdecl 函数序言）")
    else:
        lines.append("VICD     没有编译代码（可能是没编译的 VI 或控件）")
    lines.append("下一步   要反汇编：re dis 文件 --at 0x<code_offset> -n 40")
    emit(args, lines, {"path": str(path), "blocks": blocks,
                       "vicd": {k: v for k, v in parts.items() if k != "code"},
                       "code_size": len(parts["code"])})
    return 0


def cmd_lv(args) -> int:
    path = Path(args.path)
    data, source = _load(path)

    if not labview.is_rsrc(data):
        raise ReError(
            f"{path.name} 不是 LabVIEW RSRC 容器",
            hint="LabVIEW 打包的 exe 请直接给它（会自动找 RSRC 资源），或先用 re res 抽出来",
        )

    container = labview.read_container(data)

    # 单个 VI：文件本身就是 LVIN/LVCC，或用户点名要某个 VI
    if container.file_type in ("LVIN", "LVCC", "LVSB") and not args.vi:
        return _vi_summary(path, data, args)
    if args.vi:
        inner = _load(Path(args.vi))[0] if Path(args.vi).is_file() else None
        if inner is None:
            raise ReError(f"找不到 {args.vi}", hint="先 re lv x.llb --extract 目录，再给 --vi 目录/名字")
        return _vi_summary(Path(args.vi), inner, args)

    lines = _container_lines(container, source, path)

    lvzp = next((block for block in container.blocks if block.ident == "LVzp"), None)
    entries: list[tuple[str, int, int]] = []
    if lvzp and lvzp.sections and not args.no_entries:
        payload = lvzp.sections[0].data
        if len(payload) > 8 << 20:
            lines.append(f"提示     LVzp 有 {human_size(len(payload))}，XOR 约 1 MB/s，解包要几十秒")
        plain = labview.lvzp_decrypt(payload)
        entries = labview.zip_entries(plain)
        lines.append(f"条目     {len(entries)} 个（解包后 {human_size(sum(size for _, size, _ in entries))}）")
        for name, size, _offset in entries[:40]:
            lines.append(f"  {human_size(size):>9}  {name}")
        if len(entries) > 40:
            lines.append(f"  … 只列前 40 条（共 {len(entries)}）")
        if args.extract:
            outdir = Path(args.extract)
            written = labview.extract_zip(plain, outdir)
            lines.append(f"解包     {len(written)} 个文件 -> {outdir}")
    elif lvzp:
        lines.append("LVzp     有 ZIP 负载（去掉 --no-entries 就会列条目，加 --extract 目录可解包）")

    payload = {
        "path": str(path),
        "source": source,
        "file_type": container.file_type,
        "fmtver": container.fmtver,
        "blocks": [{"ident": block.ident, "sections": len(block.sections),
                    "sizes": [s.size for s in block.sections]} for block in container.blocks],
        "entries": [{"name": name, "size": size} for name, size, _ in entries],
    }
    emit(args, lines, payload)
    return 0
