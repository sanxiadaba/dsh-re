"""生成 / 重生成 PE 资源夹具。

真实目标：D:\\test\\test57\\RealTest.exe（32 MB LabVIEW 程序）。
它的 .rsrc 占文件 99.6%，其中 RT_RCDATA #2 是 32,760,432 字节的
LabVIEW RSRC 容器（文件偏移 0x1E598），而 .text 只有 30 KB。

大文件不进仓库，所以这里做两件事：
(a) 从真实 exe 裁出 0x1000 字节的 PE 头，和 RT_RCDATA #2 的前 4096 字节；
(b) 用纯 stdlib 拼一个最小但合法的 PE：一个 .rsrc 节 + 资源树，
    资源布局（类型 → 名称 → 语言 → 数据）与真实目标一致，供测试运行时
    重新生成，不依赖 pefile。

跑法：
    python tests/fixtures/pe/make_fixture.py --real D:\\test\\test57\\RealTest.exe
    python tests/fixtures/pe/make_fixture.py --pe          # 额外落一个 minimal_pe.bin 看着玩
"""

import argparse
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_REAL = Path(r"D:\test\test57\RealTest.exe")
SAMPLE_SIZE = 4096
HEAD_SIZE = 0x1000

# 与真实 LabVIEW 载荷同款指纹，正好 64 字节
DEMO_RCDATA = (b"RSRC\r\n\x00\x03PWRE-DEMO-RCDATA" + bytes(64))[:64]
DEMO_MANIFEST = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
    b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\r\n'
    b"  <!-- pwre minimal PE fixture: resource layout mirrors RealTest.exe -->\r\n"
    b"</assembly>\r\n"
)
DEMO_VERSION = b"\x00" * 16


def _key(value):
    return ("name", value) if isinstance(value, str) else ("id", int(value))


def _sort_key(key):
    # Windows 资源目录：命名字符串排在 ID 前面
    kind, value = key
    return (0, value.casefold()) if kind == "name" else (1, value)


def _group(entries):
    """[(type, name, lang, payload)] → {type: {name: {lang: payload}}}。"""
    types: dict = {}
    for rtype, rname, lang, payload in entries:
        types.setdefault(_key(rtype), {}).setdefault(_key(rname), {})[_key(lang)] = payload
    return types


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def build_resource_section(entries) -> bytes:
    """按 PE 资源目录的三层结构序列化，返回 .rsrc 节原始内容。"""
    tree = _group(entries)
    nodes: list[list] = []   # 每个目录的 [(key, ("dir", idx) | ("leaf", idx))]
    leaves: list[bytes] = []  # 叶子数据，顺序即数据目录顺序

    def build_dir(children: dict, depth: int) -> int:
        index = len(nodes)
        nodes.append([])
        for key in sorted(children, key=_sort_key):
            value = children[key]
            if depth == 2:
                leaf_index = len(leaves)
                leaves.append(value)
                nodes[index].append((key, ("leaf", leaf_index)))
            else:
                nodes[index].append((key, ("dir", build_dir(value, depth + 1))))
        return index

    build_dir(tree, 0)

    # 目录区
    dir_offsets = []
    cursor = 0
    for rows in nodes:
        dir_offsets.append(cursor)
        cursor += 16 + 8 * len(rows)
    data_base = cursor
    leaf_offsets = [data_base + index * 16 for index in range(len(leaves))]

    # 字符串区（命名字符串：u16 字符数 + UTF-16LE）
    string_offsets: dict = {}
    cursor = data_base + 16 * len(leaves)
    for rows in nodes:
        for key, _child in rows:
            if key[0] != "name" or key in string_offsets:
                continue
            string_offsets[key] = cursor
            cursor += 2 + 2 * len(key[1])
            cursor = _align(cursor, 2)

    payload_offsets = []
    for payload in leaves:
        cursor = _align(cursor, 8)
        payload_offsets.append(cursor)
        cursor += len(payload)
    total = cursor

    buf = bytearray(total)
    for index, rows in enumerate(nodes):
        base = dir_offsets[index]
        named = [row for row in rows if row[0][0] == "name"]
        ids = [row for row in rows if row[0][0] == "id"]
        struct.pack_into("<IIHHHH", buf, base, 0, 0, 0, 0, len(named), len(ids))
        for slot, (key, child) in enumerate(named + ids):
            name_field = 0x80000000 | string_offsets[key] if key[0] == "name" else key[1]
            if child[0] == "dir":
                data_field = 0x80000000 | dir_offsets[child[1]]
            else:
                data_field = leaf_offsets[child[1]]
            struct.pack_into("<II", buf, base + 16 + slot * 8, name_field, data_field)
    for key, offset in string_offsets.items():
        struct.pack_into("<H", buf, offset, len(key[1]))
        buf[offset + 2 : offset + 2 + 2 * len(key[1])] = key[1].encode("utf-16-le")
    for index, payload in enumerate(leaves):
        struct.pack_into(
            "<IIII", buf, leaf_offsets[index], RESOURCE_RVA + payload_offsets[index], len(payload), 0, 0
        )
        offset = payload_offsets[index]
        buf[offset : offset + len(payload)] = payload
    return bytes(buf)


RESOURCE_RVA = 0x1000
SECTION_RAW = 0x200
FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000


def build_pe(entries=None) -> bytes:
    """拼一个最小 PE32：DOS 头 + PE 头 + 一个 .rsrc 节。

    entries 是 [(类型, 名称, 语言, 数据)]，默认只有一条 64 字节 RCDATA，
    资源树结构与真实目标一致。返回值可以直接交给 pefile / pwre.peres。
    """
    if entries is None:
        entries = [(10, 1, 0, DEMO_RCDATA)]
    section = build_resource_section(entries)
    raw_size = _align(len(section), FILE_ALIGN)
    image_size = _align(RESOURCE_RVA + len(section), SECTION_ALIGN)

    pe_off = 0x40
    opt_off = pe_off + 24
    opt_size = 0xE0
    table_off = opt_off + opt_size
    headers = bytearray(SECTION_RAW)
    headers[:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, pe_off)
    headers[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH",
        headers,
        pe_off + 4,
        0x014C,  # x86
        1,       # NumberOfSections
        0,       # TimeDateStamp
        0,       # PointerToSymbolTable
        0,       # NumberOfSymbols
        opt_size,
        0x0102,  # 可执行 + 32 位
    )
    struct.pack_into(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        headers,
        opt_off,
        0x10B,       # PE32
        0,
        0,
        0,            # SizeOfCode
        raw_size,     # SizeOfInitializedData
        0,            # SizeOfUninitializedData
        0,            # AddressOfEntryPoint（夹具没有代码）
        RESOURCE_RVA, # BaseOfCode
        RESOURCE_RVA, # BaseOfData
        0x400000,     # ImageBase
        SECTION_ALIGN,
        FILE_ALIGN,
        6, 0,         # OS version
        0, 0,         # Image version
        6, 0,         # Subsystem version
        0,            # Win32VersionValue
        image_size,
        SECTION_RAW,  # SizeOfHeaders
        0,            # CheckSum
        3,            # Subsystem: CUI
        0,            # DllCharacteristics
        0x100000, 0x1000, 0x100000, 0x1000,  # 栈/堆
        0,            # LoaderFlags
        16,           # NumberOfRvaAndSizes
    )
    # 资源数据目录（索引 2）
    struct.pack_into("<II", headers, opt_off + 96 + 2 * 8, RESOURCE_RVA, len(section))
    struct.pack_into(
        "<8sIIIIIIHHI",
        headers,
        table_off,
        b".rsrc\x00\x00\x00",
        len(section),
        RESOURCE_RVA,
        raw_size,
        SECTION_RAW,
        0,
        0,
        0,
        0,
        0x40000040,  # CNT_INITIALIZED_DATA | MEM_READ
    )
    return bytes(headers) + section + bytes(raw_size - len(section))


def _locate_rdata(pe_path: Path) -> tuple[int, int]:
    """用 pefile 找到 RT_RCDATA 名称 2 的 (文件偏移, 大小)；找不到就报清楚。"""
    import pefile

    pe = pefile.PE(str(pe_path))
    try:
        for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if entry.id != 10:  # RT_RCDATA
                continue
            for name in entry.directory.entries:
                if name.id != 2:
                    continue
                data = name.directory.entries[0].data.struct
                offset = pe.get_offset_from_rva(data.OffsetToData)
                return offset, data.Size
    finally:
        pe.close()
    raise SystemExit("真实 exe 里没找到 RT_RCDATA #2，换个样本或检查资源树")


def extract(real: Path, out_dir: Path) -> None:
    """裁出真实 PE 头和 RCDATA 载荷开头，写进夹具目录。"""
    raw = real.read_bytes()
    head = raw[:HEAD_SIZE]
    (out_dir / "real_head.bin").write_bytes(head)

    offset, size = _locate_rdata(real)
    sample = raw[offset : offset + min(SAMPLE_SIZE, size)]
    (out_dir / "sample_rcdata.bin").write_bytes(sample)
    print(
        f"real_head.bin      {len(head):,} 字节（真实 PE 头）\n"
        f"sample_rcdata.bin  {len(sample):,} 字节"
        f"（RT_RCDATA #2 偏移 {offset:#x}，全量 {size:,} 字节）"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="生成 PE 资源夹具")
    parser.add_argument("--real", type=Path, default=DEFAULT_REAL, help="真实 PE 路径")
    parser.add_argument("--out", type=Path, default=HERE, help="输出目录")
    parser.add_argument("--pe", action="store_true", help="额外写出 minimal_pe.bin")
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    if args.real.is_file():
        extract(args.real, args.out)
    else:
        print(f"跳过真实样本（{args.real} 不存在）；仓库里已有裁好的 fixture")
    if args.pe:
        sample_path = args.out / "sample_rcdata.bin"
        sample = sample_path.read_bytes() if sample_path.is_file() else DEMO_RCDATA
        entries = [
            (10, 1, 0, DEMO_VERSION),          # 真实目标里 RCDATA #1 是 16 字节
            (10, 2, 0, sample),                # #2 是真正的 32 MB 载荷，这里取前 4 KB
            (24, 1, 1033, DEMO_MANIFEST),      # 清单，语言 1033
        ]
        path = args.out / "minimal_pe.bin"
        path.write_bytes(build_pe(entries))
        print(f"minimal_pe.bin     {path.stat().st_size:,} 字节（资源布局照搬真实目标）")


if __name__ == "__main__":
    main()
