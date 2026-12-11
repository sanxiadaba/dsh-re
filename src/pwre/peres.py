"""PE 资源枚举与提取：从 .rsrc 里把真正干活的数据挖出来。

实战教训：一个 32 MB 的 LabVIEW 程序，.text 只有 30 KB，真正的载荷是
RT_RCDATA #2 里一条 32,760,432 字节的条目。只看节表会以为程序很小，
所以这里按"类型 → 名称 → 语言"把资源树摊平，并对每条算熵和头部字节。

不依赖 pefile 的解析结果：本模块直接从字节读 DOS 头、PE 头、节表和资源
目录。这样文件被截断、节表有怪值、或者输入只是某个资源切片时，也能给出
精确的文件偏移，而不是抛一堆 traceback。
"""

import struct

from .detect import PE_MACHINES, entropy
from .errors import ReError
from .native import RESOURCE_TYPES

# 资源条目头部只给 16 字节：够看出 "RSRC"/"MZ"/"PK"/JSON 这类指纹
HEAD_BYTES = 16
# 超大条目按前 1 MB 抽样算熵：32 MB 的载荷全量数一遍太慢，抽样两位小数足够
ENTROPY_SAMPLE = 1 << 20
# 资源树递归深度上限：正常 PE 是 类型/名称/语言 三层，深了必是坏数据
MAX_DEPTH = 8
# carve 时最多返回多少个内嵌 PE，防止病态文件撑爆内存
MAX_CARVED = 512


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]



def _parse_headers(data: bytes) -> dict:
    """只解析 PE 头/可选头/节表；任何不自洽都当成"不是 PE 文件"。"""
    size = len(data)
    if size < 0x40 or data[:2] != b"MZ":
        raise ReError(
            "不是 PE 文件",
            hint="资源命令只认 PE（MZ + PE\\0\\0）；固件用 re fw / re hex，"
            "ELF 用 re elf，未知数据先用 re blob 摸清楚",
        )
    pe_off = _u32(data, 0x3C)
    if pe_off < 0x40 or pe_off + 24 > size or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ReError(
            "不是 PE 文件",
            hint=f"MZ 头里的 e_lfanew={pe_off:#x} 后面没有 PE 签名（文件可能被截断或只是 DOS 程序）",
        )

    file_header = pe_off + 4
    machine = _u16(data, file_header)
    count = _u16(data, file_header + 2)
    opt_size = _u16(data, file_header + 16)
    opt_off = file_header + 20
    if opt_off + opt_size > size or opt_size < 0x60:
        raise ReError(
            "不是 PE 文件",
            hint=f"可选头声明 {opt_size} 字节，超出文件范围（文件被截断？）",
        )
    magic = _u16(data, opt_off)
    if magic == 0x10B:
        dir_off = opt_off + 96
    elif magic == 0x20B:
        dir_off = opt_off + 112
    else:
        raise ReError(
            "不是 PE 文件",
            hint=f"可选头 magic 是 0x{magic:04x}，既不是 PE32 也不是 PE32+",
        )

    table_off = opt_off + opt_size
    if count > 96 or table_off + count * 40 > size:
        raise ReError(
            "不是 PE 文件",
            hint=f"节表声明 {count} 个节，超出文件范围（文件被截断？）",
        )

    sections = []
    for index in range(count):
        offset = table_off + index * 40
        name = data[offset : offset + 8].rstrip(b"\x00").decode("latin-1", "replace")
        virtual_size, virtual_address = struct.unpack_from("<II", data, offset + 8)
        raw_size, raw_pointer = struct.unpack_from("<II", data, offset + 16)
        sections.append(
            {
                "name": name,
                "rva": virtual_address,
                "vsize": virtual_size,
                "raw": raw_size,
                "ptr": raw_pointer,
            }
        )

    resource_rva = resource_size = 0
    # SizeOfHeaders 在 PE32/PE32+ 里都在可选头 +60 的位置
    size_of_headers = _u32(data, opt_off + 60)
    # 数据目录必须整个落在可选头声明的范围内，否则编号都不可信
    if dir_off - 4 + 4 <= opt_off + opt_size and dir_off + 16 <= opt_off + opt_size:
        directory_count = _u32(data, dir_off - 4)
        if directory_count > 2:
            resource_rva, resource_size = struct.unpack_from("<II", data, dir_off + 2 * 8)

    return {
        "machine": machine,
        "sections": sections,
        "size_of_headers": size_of_headers,
        "resource_rva": resource_rva,
        "resource_size": resource_size,
        "pe_off": pe_off,
    }


def _rva_to_offset(rva: int, headers: dict) -> int | None:
    """RVA → 文件偏移。落在头部区、或任何节的 [VA, VA+max(vsize,raw)) 都认。"""
    if rva < headers["size_of_headers"]:
        return rva
    for section in headers["sections"]:
        span = max(section["vsize"], section["raw"])
        if section["rva"] <= rva < section["rva"] + span:
            return section["ptr"] + (rva - section["rva"])
    return None


def _resource_string(data: bytes, base: int, offset: int) -> str:
    """IMAGE_RESOURCE_DIR_STRING：u16 字符数 + UTF-16LE。"""
    position = base + offset
    if position + 2 > len(data):
        return ""
    length = _u16(data, position)
    raw = data[position + 2 : position + 2 + length * 2]
    return raw.decode("utf-16-le", "replace")


def _type_label(type_id) -> str:
    if isinstance(type_id, int):
        return RESOURCE_TYPES.get(type_id, f"UNKNOWN_{type_id}")
    return str(type_id)


def _walk_resource_tree(data: bytes, headers: dict) -> list[dict]:
    base_rva = headers["resource_rva"]
    base = _rva_to_offset(base_rva, headers)
    if base is None or base >= len(data):
        return []
    entries: list[dict] = []
    visited: set[int] = set()

    def walk(dir_offset: int, path: list, depth: int) -> None:
        if depth > MAX_DEPTH or dir_offset in visited:
            return
        visited.add(dir_offset)
        position = base + dir_offset
        if position + 16 > len(data):
            return
        named, ids = struct.unpack_from("<HH", data, position + 12)
        total = named + ids
        if total > 4096 or position + 16 + total * 8 > len(data):
            return
        for index in range(total):
            entry_off = position + 16 + index * 8
            name_field, data_field = struct.unpack_from("<II", data, entry_off)
            if name_field & 0x80000000:
                label = _resource_string(data, base, name_field & 0x7FFFFFFF)
            else:
                label = name_field & 0xFFFF
            if data_field & 0x80000000:
                walk(data_field & 0x7FFFFFFF, path + [label], depth + 1)
            else:
                leaf = base + data_field
                if leaf + 16 > len(data):
                    continue
                rva, size, _codepage, _reserved = struct.unpack_from("<IIII", data, leaf)
                offset = _rva_to_offset(rva, headers)
                if offset is None or offset >= len(data):
                    continue
                available = max(0, len(data) - offset)
                head = data[offset : offset + min(HEAD_BYTES, size, available)]
                # 只切抽样上限，避免给 32 MB 载荷做一次全量拷贝
                sample = data[offset : offset + min(size, available, ENTROPY_SAMPLE)]
                labels = path + [label]
                entries.append(
                    {
                        "type": labels[0] if isinstance(labels[0], int) else None,
                        "type_name": _type_label(labels[0]),
                        "name": labels[1] if len(labels) > 1 else None,
                        "lang": labels[2] if len(labels) > 2 else None,
                        "rva": rva,
                        "offset": offset,
                        "size": size,
                        "entropy": round(entropy(sample), 2),
                        "head": head.hex(),
                    }
                )

    walk(0, [], 0)
    return entries


def list_resources(data: bytes) -> list[dict]:
    """摊平 PE 资源树，返回每条资源的类型/名称/语言/位置/熵/头部。"""
    headers = _parse_headers(data)
    if not headers["resource_rva"] or not headers["resource_size"]:
        return []
    return _walk_resource_tree(data, headers)


def _normalize_type(resource_type) -> tuple[int | None, str]:
    """把 int / 名字统一成 (类型 id, 规范名)。名字大小写不敏感。"""
    if isinstance(resource_type, bool):
        raise ReError("资源类型不合法", hint="类型用整数（10）或名字（RCDATA）")
    if isinstance(resource_type, int):
        return resource_type, _type_label(resource_type)
    text = str(resource_type).strip()
    if text.isdigit():
        value = int(text)
        return value, _type_label(value)
    upper = text.upper()
    for type_id, name in RESOURCE_TYPES.items():
        if name.upper() == upper:
            return type_id, name
    known = ", ".join(name for name in RESOURCE_TYPES.values())
    raise ReError(
        f"未知的资源类型：{resource_type}",
        hint=f"已知类型：{known}；也可以直接给整数（RCDATA 是 10）",
    )


def _match_name(entry_name, wanted) -> bool:
    if wanted is None:
        return True
    if isinstance(wanted, int) and not isinstance(wanted, bool):
        return isinstance(entry_name, int) and entry_name == wanted
    left, right = str(entry_name), str(wanted)
    if left.isdigit() and right.isdigit():
        return int(left) == int(right)
    return left.casefold() == right.casefold()


def _describe_candidates(rows: list[dict]) -> str:
    parts = []
    for row in rows[:8]:
        size = row["size"]
        parts.append(f"name={row['name']!r} lang={row['lang']!r} {size:,} 字节 @ {row['offset']:#x}")
    if len(rows) > 8:
        parts.append(f"…共 {len(rows)} 条")
    return "；".join(parts)


def extract_resource(data: bytes, type, name=None, lang=None) -> bytes:
    """按类型（可加名称/语言）取出资源原始字节。

    type 接受整数或 RCDATA/ICON/MANIFEST 这类名字；同名多条时不给 name
    会报错并列出候选，避免"以为取的是那条 32 MB 载荷"。
    """
    type_id, type_name = _normalize_type(type)
    rows = list_resources(data)
    if not rows:
        raise ReError(
            f"PE 里没有资源（找 {type_name}）",
            hint="用 re pe 确认资源目录；或许载荷在 overlay/附加数据里，试试 re blob",
        )

    def hit(row: dict) -> bool:
        if type_id is not None:
            if row["type"] != type_id:
                return False
        elif row["type_name"].casefold() != type_name.casefold():
            return False
        return _match_name(row["name"], name) and _match_name(row["lang"], lang)

    matched = [row for row in rows if hit(row)]
    if not matched:
        raise ReError(
            f"没有匹配的资源：type={type_name} name={name!r} lang={lang!r}",
            hint=f"现有资源：{_describe_candidates(rows)}",
        )
    if len(matched) > 1:
        raise ReError(
            f"{type_name} 匹配到 {len(matched)} 条资源，无法确定取哪一条",
            hint=f"加 name（和 lang）限定：{_describe_candidates(matched)}",
        )
    row = matched[0]
    end = row["offset"] + row["size"]
    if end > len(data):
        raise ReError(
            f"资源 {type_name} name={row['name']!r} 声明 {row['size']:,} 字节，"
            f"但文件只剩 {len(data) - row['offset']:,} 字节",
            hint=f"资源在 {row['offset']:#x}，文件可能被截断；按偏移直接截取",
        )
    return data[row["offset"] : end]


def resource_overview(data: bytes) -> dict:
    """资源总览：按类型汇总、最大条目，以及"载荷藏着真正程序"的告警。"""
    rows = list_resources(data)
    file_size = len(data)
    totals: dict[int | None, dict] = {}
    for row in rows:
        key = row["type"]
        bucket = totals.setdefault(
            key,
            {"type": key, "type_name": row["type_name"], "count": 0, "bytes": 0},
        )
        bucket["count"] += 1
        bucket["bytes"] += row["size"]

    types = sorted(totals.values(), key=lambda item: item["bytes"], reverse=True)
    largest = max(rows, key=lambda row: row["size"]) if rows else None
    warning = None
    if largest and file_size:
        share = largest["size"] / file_size
        if share > 0.5:
            warning = (
                f"{largest['type_name']} name={largest['name']!r} 占文件 {share:.1%}"
                f"（{largest['size']:,} 字节）：真正干活的程序很可能在资源里，"
                "先 extract 出来单独分析"
            )
    return {
        "file_size": file_size,
        "entry_count": len(rows),
        "total_bytes": sum(row["size"] for row in rows),
        "types": types,
        "largest": largest,
        "largest_share": round(largest["size"] / file_size, 4) if largest and file_size else 0.0,
        "warning": warning,
    }


def _carved_extent(data: bytes, start: int) -> dict | None:
    """在 start 处校验 MZ/PE 头，返回按节表推算的映像范围和 machine。"""
    size = len(data)
    if start + 0x40 > size:
        return None
    pe_off = _u32(data, start + 0x3C)
    if pe_off < 0x40 or pe_off > 0x1000 or start + pe_off + 24 > size:
        return None
    header = start + pe_off
    if data[header : header + 4] != b"PE\x00\x00":
        return None
    machine = _u16(data, header + 4)
    count = _u16(data, header + 6)
    opt_size = _u16(data, header + 20)
    if count == 0 or count > 96 or opt_size < 0x60:
        return None
    table = header + 24 + opt_size
    if table + count * 40 > size:
        return None
    end = 0
    for index in range(count):
        offset = table + index * 40
        raw_size, raw_pointer = struct.unpack_from("<II", data, offset + 16)
        if raw_pointer and raw_size:
            end = max(end, raw_pointer + raw_size)
    size_of_headers = _u32(data, table - opt_size + 60) if opt_size >= 0x40 else 0
    extent = max(end, size_of_headers, pe_off + 24 + opt_size + count * 40)
    available = size - start
    return {
        "offset": start,
        "size": min(extent, available),
        "declared_size": extent,
        "truncated": extent > available,
        "machine": machine,
        "arch": PE_MACHINES.get(machine, f"machine 0x{machine:04x}"),
    }


def carve_embedded_pe(data: bytes) -> list[dict]:
    """扫描所有偏移上的 MZ，凡是后面跟着合理 PE 头的都算内嵌映像。

    典型用途：从 RT_RCDATA 里抽出来的载荷本身又是一个 exe/dll 时，
    先定位再决定按偏移切出来。
    """
    found: list[dict] = []
    if len(data) < 0x40:
        return found
    position = 0
    while len(found) < MAX_CARVED:
        position = data.find(b"MZ", position)
        if position < 0:
            break
        info = _carved_extent(data, position)
        if info:
            found.append(info)
        position += 1
    return found
