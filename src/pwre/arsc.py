"""resources.arsc：资源 id → 值。只做到"应用名能读出来"这一层。

完整还原（overlay、多语言、bag/map）是 apktool 的活；静态报告只需要一层：全局字符串池 +
package 名 + 每个 (package, type, entry) 在默认配置下的值。复杂资源跳过并记 warning，绝不猜。
"""

import struct

from .axml import _string_pool
from .errors import ReError

RES_STRING_POOL, RES_TABLE, RES_TABLE_PACKAGE, RES_TABLE_TYPE = 0x0001, 0x0002, 0x0200, 0x0201
TYPE_REFERENCE, TYPE_ATTRIBUTE, TYPE_STRING = 0x01, 0x02, 0x03
NO_ENTRY, FLAG_COMPLEX, MAX_ENTRIES = 0xFFFFFFFF, 0x0001, 1_000_000


def parse(data: bytes) -> dict:
    """解析整张资源表；结构坏了统一丢 ReError，调用方决定是否只降级应用名。"""
    try:
        return _parse(data)
    except ReError:
        raise
    except (struct.error, IndexError, ValueError) as exc:
        raise ReError(f"resources.arsc 结构损坏：{exc}")


def _parse(data: bytes) -> dict:
    if len(data) < 12:
        raise ReError("resources.arsc 太短")
    ctype, header_size, total = struct.unpack_from("<HHI", data, 0)
    if ctype != RES_TABLE:
        raise ReError(f"不是 resources.arsc（首块类型 0x{ctype:04x}）")
    if header_size < 12 or total > len(data):
        raise ReError(f"resources.arsc 被截断（声明 {total} 字节，实际 {len(data)}）")
    strings, packages, warnings = [], {}, []
    default_values, other_values = {}, {}
    offset = header_size
    while offset + 8 <= total:
        ctype, _header, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size < 8 or offset + chunk_size > total:
            raise ReError(f"resources.arsc 块长度越界（类型 0x{ctype:04x}）")
        if ctype == RES_STRING_POOL:
            strings = _string_pool(data, offset)
        elif ctype == RES_TABLE_PACKAGE:
            _package(data, offset, chunk_size, strings, packages, default_values, other_values, warnings)
        offset += chunk_size
    # 默认配置优先：同一个资源在别的语言/屏幕配置里有值时，不能盖掉默认值。
    return {"strings": strings, "packages": packages,
            "resources": {**other_values, **default_values}, "warnings": warnings}


def _package(data, offset: int, size: int, strings: list[str], packages: dict,
             default_values: dict, other_values: dict, warnings: list[str]) -> None:
    if size < 288:
        raise ReError("resources.arsc 的 package 头被截断")
    package_id = struct.unpack_from("<I", data, offset + 8)[0]
    name = data[offset + 12: offset + 268].decode("utf-16-le", "replace").split("\x00", 1)[0]
    packages[package_id] = name
    end = offset + size
    pos = offset + struct.unpack_from("<H", data, offset + 2)[0]
    while pos + 8 <= end:
        ctype, _header, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > end:
            raise ReError("resources.arsc 的 package 子块长度越界")
        if ctype == RES_TABLE_TYPE:
            _type(data, pos, chunk_size, package_id, strings, default_values, other_values, warnings)
        pos += chunk_size


def _type(data, offset: int, size: int, package_id: int, strings: list[str],
          default_values: dict, other_values: dict, warnings: list[str]) -> None:
    if size < 24:
        raise ReError("resources.arsc 的 type 块被截断")
    header_size = struct.unpack_from("<H", data, offset + 2)[0]
    type_id = data[offset + 8]
    entry_count, entries_start = struct.unpack_from("<II", data, offset + 12)
    config_size = struct.unpack_from("<I", data, offset + 20)[0]
    if entry_count > MAX_ENTRIES:
        raise ReError(f"resources.arsc 条目数不合理（{entry_count}）")
    if header_size < 24 or 20 + config_size > header_size:
        raise ReError("resources.arsc 的 type 头/配置长度不合理")
    if header_size + 4 * entry_count > size or entries_start > size:
        raise ReError("resources.arsc 的入口偏移表越界")
    # 默认配置：ResTable_config 除 size 外全 0；有语言/屏幕等配置的留作兜底。
    target = default_values if not any(data[offset + 24: offset + 20 + config_size]) else other_values
    entries, length = offset + entries_start, offset + size
    for index in range(entry_count):
        rel = struct.unpack_from("<I", data, offset + header_size + index * 4)[0]
        if rel == NO_ENTRY:
            continue
        res_id = (package_id << 24) | (type_id << 16) | index
        pos = entries + rel
        if pos + 8 > length:
            raise ReError("resources.arsc 结构越界：entry")
        entry_size, entry_flags = struct.unpack_from("<HH", data, pos)
        if entry_flags & FLAG_COMPLEX:
            warnings.append(f"复杂资源（bag/map）跳过：0x{res_id:08x}")
            continue
        pos += entry_size
        if pos + 8 > length:
            raise ReError("resources.arsc 结构越界：value")
        value_type, value = data[pos + 3], struct.unpack_from("<I", data, pos + 4)[0]
        if value_type == TYPE_STRING:
            if value >= len(strings):
                warnings.append(f"字符串索引越界：0x{res_id:08x} → #{value}")
            else:
                target[res_id] = strings[value]
        elif value_type in (TYPE_REFERENCE, TYPE_ATTRIBUTE):
            target[res_id] = ("ref", value)
        # 其余（int/bool/color/dimension/float…）不是应用名要的东西，不占内存。


def resolve(res_id: int, table: dict) -> str | None:
    """资源 id → 字符串；引用只跟一层。拿不到字符串就返回 None（不猜）。"""
    values = (table or {}).get("resources") or {}
    value = values.get(res_id)
    if isinstance(value, tuple) and value[:1] == ("ref",):
        value = values.get(value[1])
    return value if isinstance(value, str) else None
