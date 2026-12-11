"""生成 blob 分诊测试夹具（可重跑，输出逐字节一致）。

夹具故意做成实战里见过的样子：
- enc8.bin    u32 大端长度头 + 8 字节一块的"密文"（块内容来自 128 种模式，
              顺序是伪随机排列，所以 8 字节分组重复率极高，16/32 字节分组
              几乎不重复）。用来验证 block_cipher_probe 报 8，而不是 4 或 16。
- random.bin  8 KB 确定性伪随机字节，任何块长都没有重复。
- zlib.bin    偏移 0 的完整 zlib 流。

跑法：python tests/fixtures/blob/make_blobs.py
"""

import hashlib
import struct
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEED = b"pwre-blob-fixtures-v1"


def stream(tag: bytes, length: int) -> bytes:
    """SHA-256 计数器流：跨 Python 版本逐字节可复现，不用 random。"""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(SEED + tag + counter.to_bytes(8, "little")).digest()
        counter += 1
    return bytes(out[:length])


def build_enc8(size: int = 16 * 1024) -> bytes:
    """u32 大端长度 + 8 字节分组重复内容，总长正好 size。"""
    pattern_count = 128
    patterns = [
        stream(b"enc8-pattern", pattern_count * 8)[index * 8 : index * 8 + 8]
        for index in range(pattern_count)
    ]
    if any(pattern == pattern[:1] * 8 for pattern in patterns):
        raise SystemExit("模式里出现了全同字节块，换 seed 重来")
    body_size = size - 4
    order = stream(b"enc8-order", body_size)
    body = bytearray()
    for index in range(body_size // 8):
        body += patterns[order[index] % pattern_count]
    body += order[body_size // 8 * 8 : body_size]
    body = bytes(body[:body_size])
    return struct.pack(">I", len(body)) + body


def build_random(size: int = 8 * 1024) -> bytes:
    return stream(b"random", size)


ZLIB_PLAINTEXT = b"pwre blob fixture: 8-byte block probe\n" * 1024


def build_zlib() -> bytes:
    return zlib.compress(ZLIB_PLAINTEXT, 9)


def main() -> None:
    blobs = {
        "enc8.bin": build_enc8(),
        "random.bin": build_random(),
        "zlib.bin": build_zlib(),
    }
    for name, payload in blobs.items():
        path = HERE / name
        path.write_bytes(payload)
        print(f"{name:<12} {len(payload):>7,} 字节  {path}")


if __name__ == "__main__":
    main()
