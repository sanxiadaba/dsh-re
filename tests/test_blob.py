"""未知 blob 分诊的回归测试：熵结论、8 字节分组、magic、解压命中与性能。

夹具来自实战形状：u32 大端长度 + 8 字节一块的重复密文（enc8.bin）、
确定性伪随机（random.bin）、偏移 0 的 zlib 流（zlib.bin）。
"""

import bz2
import gzip
import importlib.util
import lzma
import sys
import time
import unittest
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from pwre import blob  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "blob"


def _load_maker():
    spec = importlib.util.spec_from_file_location("pwre_fixture_blobs", FIXTURES / "make_blobs.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


maker = _load_maker()
ENC8 = (FIXTURES / "enc8.bin").read_bytes()
RANDOM = (FIXTURES / "random.bin").read_bytes()
ZLIB = (FIXTURES / "zlib.bin").read_bytes()
UIMAGE = b"\x27\x05\x19\x56"


class EntropyTests(unittest.TestCase):
    def test_fixture_verdicts(self):
        cases = {
            "enc8": (ENC8, "encrypted"),
            "random": (RANDOM, "encrypted"),
            "zlib": (ZLIB, "compressed"),
            "text": (b"pwre blob fixture, plain text line\n" * 64, "text-like"),
        }
        for name, (payload, expected) in cases.items():
            profile = blob.entropy_profile(payload)
            self.assertEqual(profile["verdict"], expected, name)
            self.assertTrue(profile["reason"], name)
            self.assertGreaterEqual(profile["overall"], 0.0)
            self.assertLessEqual(profile["overall"], 8.0)
            self.assertEqual(profile["min"], min(profile["chunk_entropies"]))
            self.assertEqual(profile["max"], max(profile["chunk_entropies"]))
            self.assertLessEqual(profile["min"], profile["mean"])
            self.assertLessEqual(profile["mean"], profile["max"])

    def test_mixed_header_plus_random_is_mixed(self):
        payload = b"PLAIN HEADER " * 200 + maker.stream(b"mixed-body", 2048)
        profile = blob.entropy_profile(payload)
        self.assertEqual(profile["verdict"], "mixed")
        self.assertGreater(profile["spread"], 2.0)
        self.assertIn("分块熵", profile["reason"])

    def test_chunk_count_and_short_input(self):
        profile = blob.entropy_profile(ENC8, chunks=4)
        self.assertEqual(profile["chunks"], 4)
        self.assertEqual(len(profile["chunk_entropies"]), 4)
        tiny = blob.entropy_profile(b"abc", chunks=16)
        self.assertEqual(tiny["chunks"], 3)
        self.assertEqual(tiny["verdict"], "text-like")
        self.assertEqual(blob.entropy_profile(b"")["verdict"], "empty")

    def test_empty_and_short_never_crash(self):
        for payload in (b"", b"\x00", b"AB", b"\xff" * 7):
            profile = blob.entropy_profile(payload)
            self.assertIsInstance(profile["verdict"], str)
            self.assertIsInstance(blob.block_cipher_probe(payload), dict)
            self.assertIsInstance(blob.magic_hits(payload), list)
            self.assertIsNone(blob.try_decompress(payload))
            self.assertIsInstance(blob.triage(payload), dict)


class BlockCipherTests(unittest.TestCase):
    def test_enc8_block_size_is_8_with_sharp_alignments(self):
        probe = blob.block_cipher_probe(ENC8)
        self.assertEqual(probe["block_size"], 8)
        self.assertGreater(probe["ratio"], 0.5)
        self.assertGreater(probe["repeated_blocks"], 1000)
        self.assertGreater(probe["total_blocks"], probe["repeated_blocks"])
        self.assertIn(4, probe["alignment_offsets"])
        self.assertIn(12, probe["alignment_offsets"])
        self.assertAlmostEqual(probe["ratio"], round(probe["repeated_blocks"] / probe["total_blocks"], 4), places=4)
        self.assertIn("ECB", probe["note"])

    def test_random_has_no_block_cipher(self):
        probe = blob.block_cipher_probe(RANDOM)
        self.assertIsNone(probe["block_size"])
        self.assertEqual(probe["ratio"], 0.0)
        self.assertEqual(probe["alignment_offsets"], [])
        self.assertTrue(probe["note"])

    def test_four_byte_blocks_are_reported_as_4(self):
        patterns = [maker.stream(b"p4-%d" % index, 4) for index in range(64)]
        order = maker.stream(b"p4-order", 4096)
        payload = b"HEAD" + b"".join(patterns[order[i] % 64] for i in range(1000))
        self.assertEqual(blob.block_cipher_probe(payload)["block_size"], 4)

    def test_zero_fill_and_text_are_not_ciphertext(self):
        self.assertIsNone(blob.block_cipher_probe(b"\x00" * 4096)["block_size"])
        self.assertIsNone(blob.block_cipher_probe(b"ABCDEFGH" * 1000)["block_size"])

    def test_compression_is_not_mistaken_for_block_cipher(self):
        probe = blob.block_cipher_probe(ZLIB)
        self.assertIsNone(probe["block_size"])
        self.assertIn("压缩", probe["note"])


class MagicTests(unittest.TestCase):
    def test_zlib_fixture_magic_at_zero(self):
        hits = blob.magic_hits(ZLIB)
        self.assertIn((0, "zlib"), [(hit["offset"], hit["format"]) for hit in hits])

    def test_random_fixture_has_no_false_positive(self):
        self.assertEqual(blob.magic_hits(RANDOM), [])

    def test_known_signatures_at_offsets(self):
        payload = bytearray(0x1000)
        payload[0:4] = b"PK\x03\x04"
        payload[0x100 : 0x100 + len(zlib.compress(b"x" * 100))] = zlib.compress(b"x" * 100)
        payload[0x200 : 0x203] = b"\x1f\x8b\x08"
        payload[0x300 : 0x304] = b"BZh9"
        payload[0x400 : 0x406] = b"\xfd7zXZ\x00"
        payload[0x500 : 0x508] = b"Rar!\x1a\x07\x01\x00"
        payload[0x600 : 0x606] = b"7z\xbc\xaf\x27\x1c"
        payload[0x700 : 0x703] = b"\x5d\x00\x00"
        payload[0x800 : 0x804] = b"%PDF"
        payload[0x900 : 0x910] = b"SQLite format 3\x00"
        payload[0xA00 : 0xA08] = b"\x89PNG\r\n\x1a\n"
        payload[0xB00 : 0xB04] = b"\xff\xd8\xff\xe0"
        payload[0xC00 : 0xC04] = UIMAGE
        payload[0xD00 : 0xD04] = b"\x7fELF"
        payload[0xE00 : 0xE04] = b"PK\x03\x04"
        hits = {(hit["offset"], hit["format"]) for hit in blob.magic_hits(bytes(payload))}
        for expected in (
            (0, "zip"),
            (0x100, "zlib"),
            (0x200, "gzip"),
            (0x300, "bzip2"),
            (0x400, "xz"),
            (0x500, "rar"),
            (0x600, "7z"),
            (0x700, "lzma"),
            (0x800, "pdf"),
            (0x900, "sqlite"),
            (0xA00, "png"),
            (0xB00, "jpeg"),
            (0xC00, "uimage"),
            (0xD00, "elf"),
            (0xE00, "zip"),
        ):
            self.assertIn(expected, hits)

    def test_gzip_wrapped_uimage_is_named(self):
        payload = gzip.compress(UIMAGE + bytes(64))
        hits = blob.magic_hits(payload)
        self.assertEqual(hits[0]["format"], "gzip-uimage")
        self.assertEqual(hits[0]["offset"], 0)

    def test_mz_at_zero_is_reported(self):
        hits = blob.magic_hits(b"MZ" + bytes(4096))
        self.assertIn((0, "pe"), [(hit["offset"], hit["format"]) for hit in hits])

    def test_arm_vector_table_candidate(self):
        import struct

        payload = struct.pack("<III", 0x20001000, 0x08000021, 0) + bytes(4096 - 12)
        hits = blob.magic_hits(payload)
        arm = [hit for hit in hits if hit["format"] == "arm-vector"]
        self.assertEqual(len(arm), 1)
        self.assertEqual(arm[0]["offset"], 0)
        self.assertIn("SP=0x20001000", arm[0]["detail"])


class DecompressTests(unittest.TestCase):
    def test_zlib_fixture_hits_at_zero(self):
        hit = blob.try_decompress(ZLIB)
        self.assertEqual(hit["format"], "zlib")
        self.assertEqual(hit["offset"], 0)
        self.assertEqual(hit["out_size"], len(maker.ZLIB_PLAINTEXT))
        self.assertTrue(hit["complete"])

    def test_embedded_streams_at_offsets(self):
        plain = b"embedded payload " * 100
        zlib_stream = zlib.compress(plain)
        hit = blob.try_decompress(b"\x00" * 100 + zlib_stream)
        self.assertEqual((hit["format"], hit["offset"], hit["out_size"]), ("zlib", 100, len(plain)))

        gzip_stream = gzip.compress(plain)
        hit = blob.try_decompress(b"\x00" * 32 + gzip_stream)
        self.assertEqual((hit["format"], hit["offset"]), ("gzip", 32))
        self.assertEqual(hit["out_size"], len(plain))

        self.assertEqual(blob.try_decompress(lzma.compress(plain))["format"], "xz")
        self.assertEqual(blob.try_decompress(bz2.compress(plain))["format"], "bzip2")

    def test_zstd_when_available(self):
        try:
            import zstandard
        except ImportError:
            self.skipTest("zstandard 未安装")
        plain = b"zstd payload " * 100
        hit = blob.try_decompress(zstandard.ZstdCompressor().compress(plain))
        self.assertEqual(hit["format"], "zstd")
        self.assertGreaterEqual(hit["out_size"], len(plain))

    def test_misses_and_offset_limit(self):
        self.assertIsNone(blob.try_decompress(RANDOM))
        self.assertIsNone(blob.try_decompress(b""))
        self.assertIsNone(blob.try_decompress(b"short"))
        stream = zlib.compress(b"offset limited payload " * 100)
        self.assertIsNone(blob.try_decompress(b"\x00" * 100 + stream, max_offsets=50))
        self.assertIsNotNone(blob.try_decompress(b"\x00" * 100 + stream, max_offsets=200))


class TriageTests(unittest.TestCase):
    def test_enc8_verdict_and_next_steps(self):
        result = blob.triage(ENC8, path="enc8.bin")
        self.assertEqual(result["path"], "enc8.bin")
        self.assertEqual(result["size"], len(ENC8))
        self.assertEqual(result["block_cipher"]["block_size"], 8)
        self.assertIn("8 字节", result["verdict"])
        self.assertIsNone(result["decompress"])
        self.assertTrue(any("ECB" in step for step in result["next_steps"]))
        self.assertIn("entropy", result)
        self.assertIn("magic", result)

    def test_zlib_verdict_points_at_decompression(self):
        result = blob.triage(ZLIB)
        self.assertEqual(result["decompress"]["format"], "zlib")
        self.assertIn("zlib", result["verdict"])
        self.assertIn("解压", result["next_steps"][0])

    def test_arm_vector_suggests_fw_vectors(self):
        import struct

        payload = struct.pack("<III", 0x20001000, 0x08000021, 0) + bytes(4096 - 12)
        result = blob.triage(payload)
        self.assertTrue(any(hit["format"] == "arm-vector" for hit in result["magic"]))
        self.assertTrue(any("re fw --vectors" in step for step in result["next_steps"]))

    def test_empty_and_short_input(self):
        empty = blob.triage(b"")
        self.assertEqual(empty["size"], 0)
        self.assertIn("空输入", empty["verdict"])
        self.assertEqual(empty["next_steps"], [])
        self.assertIsInstance(blob.triage(b"abc")["verdict"], str)

    def test_300kb_triage_under_two_seconds(self):
        payload = maker.stream(b"perf", 300 * 1024)
        started = time.perf_counter()
        result = blob.triage(payload, path="perf.bin")
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 2.0, f"300 KB 分诊用了 {elapsed:.2f}s")
        self.assertIsNone(result["block_cipher"]["block_size"])
        self.assertEqual(result["size"], len(payload))
        self.assertTrue(result["verdict"])


if __name__ == "__main__":
    unittest.main()
