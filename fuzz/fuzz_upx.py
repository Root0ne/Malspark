"""Fuzz the UPX reader: its decoders, and the rebuild behind its checksums.

``upx.unpack`` answers any bytes with the rebuilt file or raises ``NotRead`` or
``Damaged``, the two exceptions its caller turns into an answer. A random file
never gets past the pack header's checksums, so the harness writes a packed
file whose header and checksums hold: around a fuzzed stream, which reaches
the NRV and LZMA decoders, or around fuzzed unpacked data, compressed here,
which reaches the stored header, the import, relocation, export and resource
records and the section layout.
"""

import lzma
import struct
import sys
import zlib

import atheris

with atheris.instrument_imports():
    from malspark.tools import upx

# The most bytes a header here states as unpacked, for the fuzzer's speed.
UNPACKED_MAX = 1 << 20

RAW_AT = 0x400
UPX1_RVA = 0x200000


def _packed_file(
    fdp: atheris.FuzzedDataProvider,
    is64: bool,
    method: int,
    stream: bytes,
    unpacked: int,
    adler: int,
) -> bytes:
    """A PE with UPX's two sections, its pack header and ``stream``, both checksums true."""
    header = bytearray(b"UPX!" + bytes([13, 36 if is64 else 9, method, 8]))
    header += struct.pack("<IIIII", adler, zlib.adler32(stream), unpacked, len(stream), 0)
    header += bytes([fdp.PickValueInList([0, 0x24, 0x25, 0x26]), fdp.ConsumeIntInRange(0, 255), 0])
    header.append(sum(header[4:31]) % 251)
    body = bytes(header) + stream + fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 256))

    optional = bytearray(240 if is64 else 224)
    struct.pack_into("<H", optional, 0, 0x20B if is64 else 0x10B)
    struct.pack_into("<I", optional, 56, UPX1_RVA + 0x100000)
    struct.pack_into("<I", optional, len(optional) - 132, 16)
    # The import, export, resource and relocation directories lie anywhere in UPX1.
    for index in (0, 1, 2, 5):
        rva = UPX1_RVA + fdp.ConsumeIntInRange(0, len(body))
        struct.pack_into("<II", optional, len(optional) - 128 + 8 * index, rva, 0x100)
    machine = 0x8664 if is64 else 0x14C
    out = bytearray(b"MZ" + bytes(58) + struct.pack("<I", 0x40) + b"PE\0\0")
    out += struct.pack("<HHIIIHH", machine, 2, 0, 0, 0, len(optional), fdp.ConsumeIntInRange(0, 3))
    out += optional
    for name, rva, size, at in (
        (b"UPX0", 0x1000, 0, RAW_AT),
        (b"UPX1", UPX1_RVA, len(body), RAW_AT),
    ):
        out += name.ljust(8, b"\0") + struct.pack("<IIII", 0x100000, rva, size, at) + bytes(16)
    return bytes(out.ljust(RAW_AT, b"\0")) + body


def _unpacked_data(fdp: atheris.FuzzedDataProvider, is64: bool) -> bytes:
    """What UPX compresses: an image, the stored PE header and section table, the records."""
    image = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 2048)).ljust(0x1000, b"\0")
    stored = bytearray(fdp.ConsumeBytes(264 if is64 else 248).ljust(264 if is64 else 248, b"\0"))
    objects = fdp.ConsumeIntInRange(1, 4)
    stored[:8] = b"PE\0\0" + struct.pack("<HH", 0x8664 if is64 else 0x14C, objects)
    struct.pack_into("<H", stored, 24, 0x20B if is64 else 0x10B)
    struct.pack_into("<II", stored, 56, 0x1000, 0x200)
    # The directories the rebuild steps look for, inside the image or just past it.
    for index in (0, 1, 2, 5):
        at = (136 if is64 else 120) + 8 * index
        place = 0x1000 + fdp.ConsumeIntInRange(0, 0x1100) if fdp.ConsumeBool() else 0
        struct.pack_into("<II", stored, at, place, fdp.ConsumeIntInRange(0, 0x1100))
    sections = bytearray()
    for index in range(objects):
        raw, at = fdp.ConsumeIntInRange(0, 0x1200), fdp.ConsumeIntInRange(0, 0x4000)
        sections += b".s".ljust(8, b"\0")
        sections += struct.pack("<IIII", 0x1000, 0x1000 * (index + 1), raw, at) + bytes(16)
    records = fdp.ConsumeBytes(fdp.remaining_bytes())
    return image + stored + sections + records + bytes(16) + struct.pack("<I", len(image))


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer looks for
    fdp = atheris.FuzzedDataProvider(data)
    is64 = fdp.ConsumeBool()
    if fdp.ConsumeBool():
        method = fdp.PickValueInList(sorted(upx.METHODS))
        size = fdp.ConsumeIntInRange(2, UNPACKED_MAX)
        stream = fdp.ConsumeBytes(fdp.remaining_bytes())
        try:
            unpacked = bytes(upx.decompress(method, stream, size))
        except (upx.NotRead, upx.Damaged):
            return
    else:
        method = 14
        unpacked = _unpacked_data(fdp, is64)
        filters = [{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": 1 << 20}]
        # UPX's two properties bytes, then the raw stream.
        stream = bytes([(3 << 3) | 2, 3])
        stream += lzma.compress(unpacked, format=lzma.FORMAT_RAW, filters=filters)
    packed = _packed_file(fdp, is64, method, stream, len(unpacked), zlib.adler32(unpacked))
    upx.has_pack_header(packed)
    try:
        upx.unpack(packed)
    except (upx.NotRead, upx.Damaged):
        return


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
