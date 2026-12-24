"""Fuzz the packet capture reader on a capture's bytes.

A capture is written by a sandbox or handed in as a sample, and every length
in it is the sender's. Opening a file that is no capture raises
``CaptureFormatError``, the one exception its callers catch; reading an opened
one never raises, whatever its records hold, and ``notes`` says where the read
stopped. Raw bytes reach the format sniffing, framed records reach the
decoder behind it, plain or in a gzip stream.
"""

import gzip
import os
import struct
import sys
import tempfile

import atheris

with atheris.instrument_imports():
    from malspark.analysis import capture_reader

# The link types the reader decodes, and one it does not.
LINKTYPES = (0, 1, 12, 101, 108, 113, 228, 229, 276, 147)

# One file, rewritten for each input: the reader takes a path.
handle, PATH = tempfile.mkstemp(prefix="fuzz-capture-")
os.close(handle)


def _pcap(fdp: atheris.FuzzedDataProvider) -> bytes:
    """A pcap file whose framing is whole and whose records are fuzzed."""
    linktype = fdp.PickValueInList(list(LINKTYPES))
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, linktype)]
    while fdp.remaining_bytes():
        record = fdp.ConsumeBytes(fdp.ConsumeIntInRange(1, 512))
        out.append(struct.pack("<IIII", 0, 0, len(record), len(record)) + record)
    return b"".join(out)


def _block(kind: int, body: bytes) -> bytes:
    body += bytes(-len(body) % 4)
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size


def _pcapng(fdp: atheris.FuzzedDataProvider) -> bytes:
    """A pcapng file whose block lengths agree and whose blocks are fuzzed."""
    linktype = fdp.PickValueInList(list(LINKTYPES))
    out = [
        _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
        _block(1, struct.pack("<HHI", linktype, 0, 0) + fdp.ConsumeBytes(16)),
    ]
    while fdp.remaining_bytes():
        kind = fdp.ConsumeIntInRange(0, 6)
        body = fdp.ConsumeBytes(fdp.ConsumeIntInRange(1, 512))
        if fdp.ConsumeBool():
            # An enhanced packet block of the described interface.
            kind = 6
            body = struct.pack("<IIIII", 0, 0, 0, len(body), len(body)) + body
        out.append(_block(kind, body))
    return b"".join(out)


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer looks for
    fdp = atheris.FuzzedDataProvider(data)
    zipped = fdp.ConsumeBool()
    shape = fdp.ConsumeIntInRange(0, 2)
    if shape == 0:
        blob = fdp.ConsumeBytes(fdp.remaining_bytes())
    else:
        blob = _pcap(fdp) if shape == 1 else _pcapng(fdp)
    with open(PATH, "wb") as out:
        out.write(gzip.compress(blob, compresslevel=1) if zipped else blob)
    try:
        capture = capture_reader.Capture(PATH)
    except capture_reader.CaptureFormatError:
        return
    with capture:
        for packet in capture.packets():
            if packet.tcp is not None:
                _ = packet.tcp.data


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
