"""The names in a PDF that say it can act, wherever the file keeps them.

A name counts when the whole name is the marker, after its ``#xx`` escapes are
decoded: ``/AAPL:Keywords`` is not ``/AA``, and ``/Open#41ction`` is
``/OpenAction``. The file's own bytes are read, and the object streams, where a
compressed document keeps most of its dictionaries, are inflated and read too.
An object stream that could not be read is counted with the reason, so an
answer without a marker never stands for bytes nobody looked at.

One pass over the file and one over what is inflated, which stops for the whole
document at the platform's fixed sample upload cap.
"""

from __future__ import annotations

import re
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator

from malspark.core.delivery_limits import SAMPLE_UPLOAD_MAX_BYTES

# PDF keywords that say a document can act rather than only be read.
MARKERS: tuple[str, ...] = (
    "/JS",
    "/JavaScript",
    "/OpenAction",
    "/AA",
    "/Launch",
    "/EmbeddedFile",
    "/EmbeddedFiles",
    "/RichMedia",
    "/URI",
)
_ENCRYPT = "/Encrypt"

# A name runs to the first delimiter or white-space character.
_NAME = re.compile(rb"/[^\x00\t\n\x0c\r ()<>\[\]{}/%]+")
_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
# Where an object opens (its two numbers and the word: the bare word can stand
# in a text), and where a stream's bytes open and close. The word that opens
# them ends its line in any of the ways readers take, spaces before it included.
_BOUNDARY = re.compile(
    rb"\b[0-9]{1,10}[\x00\t\n\x0c\r ]+[0-9]{1,10}[\x00\t\n\x0c\r ]+obj\b"
    rb"|\bendstream\b|\bstream[ \t]*(?:\r\n?|\n)"
)
_ENDOBJ = b"endobj"
# An object stream opens with its pairs of numbers, so bytes that do not are
# still filtered, whatever its dictionary was read to say.
_PLAIN = re.compile(rb"[\x00\t\n\x0c\r ]*(?:[0-9]+[\x00\t\n\x0c\r ]+[0-9]|\Z)")
# What a filter's name can be, with the short forms.
_FLATE = frozenset({b"/FlateDecode", b"/Fl"})
_OTHER_FILTERS = frozenset(
    {
        b"/ASCIIHexDecode",
        b"/AHx",
        b"/ASCII85Decode",
        b"/A85",
        b"/LZWDecode",
        b"/LZW",
        b"/RunLengthDecode",
        b"/RL",
        b"/CCITTFaxDecode",
        b"/CCF",
        b"/JBIG2Decode",
        b"/DCTDecode",
        b"/DCT",
        b"/JPXDecode",
        b"/Crypt",
    }
)
_PARAMETERS = frozenset({b"/DecodeParms", b"/DP"})
_OBJECT_STREAM = b"/ObjStm"

# How much compressed input and inflated output one step holds.
_INPUT = 64 * 1024
_OUTPUT = 1024 * 1024
# How far back a piece's last name is looked for: longer than any marker.
_TAIL = 256

NOT_READ = (
    "{unread} of the {total} object streams were not read, or not to their end ({why}); a marker "
    "in what was not read is not counted"
)
OTHER_FILTER = "a filter other than a plain deflate"
UNNAMED_FILTER = "a filter its dictionary does not name in a known way"
DAMAGED = "the compressed bytes are damaged, cut or encrypted"
PAST_CAP = "past the {cap} bytes a document's object streams are inflated to"


class _Reading:
    """The marker counts so far, and the object streams that were not read."""

    def __init__(self, wanted: Iterable[str]) -> None:
        self.wanted = {name.encode("ascii"): name for name in wanted}
        self.counts: Counter[str] = Counter()
        self.streams = 0
        self.unread: Counter[str] = Counter()
        self.left = SAMPLE_UPLOAD_MAX_BYTES

    def count(self, data: bytes) -> None:
        for name in _names(data):
            marker = self.wanted.get(name)
            if marker is not None:
                self.counts[marker] += 1

    def inflate(self, data: memoryview) -> str:
        """Read one deflated object stream; why it was not read to its end, or ``""``."""
        stream = zlib.decompressobj()
        carry = b""
        try:
            for at in range(0, len(data), _INPUT):
                pending: bytes | memoryview = data[at : at + _INPUT]
                while True:
                    if not self.left:
                        self.count(carry)
                        return PAST_CAP.format(cap=SAMPLE_UPLOAD_MAX_BYTES)
                    room = min(_OUTPUT, self.left)
                    piece = stream.decompress(pending, room)
                    self.left -= len(piece)
                    carry = self._count_whole_names(carry + piece)
                    pending = stream.unconsumed_tail
                    if stream.eof or (not pending and len(piece) < room):
                        break
                if stream.eof:
                    break
        except zlib.error:
            self.count(carry)
            return DAMAGED
        self.count(carry)
        return "" if stream.eof else DAMAGED

    def _count_whole_names(self, data: bytes) -> bytes:
        """Count the names that end in ``data``; the last one, which may go on, is handed back."""
        cut = data.rfind(b"/", max(0, len(data) - _TAIL))
        if cut < 0:
            self.count(data)
            return b""
        self.count(data[:cut])
        return data[cut:]


def _names(data: bytes) -> Iterator[bytes]:
    for match in _NAME.finditer(data):
        name = match.group()
        yield _ESCAPE.sub(lambda m: bytes((int(m.group(1), 16),)), name) if b"#" in name else name


def _object_streams(blob: bytes) -> Iterator[tuple[Counter[bytes], int, int]]:
    """Each object stream as its dictionary's names and the range of its bytes.

    Its bytes run to the next ``endstream``, or, where that is missing, to the
    next object's stream or the end of the file; an object's opening can stand
    in compressed bytes by chance and ends nothing. A dictionary is read from
    the last opening of an object. One that has already said it is an object
    stream's goes on past another opening, which then stands in a text in it,
    unless an ``endobj`` stands right before it. What stands in a stream's own
    bytes, of whatever kind the stream is, is never read as a dictionary's.
    """
    # Where the names read next begin; inside a stream, behind the last opening
    # of an object met there, and ``None`` before there was one.
    start: int | None = 0
    named: Counter[bytes] = Counter()
    inside = False
    held: int | None = None
    for match in _BOUNDARY.finditer(blob):
        said = match.group()
        if said == b"endstream":
            if inside:
                if held is not None:
                    yield named, held, match.start()
                named, inside, held = Counter(), False, None
            elif start is not None:
                named.update(_names(blob[start : match.start()]))
            start = match.end()
        elif said.startswith(b"stream"):
            if start is None:
                continue
            if held is not None:
                yield named, held, match.start()
            if inside:
                named = Counter()
            named.update(_names(blob[start : match.start()]))
            held = match.end() if _OBJECT_STREAM in named else None
            inside, start = True, None
        else:
            if not inside and start is not None:
                named.update(_names(blob[start : match.start()]))
                ended = blob[max(start, match.start() - 16) : match.start()].rstrip()
                if _OBJECT_STREAM not in named or ended.endswith(_ENDOBJ):
                    named = Counter()
            start = match.end()
    if held is not None:
        yield named, held, len(blob)


def _why_not_deflate(named: Counter[bytes], data: memoryview) -> str:
    """Why the bytes under these names are neither plain nor one deflate, or ``""``."""
    deflates = sum(named[name] for name in _FLATE)
    if any(name in named for name in _OTHER_FILTERS) or deflates > 1:
        return OTHER_FILTER
    if deflates:
        return OTHER_FILTER if any(name in named for name in _PARAMETERS) else ""
    # Bytes that open as an object stream does are not filtered, whatever an
    # empty list of filters or a name not known says.
    return UNNAMED_FILTER if _PLAIN.match(data) is None else ""


def read_markers(blob: bytes) -> tuple[dict[str, int], bool, str]:
    """``(marker -> count, whether the file is encrypted, what was not read or "")``."""
    reading = _Reading((*MARKERS, _ENCRYPT))
    reading.count(blob)
    view = memoryview(blob)
    for named, start, end in _object_streams(blob):
        reading.streams += 1
        why = _why_not_deflate(named, view[start:end])
        # A stream with no filter stands in the file as it is, and was read with it.
        if not why and any(name in named for name in _FLATE):
            why = reading.inflate(view[start:end])
        if why:
            reading.unread[why] += 1
    encrypted = reading.counts.pop(_ENCRYPT, 0) > 0
    unread = ""
    if reading.unread:
        unread = NOT_READ.format(
            unread=sum(reading.unread.values()),
            total=reading.streams,
            why="; ".join(f"{count}: {why}" for why, count in reading.unread.items()),
        )
    return (
        {name: reading.counts[name] for name in MARKERS if reading.counts[name]},
        encrypted,
        unread,
    )
