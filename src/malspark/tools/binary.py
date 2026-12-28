"""Structure, per format: PE, ELF, Mach-O, APK, archives and documents.

Facts only. A section's entropy is reported, never called "packed"; a packer
catalog's section-name hit is reported as a match, never as an identification;
a document's macro stream is reported as present, never as malicious. The
agent weighs them — that is the whole reason these are tools and not a
pipeline stage with an opinion.

The PE and ELF parsers are ``extractors/pe_extractor``'s own, reused rather
than reimplemented: the report and the tool must not be able to disagree about
what a section is. Mach-O, APK, archive and document support is new here and
each rests on an optional library that is allowed to be missing — the tool
still exists and answers ``{"error": "<module> is not installed"}``.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import io
import json
import lzma
import os
import re
import stat
import subprocess
import sys
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from malspark.core.delivery_limits import SAMPLE_UPLOAD_MAX_BYTES
from malspark.core.logger import logger
from malspark.core.paths import resolve_data
from malspark.extractors.sample_identity import (
    MACHO_FAT_MAGICS,
    MACHO_THIN_MAGICS,
    certificate_table,
)
from malspark.tools import sevenzip_child
from malspark.tools.pdf_markers import read_markers

# The default packer catalog. Passed explicitly so this module never reads
# ``Settings``; an operator pointing the pipeline at a different catalog hands
# the same path to the tool.
DEFAULT_PACKER_CATALOG = "data/packer_signatures_v1.json"

_PDF_OBJECT_RE = re.compile(rb"\b\d+\s+\d+\s+obj\b")

# OLE2 streams whose mere presence means the document carries VBA.
_OLE_MACRO_STREAMS = ("vba", "macros", "_vba_project", "dir")

# An OOXML relationship, as the Open Packaging Conventions name its element
# (namespace and local name, joined by the reader's separator).
_RELATIONSHIP_ELEMENT = "http://schemas.openxmlformats.org/package/2006/relationships Relationship"
# How much of a relationship part one read hands the XML reader.
_RELATIONSHIP_CHUNK = 64 * 1024
# The most bytes the relationship parts of one document may inflate to, all of
# them together: the platform's fixed sample upload cap, as every
# decompression a tool does (``transforms`` caps what its whole chain writes,
# ``upx``). Every target read stays in the answer, and deflate lets a small
# file carry many huge ones, so the cap is the document's and not each part's.
RELATIONSHIP_PART_CAP = SAMPLE_UPLOAD_MAX_BYTES
# How far into a tar stream ``archive_list`` reads, inflated bytes for a
# compressed tar: the platform's fixed sample upload cap, as every
# decompression a tool does (``RELATIONSHIP_PART_CAP``, ``transforms``,
# ``upx``), or the file's own size when that is larger.
ARCHIVE_STREAM_CAP = SAMPLE_UPLOAD_MAX_BYTES
# What the answer says when the tar stream was not read to its end.
TAR_LISTING_STOPPED = (
    "the listing stopped after {members} members: reading on would take the tar stream (inflated "
    "bytes for a compressed tar) past byte {bound}, the larger of the file's size and the "
    "platform's sample upload cap, which every decompression a tool does stops at; the member "
    "or header being read there and everything after it are neither listed nor counted in total"
)
# What the answer says when the tar stream broke before its end: truncated,
# a damaged compressed block, a header that does not read.
TAR_LISTING_BROKEN = (
    "the listing stopped after {members} members: the tar stream broke there ({error}); the "
    "member or header being read there and everything after it are neither listed nor counted "
    "in total"
)
# How many bytes a 7z archive's compressed header may inflate to: the names,
# sizes and times of several hundred thousand members fit.
SEVENZIP_HEADER_CAP = 64 * 1024 * 1024
# The address space and the time the child that reads a 7z header is given
# (``sevenzip_child``).
SEVENZIP_MEMORY_BYTES = 2 * 1024 * 1024 * 1024
SEVENZIP_SECONDS = 60
# What the answer says when that child was stopped, or ended with no answer,
# and when the host could not set its memory cap.
SEVENZIP_OVER_TIME = (
    "reading the archive's header was not finished in {seconds} s, so no member is listed"
)
SEVENZIP_NO_ANSWER = (
    "the process reading the archive's header ended without an answer (exit code {ended}), so no "
    "member is listed"
)
SEVENZIP_NOT_STARTED = (
    "the process that reads the archive's header could not be started ({error}), so no member is "
    "listed"
)
SEVENZIP_NO_MEMORY_CAP = "the memory cap could not be applied; the 7z header was read without it"
# Why an OLE2 file's allocation table is not read (``_ole_refusal``, ``_OleReader``).
OLE_SECTOR_SIZE = (
    "the header states sectors of {size} bytes, smaller than the {header}-byte header itself, so "
    "no stream is listed"
)
OLE_TABLE_OVER_FILE = (
    "the header states {stated} allocation table sectors where a file of this size needs "
    "{needed}, so no stream is listed"
)
OLE_READ_OVER_FILE = (
    "the allocation table names the same sectors over and over: reading it took more than "
    "{bound} bytes from a file of {size}, so no stream is listed"
)
# How many characters the stream paths of one OLE2 answer may hold together: a
# path repeats the name of every storage above the stream, so a small directory
# can state far more of them than it has bytes. And what the answer says then.
OLE_PATH_CHARACTERS = 4 * 1024 * 1024
OLE_STREAMS_NOT_LISTED = (
    "{left} of the {total} streams are not listed: the paths of all of them are longer than the "
    "{cap} characters this answer lists; macros_present is read from every one of them"
)
# Why a relationship part was not read, as ``relationship_parts_unread`` says it.
RELATIONSHIP_PART_DOCUMENT_TYPE = (
    "it declares a document type, which a relationship part never needs"
)
RELATIONSHIP_PART_EXTERNAL_ENTITY = "it refers to an external entity"
RELATIONSHIP_PART_NOT_XML = "it is not well-formed XML ({error} at line {line})"
RELATIONSHIP_MEMBER_UNREAD = "the archive member could not be read ({error})"
RELATIONSHIP_PART_OVER_CAP = (
    "the archive member states {size} uncompressed bytes, more than the {left} bytes left of "
    "the platform's fixed sample upload cap of {cap} bytes, which the document's relationship "
    "parts share; it was not inflated, and no later relationship part was read"
)
RELATIONSHIP_PART_PAST_CAP = (
    "it inflated past the {left} bytes left of the platform's fixed sample upload cap of {cap} "
    "bytes, which the document's relationship parts share, more than the archive member "
    "states; reading stopped there, and no later relationship part was read"
)
RELATIONSHIP_PART_AFTER_CAP = (
    "an earlier relationship part reached the platform's fixed sample upload cap of {cap} "
    "bytes, which the document's relationship parts share; it was not read"
)


def _missing(module: str, tool: str) -> dict[str, Any]:
    return {"error": f"{module} is not installed", "tool": tool}


def _no_file(path: str, tool: str) -> dict[str, Any]:
    return {"error": f"no such file: {path}", "tool": tool}


# ---------------------------------------------------------------------------
# PE
# ---------------------------------------------------------------------------


def pe_info(
    path: str,
    sections: bool = True,
    imports: bool = True,
    exports: bool = True,
    resources: bool = True,
    overlay: bool = True,
    pdb: bool = True,
    packer_catalog: str = DEFAULT_PACKER_CATALOG,
) -> dict[str, Any]:
    """The PE header's structural facts, each part switchable off.

    The flags matter for a real sample: a PE with tens of thousands of imports
    produces a payload no context window wants, and an agent that only needs
    the section table should be able to ask for the section table.

    Imports are listed without interpretation: each row is ``dll``, ``function``
    (the name, or ``Ordinal_N``), ``ordinal``, ``hint`` and ``address``, and no
    capability label. See :func:`_import_rows`.
    """
    target = Path(path)
    if not target.is_file():
        return _no_file(path, "pe_info")
    blob = target.read_bytes()
    if blob[:2] != b"MZ":
        return {"error": "not a PE file (no MZ magic)", "tool": "pe_info"}
    try:
        import pefile  # type: ignore[import-not-found]
    except ImportError:
        return _missing("pefile", "pe_info")

    try:
        pe = pefile.PE(data=blob, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            ]
        )
    except Exception as exc:  # noqa: BLE001 — a malformed PE is an answer
        return {"error": f"PE parse failed: {type(exc).__name__}: {exc}", "tool": "pe_info"}

    from malspark.extractors.pe_extractor import (
        _overlay_offset,
        _pe_exports,
        _pe_pdb_path,
        _pe_resources,
        _pe_sections,
    )

    parsed_sections = _pe_sections(pe)
    out: dict[str, Any] = {
        "machine": int(getattr(pe.FILE_HEADER, "Machine", 0) or 0),
        "timestamp": int(getattr(pe.FILE_HEADER, "TimeDateStamp", 0) or 0),
        "subsystem": int(getattr(pe.OPTIONAL_HEADER, "Subsystem", 0) or 0),
        "entry_point": int(getattr(pe.OPTIONAL_HEADER, "AddressOfEntryPoint", 0) or 0),
        "is_dll": bool(getattr(pe, "is_dll", lambda: False)()),
        "size": len(blob),
    }
    if sections:
        out["sections"] = [
            {
                "name": s.name,
                "virtual_address": s.virtual_address,
                "virtual_size": s.virtual_size,
                "raw_size": s.raw_size,
                "entropy": round(float(s.entropy), 4),
                "raw_offset": s.raw_offset,
                "characteristics": s.characteristics,
            }
            for s in parsed_sections
        ]
    warnings = _pe_warnings(pe)
    out["warnings"] = warnings
    # A sample whose import directory is deliberately corrupt reads as a
    # binary that imports nothing, which is a very different claim. pefile
    # says so in its warnings and said it only there until now.
    out["import_table_damaged"] = _import_table_damaged(warnings)
    out["characteristics"] = _flag_names(
        pefile,
        "IMAGE_CHARACTERISTICS",
        "IMAGE_FILE_",
        getattr(pe.FILE_HEADER, "Characteristics", 0),
    )
    out["dll_characteristics"] = _flag_names(
        pefile,
        "DLL_CHARACTERISTICS",
        "IMAGE_DLLCHARACTERISTICS_",
        getattr(pe.OPTIONAL_HEADER, "DllCharacteristics", 0),
    )
    out["linker_version"] = (
        f"{int(getattr(pe.OPTIONAL_HEADER, 'MajorLinkerVersion', 0) or 0)}."
        f"{int(getattr(pe.OPTIONAL_HEADER, 'MinorLinkerVersion', 0) or 0)}"
    )
    out["rich_header_present"] = _has_rich_header(pe)
    if imports:
        out["imports"] = _import_rows(getattr(pe, "DIRECTORY_ENTRY_IMPORT", None))
        # A binary that resolves its interesting APIs through ``.didat`` looked
        # import-free here, which is the same false picture a damaged import
        # table gives.
        out["delay_imports"] = _import_rows(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None))
    if exports:
        out["exports"] = list(_pe_exports(pe))
        # The same symbols with their ordinal and address, and the name the
        # export directory gives the library. Several exports sharing one
        # address, or a DLL whose own name differs from the one it was
        # submitted under, are header facts a reader should see.
        out["export_rows"] = _pe_export_rows(pe)
        export_name = _pe_export_name(pe)
        if export_name:
            out["export_name"] = export_name
    if resources:
        out["resources"] = list(_pe_resources(pe))
        version_info = _pe_version_strings(pe)
        if version_info:
            out["version_info"] = version_info
    if pdb:
        out["pdb_path"] = _pe_pdb_path(pe)
    if overlay:
        start = _overlay_offset(parsed_sections)
        certificates = certificate_table(blob)
        out["overlay"] = _overlay(blob, start, certificates)
        if certificates is not None:
            out["certificate_table"] = {
                "offset": certificates[0],
                "size": certificates[1] - certificates[0],
            }
    out["packer_signatures"] = packer_section_matches(
        [s.name for s in parsed_sections], packer_catalog
    )
    return out


def _overlay(blob: bytes, start: int, certificates: tuple[int, int] | None) -> dict[str, Any]:
    """The bytes appended past the last section, the certificate table not among them.

    A signature is appended the same way a payload is. The table is stated
    beside the overlay (``certificate_table``), and the bytes before and after
    it are the overlay; the zero bytes that align the table are neither.
    """
    if not start or len(blob) <= start:
        return {"offset": start, "size": 0, "present": False}
    if certificates is None or certificates[1] <= start:
        return {"offset": start, "size": len(blob) - start, "present": True}
    table, after = max(start, certificates[0]), len(blob) - certificates[1]
    before = table - start
    if before < 8 and not any(blob[start:table]):
        before = 0
    size = before + after
    return {
        "offset": start if before or not size else certificates[1],
        "size": size,
        "present": size > 0,
    }


def _decoded(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00").strip()
    return str(value or "").strip()


def _pe_export_rows(pe: Any) -> list[dict[str, Any]]:
    """One row per exported symbol: its name, ordinal and RVA, as the directory states them."""
    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    rows: list[dict[str, Any]] = []
    for sym in getattr(export_dir, "symbols", None) or []:
        try:
            address = getattr(sym, "address", None)
            rows.append(
                {
                    "name": _decoded(getattr(sym, "name", None)),
                    "ordinal": getattr(sym, "ordinal", None),
                    "rva": f"0x{int(address):x}" if address is not None else None,
                }
            )
        except Exception:  # noqa: BLE001 — one unreadable symbol costs one row
            continue
    return rows


def _pe_export_name(pe: Any) -> str:
    """The library name the export directory records, or ``""``."""
    try:
        return _decoded(getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "name", None))
    except Exception:  # noqa: BLE001 — an unreadable name is no name
        return ""


# The version-resource strings that name the binary itself.
_VERSION_NAME_KEYS = ("InternalName", "OriginalFilename", "ProductName", "FileDescription")


def _pe_version_strings(pe: Any) -> dict[str, str]:
    """The naming strings of the version resource, as the resource states them."""
    found: dict[str, str] = {}
    try:
        for group in getattr(pe, "FileInfo", None) or []:
            for info in group if isinstance(group, list) else [group]:
                for table in getattr(info, "StringTable", None) or []:
                    for key, value in (getattr(table, "entries", None) or {}).items():
                        name = _decoded(key)
                        if name in _VERSION_NAME_KEYS and name not in found:
                            text = _decoded(value)
                            if text:
                                found[name] = text
    except Exception:  # noqa: BLE001 — a malformed resource names nothing
        return found
    return found


def _pe_warnings(pe: Any) -> list[str]:
    """Everything pefile complained about while parsing, as plain strings."""
    try:
        return [str(w) for w in (pe.get_warnings() or [])]
    except Exception:  # noqa: BLE001 — a warning list is never worth an error
        return []


# What pefile says when the import table cannot be walked, as opposed to when
# one entry in it could not be read. The difference is whether the parser
# stopped: each of these either fails the directory outright or breaks out of a
# walk, so what came back is a truncated import list presented as a complete
# one — the claim worth flagging.
_IMPORT_TABLE_DAMAGE = (
    # The directory's own RVA points nowhere.
    "error parsing the import directory at rva",
    # Six bad descriptors and pefile gives up on the rest of the directory.
    "too many errors parsing the import directory",
    # A descriptor whose ILT and IAT are both unreadable.
    "damaged import table",
    # Both of these break the thunk walk, truncating that library's imports.
    "error parsing the import table. entries go beyond bounds",
    "error parsing the import table. addressofdata overlaps",
)

# One thunk pefile could not read. The walk goes on and the rest of the table
# is fine, so a single occurrence is not a damaged table — a healthy binary
# produces one. Enough of them and nothing useful came back either way.
_IMPORT_ENTRY_DAMAGE = "error parsing the import table. invalid data at rva"
_REPEATED_ENTRY_DAMAGE = 3


def _import_table_damaged(warnings: list[str]) -> bool:
    """Whether pefile could not walk the import table, rather than one entry.

    Matching the bare word "import" called every per-symbol and delay-load
    complaint a damaged table; matching "directory" against "table" got the
    rule backwards, because pefile writes "Error parsing the import table" for
    a broken walk *and* for a single unreadable thunk. The sentences are
    therefore listed one by one, against what each of them does to the parse.
    """
    lowered = [w.lower() for w in warnings]
    if any(phrase in w for w in lowered for phrase in _IMPORT_TABLE_DAMAGE):
        return True
    return sum(_IMPORT_ENTRY_DAMAGE in w for w in lowered) >= _REPEATED_ENTRY_DAMAGE


def _flag_names(pefile: Any, table: str, prefix: str, value: Any) -> list[str]:
    """The names of the flags set in ``value``, from one of pefile's tables."""
    try:
        bits = int(value or 0)
        flags = pefile.retrieve_flags(getattr(pefile, table), prefix)
        return [name for name, bit in flags if bits & bit]
    except Exception:  # noqa: BLE001 — an unreadable header field names no flags
        return []


def _has_rich_header(pe: Any) -> bool:
    """Whether the sample carries a Rich header (a Microsoft toolchain left it)."""
    try:
        return bool(pe.parse_rich_header())
    except Exception:  # noqa: BLE001 — an absent or malformed Rich header is "no"
        return False


def _import_rows(entries: Any) -> list[dict[str, Any]]:
    """One row per imported symbol, as the import directory states it.

    The table's own facts and nothing else: which library, which name or
    ordinal, the hint and the thunk address. What an API is used for is a
    question for the knowledge server's ``api_capability`` tool, asked by the
    model when it decides the answer matters. A row that labelled ``BitBlt``
    "keylogging" was this tool doing the analysis, and an analyst read the
    label as a finding on a signed binary.
    """
    rows: list[dict[str, Any]] = []
    for entry in entries or []:
        try:
            dll = (entry.dll or b"").decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            dll = "(unknown)"
        for imp in getattr(entry, "imports", None) or []:
            name = getattr(imp, "name", None)
            function = name.decode("utf-8", errors="replace") if name else ""
            ordinal = getattr(imp, "ordinal", None)
            if not function:
                function = f"Ordinal_{ordinal if ordinal is not None else '?'}"
            rows.append(
                {
                    "dll": dll,
                    "function": function,
                    "ordinal": ordinal,
                    "hint": getattr(imp, "hint", None),
                    "address": getattr(imp, "address", None),
                }
            )
    return rows


def packer_section_matches(
    section_names: list[str], catalog_path: str = DEFAULT_PACKER_CATALOG
) -> list[dict[str, Any]]:
    """Catalog entries whose declared section names this binary actually has.

    Section names only — not the entry-point or string heuristics the report's
    packer hint also weighs, and no confidence number. A tool reporting
    ``{"name": "UPX", "sections": ["UPX0", "UPX1"]}`` states what is in the
    header; whether that means the sample is packed is the agent's call.
    """
    names = {str(n).lower() for n in section_names}
    if not names:
        return []
    try:
        catalog = resolve_data(catalog_path)
        if not catalog.is_file():
            return []
        doc = json.loads(catalog.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 — a missing catalog costs depth only
        logger.debug("packer catalog unavailable (%s)", exc)
        return []
    rows = doc.get("packers") if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        return []
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        hits = [s for s in (row.get("sections") or []) if isinstance(s, str) and s.lower() in names]
        if hits:
            out.append(
                {
                    "name": str(row.get("name") or ""),
                    "kind": str(row.get("kind") or "packer"),
                    "sections": sorted(hits),
                }
            )
    out.sort(key=lambda r: r["name"])
    return out


# ---------------------------------------------------------------------------
# ELF
# ---------------------------------------------------------------------------


def elf_info(path: str) -> dict[str, Any]:
    """Sections, imports, exports, and the segment and dynamic view.

    The interpreter path and the ``DT_NEEDED`` list are the two facts that most
    often decide what a Linux sample is: a static binary with no interpreter
    and a binary linked against ``libcurl`` are different animals, and neither
    shows up in a section table.

    Imports are listed without interpretation: each row is ``dll`` and
    ``function``, and no capability label, as in :func:`pe_info`. What a libc
    symbol is used for is the knowledge server's ``api_capability`` question,
    asked with ``platform="linux"`` so the answer comes from the catalogue's
    ELF vocabulary rather than its Win32 one.

    A file whose section headers do not lead to its dynamic table runs all the
    same: the table is then read through the program headers, which
    ``dynamic_read_from`` says, and what could not be read there is named in
    ``imports_unread``, never answered as an empty list alone.
    """
    target = Path(path)
    if not target.is_file():
        return _no_file(path, "elf_info")
    blob = target.read_bytes()
    if blob[:4] != b"\x7fELF":
        return {"error": "not an ELF file (no \\x7fELF magic)", "tool": "elf_info"}

    from malspark.extractors.pe_extractor import (
        _elf_sections,
        _parse_elf_exports,
        _parse_elf_imports,
    )

    sections, sections_stopped = _elf_sections(blob)
    out: dict[str, Any] = {
        "bitness": 64 if blob[4:5] == b"\x02" else 32,
        "endianness": "little" if blob[5:6] == b"\x01" else "big",
        "size": len(blob),
        "sections": [
            {
                "name": s.name,
                "virtual_address": s.virtual_address,
                "virtual_size": s.virtual_size,
                "raw_size": s.raw_size,
                "entropy": round(float(s.entropy), 4),
                "characteristics": s.characteristics,
            }
            for s in sections
        ],
        "imports": [{"dll": row.dll, "function": row.function} for row in _parse_elf_imports(blob)],
        "exports": list(_parse_elf_exports(blob)),
    }
    if sections_stopped:
        out["sections_stopped"] = sections_stopped
    out.update(_elf_dynamic_view(blob))
    return out


# Where the dynamic table was found when no section header led to it.
ELF_READ_FROM_SEGMENT = "the program headers: no section header leads to the dynamic table"


def _elf_segment_view(blob: bytes, segments: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """The dynamic view read through the program headers alone (``elf_dynamic``)."""
    from malspark.extractors.elf_dynamic import read_dynamic_table

    table = read_dynamic_table(blob)
    view: dict[str, Any] = {
        "segments": table.segments if segments is None else segments,
        "dynamic": [
            {"tag": tag, **({"value": value} if value else {})} for tag, value in table.tags
        ],
        "interp": table.interp,
        **({"interp_cut": table.interp_cut} if table.interp_cut else {}),
        "needed": table.needed,
    }
    if table.present:
        view["dynamic_read_from"] = ELF_READ_FROM_SEGMENT
    if table.unread:
        view["imports_unread"] = table.unread
    return view


def _elf_dynamic_view(blob: bytes) -> dict[str, Any]:
    """Program headers, the interpreter and the dynamic tags."""
    from malspark.extractors.elf_dynamic import interp_kept

    try:
        import io

        from elftools.elf.dynamic import DynamicSection  # type: ignore[import-not-found]
        from elftools.elf.elffile import ELFFile  # type: ignore[import-not-found]
    except ImportError:
        return _elf_segment_view(blob)
    try:
        elf = ELFFile(io.BytesIO(blob))
        segments = [
            {
                "type": str(seg.header.p_type),
                "vaddr": int(seg.header.p_vaddr),
                "filesz": int(seg.header.p_filesz),
                "memsz": int(seg.header.p_memsz),
                "flags": int(seg.header.p_flags),
            }
            for seg in elf.iter_segments()
        ]
        interp: str | None = None
        interp_cut = ""
        for seg in elf.iter_segments():
            if str(seg.header.p_type) != "PT_INTERP":
                continue
            read_interp = getattr(seg, "get_interp_name", None)
            if callable(read_interp):
                interp, interp_cut = interp_kept(str(read_interp()))
            break
        cut = {"interp_cut": interp_cut} if interp_cut else {}
        dynamic: list[dict[str, Any]] = []
        needed: list[str] = []
        for section in elf.iter_sections():
            if not isinstance(section, DynamicSection):
                continue
            for tag in section.iter_tags():
                entry: dict[str, Any] = {"tag": str(tag.entry.d_tag)}
                value = getattr(tag, "needed", None) or getattr(tag, "soname", None)
                if value:
                    entry["value"] = str(value)
                if str(tag.entry.d_tag) == "DT_NEEDED" and value:
                    needed.append(str(value))
                dynamic.append(entry)
        if not dynamic:
            # A static binary has no dynamic segment either, and stays as it is.
            return {**_elf_segment_view(blob, segments), "interp": interp, **cut}
        view: dict[str, Any] = {
            "segments": segments,
            "dynamic": dynamic,
            "interp": interp,
            **cut,
            "needed": needed,
        }
        if elf.get_section_by_name(".dynsym") is None:
            # The imports were looked for through the program headers instead.
            unread = _elf_segment_view(blob, segments).get("imports_unread")
            if unread:
                view["imports_unread"] = unread
        return view
    except Exception as exc:  # noqa: BLE001 — a malformed ELF still reports its sections
        logger.debug("elf_info: dynamic view not read by its sections (%s)", exc)
        return _elf_segment_view(blob)


# ---------------------------------------------------------------------------
# Mach-O
# ---------------------------------------------------------------------------


def macho_info(path: str) -> dict[str, Any]:
    """Headers, load commands, linked dylibs and whether entitlements are present.

    Needs ``macholib``; without it the tool answers that rather than guessing
    at a format whose fat headers, slices and load-command chain are exactly
    the part a hand-rolled parser gets wrong.
    """
    target = Path(path)
    if not target.is_file():
        return _no_file(path, "macho_info")
    blob = target.read_bytes()
    if blob[:4] not in MACHO_THIN_MAGICS and blob[:4] not in MACHO_FAT_MAGICS:
        return {"error": "not a Mach-O file", "tool": "macho_info"}
    try:
        from macholib.mach_o import LC_CODE_SIGNATURE  # type: ignore[import-not-found]
        from macholib.MachO import MachO  # type: ignore[import-not-found]
    except ImportError:
        return _missing("macholib", "macho_info")

    try:
        binary = MachO(str(target))
    except Exception as exc:  # noqa: BLE001
        return {"error": f"Mach-O parse failed: {type(exc).__name__}: {exc}", "tool": "macho_info"}

    slices: list[dict[str, Any]] = []
    for header in binary.headers:
        commands: list[str] = []
        dylibs: list[str] = []
        signed = False
        for load_command, _cmd, data in header.commands:
            describe = getattr(load_command, "get_cmd_name", None)
            name = str(describe()) if callable(describe) else str(load_command.cmd)
            commands.append(name)
            if int(load_command.cmd) == int(LC_CODE_SIGNATURE):
                signed = True
            if isinstance(data, bytes) and name.startswith("LC_LOAD"):
                text = data.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                if text:
                    dylibs.append(text)
        slices.append(
            {
                "cputype": int(header.header.cputype),
                "cpusubtype": int(header.header.cpusubtype),
                "filetype": int(header.header.filetype),
                "load_commands": commands,
                "dylibs": sorted(set(dylibs)),
                "code_signature": signed,
            }
        )
    return {
        "fat": blob[:4] in MACHO_FAT_MAGICS,
        "slices": slices,
        "entitlements_present": b"<key>com.apple." in blob or b"entitlements" in blob.lower(),
        "size": len(blob),
    }


# ---------------------------------------------------------------------------
# APK
# ---------------------------------------------------------------------------


def _degraded(
    facts: dict[str, Any],
    why: str,
    *,
    still: str = "the zip-level facts",
    remediation: str | None = None,
) -> dict[str, Any]:
    """Facts a tool did produce, with what it could not add said beside them.

    Not an ``error``. A degraded answer used to carry one, and every consumer
    reads ``error`` as "this call produced nothing": the ledger recorded the
    call as failed and the pack printed none of the facts in the same dict.
    An Android run therefore had no container channel at all, although the
    archive had been read and the dex files counted. What is missing is a
    ``degraded`` note and, when there is one, a remediation.

    The remedy is the caller's to name, because it is about the reason: a
    library that is not installed can be installed, and a file the installed
    library refused to parse cannot be fixed by installing it again.
    """
    facts["degraded"] = f"{why}; answered {still}"
    if remediation:
        facts["remediation"] = remediation
    return facts


def _missing_library_remedy() -> str:
    from malspark.tools.errors import MISSING_DEPENDENCY, REMEDIATIONS

    return REMEDIATIONS[MISSING_DEPENDENCY]


def apk_info(
    path: str,
    manifest: bool = True,
    permissions: bool = True,
    certs: bool = True,
    components: bool = True,
    native_libs: bool = True,
    dex_strings: bool = False,
    limit: int = 500,
) -> dict[str, Any]:
    """The manifest's declared surface, or the zip-level facts without androguard.

    androguard is what decodes the binary AndroidManifest, so permissions,
    components and the certificate subjects need it. Without it the archive is
    still a zip and the zip still says how many dex files there are, which ABIs
    the native libraries target and which certificate files are present — so
    the tool degrades to those facts and says which ones it could not add.

    With androguard installed, every call into it is contained: a manifest it
    could not parse, or any one of its readers raising, costs only the facts
    that reader gives. Each is then said as ``no: <reason>``, with the
    exception's type and never its message, and the zip-level facts stand.
    """
    target = Path(path)
    if not target.is_file():
        return _no_file(path, "apk_info")
    if not zipfile.is_zipfile(target):
        with target.open("rb") as fh:
            cut = fh.read(4) in _ZIP_MAGICS
        return {"error": NO_ZIP if cut else "not a zip-based APK", "tool": "apk_info"}
    limit = max(0, int(limit))

    out: dict[str, Any] = _apk_zip_facts(target, limit, native_libs=native_libs, certs=certs)
    try:
        from androguard.core.apk import APK  # type: ignore[import-not-found]
    except ImportError:
        return _degraded(out, "androguard is not installed", remediation=_missing_library_remedy())

    wanted = _apk_facts_wanted(
        manifest=manifest,
        permissions=permissions,
        components=components,
        certs=certs,
        dex_strings=dex_strings,
    )
    try:
        apk = APK(str(target))
    except Exception as exc:  # noqa: BLE001
        # The library is installed and refused the file, so installing it
        # again is not the remedy and saying so would send the operator after
        # the wrong thing. The exception's type only: its message can quote
        # the sample's own bytes.
        kind = type(exc).__name__
        for key in wanted:
            out[key] = f"{APK_UNOPENED} ({kind})"
        return _degraded(out, f"androguard parse failed: {kind}")

    # androguard reads the manifest once, in its constructor, and on a
    # manifest it could not parse it neither raises there nor says so to its
    # getters: the lists come back empty, which would read as an APK that
    # declares nothing, and a getter can raise later (``KeyError: 'Name'``
    # from the version name). Its own validity flag is the fact, read first.
    unread = _manifest_unread(apk, present=bool(out.get("manifest_present")))

    def _manifest_fact(read: Any, name: str | None = None) -> Any:
        if unread is not None:
            return unread
        try:
            value = read()
            return value if name is None else _within_limit(out, name, value, limit)
        except Exception as exc:  # noqa: BLE001 — one getter costs its own fact
            return f"{MANIFEST_UNPARSED} ({type(exc).__name__})"

    if manifest:
        out["package"] = _manifest_fact(apk.get_package)
        out["version_name"] = _manifest_fact(apk.get_androidversion_name)
        out["version_code"] = _manifest_fact(apk.get_androidversion_code)
        out["min_sdk"] = _manifest_fact(apk.get_min_sdk_version)
        out["target_sdk"] = _manifest_fact(apk.get_target_sdk_version)
    if permissions:
        out["permissions"] = _manifest_fact(apk.get_permissions, "permissions")
    if components:
        for name in _APK_COMPONENTS:
            out[name] = _manifest_fact(getattr(apk, f"get_{name}"), name)
    if certs:
        out["signing_schemes"] = {
            scheme: _androguard_fact(
                lambda scheme=scheme: bool(getattr(apk, f"is_signed_{scheme}")()),
                SIGNING_BLOCK_UNREAD,
            )
            for scheme in ("v1", "v2", "v3")
        }
        out["certificates"] = _androguard_fact(
            lambda: _apk_certificates(out, apk, limit), CERTIFICATES_UNREAD
        )
    if dex_strings:
        out["dex_strings"] = _androguard_fact(lambda: _apk_dex_strings(out, apk, limit), DEX_UNREAD)

    unsaid = [key for key in wanted if is_apk_unread(out.get(key))]
    # A list's own strings are the sample's, so a list is never read for
    # ``no:``; the dex files the reader refused are listed under their own key.
    if out.get("dex_strings_unread"):
        unsaid.append("dex_strings_unread")
    if unsaid:
        manifest_asked = manifest or permissions or components
        return _degraded(
            out,
            apk_unread_note(unsaid, unread if manifest_asked else None),
            still=APK_STILL_ANSWERED,
        )
    return out


# What ``apk_info`` says in place of an androguard fact it could not produce.
# The exception's type follows in brackets where there was one; its message
# never does, since it can quote the sample.
APK_UNOPENED = "no: androguard could not open the APK"
MANIFEST_UNPARSED = "no: the manifest could not be parsed"
MANIFEST_ABSENT = "no: the archive holds no AndroidManifest.xml"
SIGNING_BLOCK_UNREAD = "no: the signing block could not be read"
CERTIFICATES_UNREAD = "no: the certificates could not be read"
DEX_UNREAD = "no: the dex files could not be read"
DEX_READER_MISSING = "no: androguard's dex reader could not be loaded"
DEX_FILE_UNREAD = "no: dex file {number} of the APK could not be read"
APK_STILL_ANSWERED = "the zip-level facts and every fact not marked no:"
_APK_UNREAD_REASONS = (
    APK_UNOPENED,
    MANIFEST_UNPARSED,
    MANIFEST_ABSENT,
    SIGNING_BLOCK_UNREAD,
    CERTIFICATES_UNREAD,
    DEX_UNREAD,
    DEX_READER_MISSING,
)

_APK_COMPONENTS = ("activities", "services", "receivers", "providers")


def apk_unread_note(unsaid: list[str], manifest_unread: str | None) -> str:
    """The degraded note of an ``apk_info`` answer: which facts androguard did not read, and why."""
    note = f"androguard could not read {', '.join(unsaid)}"
    if manifest_unread is not None:
        note = f"{manifest_unread.removeprefix('no: ')}, so {note}"
    return note


def _apk_facts_wanted(
    *, manifest: bool, permissions: bool, components: bool, certs: bool, dex_strings: bool
) -> list[str]:
    """The keys of the androguard facts one call of ``apk_info`` asks for."""
    keys: list[str] = []
    if manifest:
        keys += ["package", "version_name", "version_code", "min_sdk", "target_sdk"]
    if permissions:
        keys.append("permissions")
    if components:
        keys += list(_APK_COMPONENTS)
    if certs:
        keys += ["signing_schemes", "certificates"]
    if dex_strings:
        keys.append("dex_strings")
    return keys


def is_apk_unread(value: Any) -> bool:
    """Whether an ``apk_info`` fact, or any part of one, is one of this tool's ``no: <reason>``.

    Matched exactly against the tool's own reasons, each alone or with the
    exception's type in brackets after it (``… (BadZipFile)``), never by a
    prefix: a value read from the manifest is the sample's text and may begin
    with a reason's words.
    """
    if isinstance(value, dict):
        return any(is_apk_unread(part) for part in value.values())
    return isinstance(value, str) and _APK_UNREAD_RE.fullmatch(value) is not None


# A refusal reason as the tool writes it: alone, or with an exception's type.
_APK_UNREAD_RE = re.compile(
    "(?:" + "|".join(re.escape(reason) for reason in _APK_UNREAD_REASONS) + r")"
    r"(?: \([A-Za-z_][\w.]*\))?"
)


def _manifest_unread(apk: Any, *, present: bool) -> str | None:
    """Why the manifest's facts cannot be read, or ``None`` when androguard parsed it."""
    if not present:
        return MANIFEST_ABSENT
    try:
        parsed = bool(apk.is_valid_APK())
    except Exception as exc:  # noqa: BLE001
        return f"{MANIFEST_UNPARSED} ({type(exc).__name__})"
    return None if parsed else MANIFEST_UNPARSED


def _androguard_fact(read: Any, unread: str) -> Any:
    """``read()``, or ``unread`` with the exception's type when androguard raised."""
    try:
        return read()
    except Exception as exc:  # noqa: BLE001 — one reader costs its own fact
        return f"{unread} ({type(exc).__name__})"


def _apk_certificates(out: dict[str, Any], apk: Any, limit: int) -> list[dict[str, str]]:
    """The signing certificates' subjects, issuers and digests, the first ``limit`` of them."""
    every_cert = [
        {"subject": str(cert.subject), "issuer": str(cert.issuer), "sha256": cert.sha256.hex()}
        for cert in apk.get_certificates()
    ]
    if len(every_cert) > limit:
        out.setdefault("totals", {})["certificates"] = len(every_cert)
    return every_cert[:limit]


def _within_limit(out: dict[str, Any], name: str, values: Any, limit: int) -> list[Any]:
    """The first ``limit`` of ``values``, sorted; the full count under ``totals`` when cut.

    ``limit`` is the caller's own argument, and a list it cut says so: the
    answer's ``totals`` holds how many there were, so a model reads a page as
    a page and can ask again with a larger ``limit``.
    """
    ordered = sorted(values or [])
    if len(ordered) > limit:
        out.setdefault("totals", {})[name] = len(ordered)
    return ordered[:limit]


def _apk_zip_facts(target: Path, limit: int, *, native_libs: bool, certs: bool) -> dict[str, Any]:
    """What the archive alone says: dex count, ABIs, cert files, manifest presence."""
    out: dict[str, Any] = {"dex_files": [], "native_libs": [], "cert_files": []}
    try:
        with zipfile.ZipFile(target) as archive:
            names = archive.namelist()
    except Exception as exc:  # noqa: BLE001
        return {"error": f"zip read failed: {type(exc).__name__}: {exc}", "tool": "apk_info"}
    abis: set[str] = set()
    for name in names:
        lowered = name.lower()
        if lowered.endswith(".dex"):
            out["dex_files"].append(name)
        if lowered.startswith("lib/") and lowered.endswith(".so"):
            parts = name.split("/")
            if len(parts) >= 3:
                abis.add(parts[1])
            if native_libs:
                out["native_libs"].append(name)
        if certs and lowered.startswith("meta-inf/") and lowered.endswith((".rsa", ".dsa", ".ec")):
            out["cert_files"].append(name)
    out["manifest_present"] = "AndroidManifest.xml" in names
    out["dex_count"] = len(out["dex_files"])
    out["abis"] = sorted(abis)
    out["entry_count"] = len(names)
    out["dex_files"] = _within_limit(out, "dex_files", out["dex_files"], limit)
    out["native_libs"] = _within_limit(out, "native_libs", out["native_libs"], limit)
    out["cert_files"] = sorted(out["cert_files"])
    return out


def _apk_dex_strings(out: dict[str, Any], apk: Any, limit: int) -> list[str] | str:
    """Distinct dex string-table entries, bounded by ``limit``.

    ``DEX_READER_MISSING`` when there is a dex file and androguard's reader of
    it will not load: an empty list would say the dex files hold no strings. A
    dex file the reader refuses is said under ``dex_strings_unread``, by its
    place in the APK and the exception's type, and the other files' strings
    stand: a list that left it out silently would read as every file's.
    """
    found: list[str] = []
    seen: set[str] = set()
    for number, raw in enumerate(apk.get_all_dex(), start=1):
        try:
            from androguard.core.dex import DEX  # type: ignore[import-not-found]
        except ImportError:
            return DEX_READER_MISSING
        try:
            for value in DEX(raw).get_strings():
                text = value if isinstance(value, str) else str(value)
                if text and text not in seen:
                    seen.add(text)
                    found.append(text)
                if len(found) >= limit:
                    return found
        except Exception as exc:  # noqa: BLE001 — a malformed dex costs its own strings only
            out.setdefault("dex_strings_unread", []).append(
                f"{DEX_FILE_UNREAD.format(number=number)} ({type(exc).__name__})"
            )
    return found


# ---------------------------------------------------------------------------
# Carving
# ---------------------------------------------------------------------------


# How a carved payload's display label becomes the name of the file it is
# written under. Named once, here, because two readers depend on it: this
# writer, and the sidecar's ``carved_path``, which has to find the file again
# from the ``name`` a model read off the answer. A model that passes the label
# back instead of the path is not wrong about which payload it means.
def carved_name_prefix(label: str) -> str:
    """The part of a carved file's name that its display label decides."""
    return f"{str(label).replace('+', '_').replace(':', '_')}_"


def carved_file_name(label: str, digest: str) -> str:
    """The file name one carved payload is written under."""
    return f"{carved_name_prefix(label)}{digest[:12]}"


def _write_carved(child: Path, blob: bytes) -> str | None:
    """Write one carved payload, or say why it was not written.

    ``O_CREAT|O_EXCL|O_NOFOLLOW`` at 0o600, the same discipline the upload path
    uses and for the same reason: the plain write followed a symlink planted at
    the destination, and the two-step create-then-chmod leaves the file
    readable at the process umask for as long as the write takes.

    Exclusive means a second run of the same sample finds its own payload
    already there. That is the common case and not a failure: the name carries
    the digest of the bytes, so a regular file of the same size holding the
    same content is the payload this call would have written, and it is reused.
    Anything else at that name — a link, a directory, a file whose bytes differ
    — is refused, because this call did not put it there.

    Windows has no ``O_NOFOLLOW``; ``O_CREAT|O_EXCL`` alone already refuses a
    name that exists, a link among them. It has ``O_BINARY``, without which a
    write there turns every newline byte into two.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(child, flags | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        try:
            info = child.lstat()
            if stat.S_ISREG(info.st_mode) and info.st_size == len(blob):
                if child.read_bytes() == blob:
                    return None
        except OSError as exc:
            return f"cannot read what is already at {child.name}: {type(exc).__name__}"
        return f"{child.name} is already taken by something this run did not write"
    except OSError as exc:
        return f"cannot write {child.name}: {type(exc).__name__}"
    # ``os.write`` may write fewer bytes than it is given; the rest is written
    # until none is left. A payload that cannot be written whole is removed,
    # so a later run never reads a part of it as the payload.
    view = memoryview(blob)
    try:
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError(f"wrote nothing with {len(view)} bytes left")
            view = view[written:]
    except OSError as exc:
        os.close(fd)
        child.unlink(missing_ok=True)
        return f"cannot write {child.name}: {type(exc).__name__}"
    os.close(fd)
    return None


def _carve_into(path: str, destination: str | Path) -> dict[str, Any]:
    """Write each embedded payload found in the file under ``destination``.

    A packed dropper's real payload is invisible to every rule in the corpus
    until it is carved out — the rules only ever see the outer shell, which by
    construction matches nothing. The carved children are written with 0o600
    and the directory with 0o700, so a staging directory shared with a tool
    server does not widen who can read the sample.

    Private: the destination is the caller's to decide, and the one caller
    that faces a model, the analysis sidecar's ``carve_payloads``, decides it
    from the sample's hash under its own staging directory. A live run passed
    a model-chosen directory through here and live malware was written to the
    sidecar's cwd; nothing a model writes reaches this argument any more.

    One payload that cannot be written is that payload's error and not the
    call's: the others are still carved, and the entry says what happened to
    the one that was not.
    """
    target = Path(path)
    if not target.is_file():
        return _no_file(path, "carve_payloads")
    where = Path(destination)
    try:
        where.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        return {"error": f"cannot create {where}: {exc}", "tool": "carve_payloads"}

    from malspark.extractors.pe_extractor import carve_payloads as _carve

    payloads: list[dict[str, Any]] = []
    for label, blob in _carve(target.read_bytes()):
        digest = hashlib.sha256(blob).hexdigest()
        child = where / carved_file_name(label, digest)
        written = _write_carved(child, blob)
        offset = 0
        if "+0x" in label:
            try:
                offset = int(label.split("+0x", 1)[1], 16)
            except ValueError:
                offset = 0
        if written is not None:
            # The name is taken; the payload is reported with the reason
            # rather than silently missing from the list.
            payloads.append({"name": label, "offset": offset, "sha256": digest, "error": written})
            continue
        payloads.append(
            {
                "name": label,
                "offset": offset,
                "sha256": digest,
                "size": len(blob),
                "path": str(child),
                # The same value under the name of the argument that reads it,
                # so a caller copying the field whose name matches the argument
                # is right by construction. A live model passed ``name`` back,
                # and passed ``path`` back wrapped in the quotes it had read it
                # between.
                "carved_path": str(child),
            }
        )
    return {"payloads": payloads, "count": len(payloads)}


# ---------------------------------------------------------------------------
# Archives
# ---------------------------------------------------------------------------


def archive_list(path: str, limit: int = 500) -> dict[str, Any]:
    """Members of a zip, 7z, tar, gzip, bzip2 or xz archive, without extracting anything.

    Listing is not extraction: nothing is written and no member is decompressed,
    so a zip bomb costs a directory read. A compressed tar is the exception the
    format makes: its headers stand between the members' data in one
    compressed stream, so reaching each header inflates the members before it,
    and that read stops at a stated bound (``_tar_members``). ``compressed``
    and ``crc`` are absent for the formats whose directory does not carry them.
    A file that begins as one of them and holds no archive (a piece cut out at
    those bytes) is answered so, never listed.
    """
    target = Path(path)
    if not target.is_file():
        return _no_file(path, "archive_list")
    limit = max(0, int(limit))

    if zipfile.is_zipfile(target):
        return _zip_members(target, limit)
    # ``tarfile.is_tarfile`` would read the first member through an unbounded
    # stream (a long name or a pax header of any size), so the listing itself
    # is the test: ``None`` when no way of opening the file reads a tar header.
    listed = _tar_members(target, limit)
    if listed is not None:
        return listed
    with target.open("rb") as fh:
        head = fh.read(6)
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return _sevenzip_members(target, limit)
    if packed := _packed_format(head):
        if broken := _stream_unread(target, packed):
            return {"error": NO_ARCHIVE.format(format=packed, why=broken), "tool": "archive_list"}
        return _gzip_member(target) if packed == "gzip" else _packed_member(target, packed)
    if head[:4] in _ZIP_MAGICS:
        return {"error": NO_ZIP, "tool": "archive_list"}
    return {"error": "unsupported archive format", "tool": "archive_list"}


# What the answer says of a file that begins as an archive does and holds none.
NO_ARCHIVE = (
    "{format} read failed: the first bytes are those of a {format} archive and no {format} "
    "archive follows them ({why})"
)
# A local file header, a central directory record, an empty archive's end record
# and a spanned archive's marker: what a zip, or a piece cut out of one, begins with.
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06", b"PK\x07\x08")
# A zip is read from the directory at its end, so what a file without one is cannot be said.
NO_ZIP = (
    "zip read failed: the first bytes are those of a zip archive and no directory of one stands "
    "at the end (no end of central directory record): the archive is cut short, other data "
    "follows it, or there is none"
)


def _packed_format(head: bytes) -> str:
    """The format of one compressed file ``head`` begins, or ``""``."""
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:3] == b"BZh" and b"1" <= head[3:4] <= b"9":
        return "bzip2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    return ""


def _stream_unread(target: Path, packed: str) -> str:
    """Why the bytes after a compressed file's magic are no stream of it, or ``""``.

    The first byte is decompressed and no more. A stream that ends before it
    gives one is a stream cut short, and one whose dictionary is larger than
    the reader may hold is a stream all the same: both are listed.
    """
    try:
        if packed == "gzip":
            return _gzip_unread(target)
        opened, _errors = _tar_openers()[1 if packed == "bzip2" else 2]
        with contextlib.closing(opened(target)) as stream:
            stream.read(1)
    except EOFError:
        return ""
    except lzma.LZMAError as exc:
        return "" if "memory" in str(exc).lower() else f"{type(exc).__name__}: {exc}"
    except OSError as exc:
        return f"{type(exc).__name__}: {exc}"
    return ""


def _gzip_unread(target: Path) -> str:
    """:func:`_stream_unread` for a gzip stream, whose header may hold a name of any length.

    Read block by block: the library's file reader takes a name byte by byte.
    """
    stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
    with target.open("rb") as fh:
        while block := fh.read(_GZIP_NAME_BLOCK):
            try:
                if stream.decompress(block, 1) or stream.eof:
                    return ""
            except zlib.error as exc:
                # A wrong checksum of the header is damage to a gzip file.
                return "" if "crc" in str(exc) else f"{type(exc).__name__}: {exc}"
    return ""


def _packed_member(target: Path, packed: str) -> dict[str, Any]:
    """The one member of a bzip2 or xz file, which states no name: the file's own less its end."""
    return {
        "format": packed,
        "members": [{"name": target.stem, "compressed": target.stat().st_size}],
        "total": 1,
        "truncated": False,
    }


# What reading a zip's directory or a member raises when the file is damaged:
# a truncated or rewritten central directory, a member header that does not
# match it, a stream that ends early.
_ZIP_READ_ERRORS: tuple[type[BaseException], ...] = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    OSError,
    EOFError,
    ValueError,
    NotImplementedError,
)


def _zip_members(target: Path, limit: int) -> dict[str, Any]:
    try:
        with zipfile.ZipFile(target) as archive:
            infos = archive.infolist()
    except _ZIP_READ_ERRORS as exc:
        # A central directory that does not read is the answer's to state.
        return {"error": f"zip read failed: {type(exc).__name__}: {exc}", "tool": "archive_list"}
    members = [
        {
            "name": info.filename,
            "size": int(info.file_size),
            "compressed": int(info.compress_size),
            "crc": f"{info.CRC:08x}",
            "is_dir": info.is_dir(),
        }
        for info in infos[:limit]
    ]
    return {
        "format": "zip",
        "members": members,
        "total": len(infos),
        "truncated": len(infos) > limit,
    }


class _ArchiveStreamCapReached(Exception):
    """The tar stream read past its bound (``_tar_members``)."""


class _BoundedStream(io.RawIOBase):
    """A decompressed tar stream that counts the bytes read from it and stops past a bound.

    Every byte the tar reader takes passes through ``read``, a member's
    header, a GNU long name or a pax header as much as a member's data, so
    no header of any size reads past the bound.
    """

    def __init__(self, inner: Any, bound: int) -> None:
        super().__init__()
        self.inner = inner
        self.bound = bound
        self.count = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int | None = -1) -> bytes:
        if self.count > self.bound:
            raise _ArchiveStreamCapReached
        wanted = -1 if size is None or size < 0 else size
        # Never more than one byte past the bound, so the overrun is seen
        # without inflating what lies beyond it.
        room = self.bound + 1 - self.count
        data: bytes = self.inner.read(room if wanted < 0 else min(wanted, room))
        self.count += len(data)
        if self.count > self.bound:
            raise _ArchiveStreamCapReached
        return data


# The most memory the xz and lzma decoder may take for one stream. A stream's
# own header names its dictionary size, up to 4 GiB in the legacy .lzma form,
# and the decoder allocates it before it reads a byte: a sample of a few bytes
# could otherwise make the reader ask for 4 GiB. The strongest xz preset needs
# 64 MiB of dictionary, so a real archive fits; a header asking for more is a
# decoding error, and the file is tried as the next format.
LZMA_MEMORY_LIMIT = 256 * 1024 * 1024


class _FileOwningReader(io.BufferedReader):
    """A buffered decoder that also closes the file it decodes from."""

    def __init__(self, reader: io.RawIOBase, source: Any) -> None:
        super().__init__(reader)
        self._source = source

    def close(self) -> None:
        try:
            super().close()
        finally:
            self._source.close()


def _xz_reader(path: Path) -> io.BufferedReader:
    """An xz or lzma stream of the file, decoded with at most ``LZMA_MEMORY_LIMIT`` of memory.

    ``lzma.LZMAFile`` takes no memory limit when it reads, so the stream is
    built the way it builds its own, with the limit given to the decoder.
    """
    import _compression

    source = open(path, "rb")  # noqa: SIM115 - closed with the reader
    reader = _compression.DecompressReader(
        source,
        lzma.LZMADecompressor,
        trailing_error=lzma.LZMAError,
        format=lzma.FORMAT_AUTO,
        memlimit=LZMA_MEMORY_LIMIT,
    )
    return _FileOwningReader(reader, source)


def _tar_openers() -> list[tuple[Any, tuple[type[BaseException], ...]]]:
    """How ``tarfile.open`` in its default mode tries a file, in its order, and what moves it on.

    Every compression first (gzip, bzip2, xz) and the plain tar last, as
    ``tarfile.open`` sorts its methods: a file that reads both as a gzip
    stream and as a plain tar is listed as the gzip stream's tar. With each
    opener, the errors on its first header that make ``tarfile.open`` try
    the next (its ``gzopen``, ``bz2open``, ``xzopen`` and ``taropen``); any
    other error is raised, as it is there.
    """
    import bz2
    import gzip
    import lzma

    tar_errors = (tarfile.ReadError, tarfile.CompressionError)
    return [
        (lambda path: gzip.GzipFile(path, "rb"), (*tar_errors, OSError, EOFError, zlib.error)),
        (lambda path: bz2.BZ2File(path, "rb"), (*tar_errors, OSError, EOFError)),
        (_xz_reader, (*tar_errors, lzma.LZMAError, EOFError)),
        (lambda path: open(path, "rb"), tar_errors),  # noqa: SIM115 - closed by the caller
    ]


# What reading on in a tar stream raises when the stream breaks: a truncated
# or damaged compressed stream, a header that does not read.
_TAR_STREAM_ERRORS: tuple[type[BaseException], ...] = (
    tarfile.TarError,
    EOFError,
    OSError,
    zlib.error,
    lzma.LZMAError,
    # The tar reader calls itself once per long-name or pax header in a row.
    RecursionError,
)


def _tar_members(target: Path, limit: int) -> dict[str, Any] | None:
    """The members of a tar stream, plain or compressed, read header after header.

    A member's header stands after the previous member's data, so a
    compressed tar is inflated through every member before it to reach the
    next header: a few kilobytes of bzip2 can stand for a gigabyte of zeros
    in front of it. The file is opened the way ``tarfile.open`` tries it
    (gzip, bzip2 and xz, then plain), the decompressed stream is read through
    a counter (``_BoundedStream``) by the tar reader in streaming mode, and
    the read stops before it passes the larger of the file's own size, which
    a plain tar never passes, and ``ARCHIVE_STREAM_CAP``, whatever part of
    the tar the bytes are; the answer then says so under ``listing_stopped``
    and ``total`` counts the members read whole. ``None`` when no way of
    opening the file reads a tar header, where ``tarfile.is_tarfile`` says no.
    """

    bound = max(ARCHIVE_STREAM_CAP, target.stat().st_size)
    members: list[dict[str, Any]] = []
    total = 0
    stopped = ""
    for opener, next_opener in _tar_openers():
        inner = opener(target)
        try:
            stream = _BoundedStream(inner, bound)
            try:
                # A block at a time, as the default mode reads a header: a
                # stream that ends inside the first record still opens.
                archive = tarfile.open(fileobj=stream, mode="r|", bufsize=tarfile.BLOCKSIZE)
            except next_opener:
                continue
            except RecursionError as exc:
                # Long-name headers from the first on: a tar all the same, cut there.
                error = f"{type(exc).__name__}: {exc}"
                stopped = TAR_LISTING_BROKEN.format(members=total, error=error)
            else:
                try:
                    while True:
                        info = archive.next()
                        if info is None:
                            break
                        total += 1
                        if len(members) < limit:
                            members.append(
                                {"name": info.name, "size": int(info.size), "is_dir": info.isdir()}
                            )
                except _TAR_STREAM_ERRORS as exc:
                    # A stream that breaks after its first header is a listing
                    # cut there, said so, not an exception out of the tool.
                    error = f"{type(exc).__name__}: {exc}"
                    stopped = TAR_LISTING_BROKEN.format(members=total, error=error)
                finally:
                    archive.close()
        except _ArchiveStreamCapReached:
            stopped = TAR_LISTING_STOPPED.format(members=total, bound=bound)
        finally:
            inner.close()
        answer: dict[str, Any] = {
            "format": "tar",
            "members": members,
            "total": total,
            "truncated": total > limit or bool(stopped),
        }
        if stopped:
            answer["listing_stopped"] = stopped
        return answer
    return None


def _sevenzip_members(target: Path, limit: int) -> dict[str, Any]:
    """The members a 7z archive's header lists, read in a child of its own (``sevenzip_child``).

    The header declares how much py7zr allocates to read it, so the reading
    is given a header size, an address space and a time, each stated when it
    is what stopped the listing.
    """
    try:
        import py7zr  # type: ignore[import-not-found]  # noqa: F401 - the child's library
    except ImportError:
        return _missing("py7zr", "archive_list")
    answer = _sevenzip_answer(target, limit)
    if answer.get("missing"):
        return _missing("py7zr", "archive_list")
    # Absent where the child gave no answer: whether it had its cap is not known.
    uncapped = {"memory_cap": SEVENZIP_NO_MEMORY_CAP} if answer.get("capped") is False else {}
    if refused := answer.get("refused"):
        return {"error": f"7z read refused: {refused}", "tool": "archive_list", **uncapped}
    if failed := answer.get("error"):
        return {"error": f"7z read failed: {failed}", "tool": "archive_list", **uncapped}
    return {
        "format": "7z",
        "members": answer["members"],
        "total": answer["total"],
        "truncated": answer["total"] > limit,
        **uncapped,
    }


def _sevenzip_answer(target: Path, limit: int) -> dict[str, Any]:
    """What ``sevenzip_child`` answers for one archive, or why it gave no answer."""
    from malspark.agents.subprocess_env import child_env
    from malspark.tools import children

    command = [
        sys.executable,
        "-I",
        str(Path(sevenzip_child.__file__)),
        str(target.resolve()),
        *(str(n) for n in (limit, SEVENZIP_HEADER_CAP, SEVENZIP_MEMORY_BYTES, SEVENZIP_SECONDS)),
        str(os.getpid()),
    ]
    try:
        process = subprocess.Popen(  # noqa: S603 - our interpreter and entry, a resolved path
            command,
            env=child_env(server="7z"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:  # no memory or no process left on this host
        return {"error": SEVENZIP_NOT_STARTED.format(error=f"{type(exc).__name__}: {exc}")}
    # Only while it runs: a reaped child's pid can be another process's.
    children.register(
        lambda: children.kill_process_group(process.pid) if process.returncode is None else None
    )
    try:
        written, _ = process.communicate(timeout=SEVENZIP_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        return {"refused": SEVENZIP_OVER_TIME.format(seconds=SEVENZIP_SECONDS)}
    try:
        answer = json.loads(written)
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        return {"error": SEVENZIP_NO_ANSWER.format(ended=process.returncode)}
    return answer


def _gzip_member(target: Path) -> dict[str, Any]:
    """A gzip stream carries one member and, usually, its original name.

    The header is read as RFC 1952 lays it out: an extra field (``FEXTRA``),
    its two-byte length first, stands before the name (``FNAME``) and is
    skipped. The name ends at its zero byte, found a block at a time; a
    header that ends before its extra field or its name does is said under
    ``name_unread``, and the member is then listed with no name rather than
    with bytes that are not one.
    """
    name = ""
    unread = ""
    with target.open("rb") as fh:
        header = fh.read(10)
        flags = header[3] if len(header) == 10 else 0
        if len(header) < 10:
            unread = "the gzip header ends before its tenth byte"
        elif flags & _GZIP_FEXTRA:
            size = fh.read(2)
            if len(size) < 2:
                unread = "the gzip header ends inside its extra field's length"
            else:
                extra = int.from_bytes(size, "little")
                fh.seek(extra, os.SEEK_CUR)
                if fh.tell() > target.stat().st_size:
                    unread = "the gzip header ends inside its extra field"
        if not unread and flags & _GZIP_FNAME:
            start = fh.tell()
            # The name stands in the member's own bytes, and the member also
            # holds its compressed data and its eight-byte trailer after it,
            # so the zero byte is searched for no further than that leaves room
            # for. A file with no zero byte there is read once, never held.
            room = target.stat().st_size - start - _GZIP_AFTER_NAME
            length = _zero_offset(fh, room)
            if length is None:
                unread = GZIP_NAME_UNENDED.format(room=max(room, 0))
            else:
                fh.seek(start)
                name = fh.read(length).decode("utf-8", errors="replace")
    member: dict[str, Any] = {"name": name or ("" if unread else target.stem)}
    member["compressed"] = target.stat().st_size
    answer: dict[str, Any] = {
        "format": "gzip",
        "members": [member],
        "total": 1,
        "truncated": False,
    }
    if unread:
        answer["name_unread"] = unread
    return answer


# The gzip header's flag bits this listing reads (RFC 1952, section 2.3.1).
_GZIP_FEXTRA = 0x04
_GZIP_FNAME = 0x08
_GZIP_NAME_BLOCK = 64 * 1024
# What a member holds after its name: at least one byte of compressed data and
# the eight-byte trailer (CRC-32 and input size).
_GZIP_AFTER_NAME = 9
# What the answer says when no zero byte ends the name within the member's own bytes.
GZIP_NAME_UNENDED = (
    "the gzip header's name has no zero byte within the {room} bytes the member leaves for it "
    "(its data and trailer follow the name), so no name is stated"
)


def _zero_offset(fh: Any, room: int) -> int | None:
    """How many bytes lie before the next zero byte within ``room`` bytes, or ``None``.

    Read a block at a time and kept nowhere, so a name that never ends costs
    its length in time and nothing in memory.
    """
    seen = 0
    while seen < room:
        block: bytes = fh.read(min(_GZIP_NAME_BLOCK, room - seen))
        if not block:
            return None
        end = block.find(b"\x00")
        if end >= 0:
            return seen + end
        seen += len(block)
    return None


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------


def document_info(path: str) -> dict[str, Any]:
    """OLE2 streams, OOXML parts or PDF action markers, whichever the file is.

    All three formats answer one question — can this document run something —
    with different evidence: an OLE2 macro storage, an OOXML ``vbaProject.bin``
    part or relationship pointing outside the package, a PDF ``/OpenAction``.
    Each is reported as a count, a presence flag or what the document itself
    states (an OOXML external relationship, its target as written), never as
    a verdict.
    """
    target = Path(path)
    if not target.is_file():
        return _no_file(path, "document_info")
    with target.open("rb") as fh:
        head = fh.read(8)
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return _ole_info(target)
    if zipfile.is_zipfile(target):
        try:
            return _ooxml_info(target)
        except _ZIP_READ_ERRORS as exc:
            # A package whose directory does not read is stated, not raised.
            return {
                "error": f"OOXML read failed: {type(exc).__name__}: {exc}",
                "tool": "document_info",
            }
    if head[:5] == b"%PDF-":
        return _pdf_info(target)
    if head[:4] in _ZIP_MAGICS:
        return {"error": NO_ZIP, "tool": "document_info"}
    return {"error": "not an OLE2, OOXML or PDF document", "tool": "document_info"}


# The compound file header's size, and how many allocation table sectors it
# names itself; a longer table is named by sectors of its own (the DIFAT).
_OLE_HEADER = 512
_OLE_HEADER_TABLE_SECTORS = 109


class _OleReadPastBound(Exception):
    """An OLE2 reader asked for more bytes than the file accounts for; the message says so."""


class _OleReader(sevenzip_child.HeldReader):
    """An OLE2 file read with no request past its end, and stopped once it is read over and over.

    A sector's size is the header's to state, and olefile asks for a whole
    sector; the sectors a chain names may repeat. Listing the streams reads
    the allocation table and the directory once, less than the file holds;
    the bound is twice the file and one mebibyte.
    """

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.bound = 2 * self.size + 1024 * 1024
        self.taken = 0

    def read(self, size: int | None = -1, /) -> bytes:
        data = super().read(size)
        self.taken += len(data)
        if self.taken > self.bound:
            raise _OleReadPastBound(OLE_READ_OVER_FILE.format(bound=self.bound, size=self.size))
        return data


def _ole_refusal(held: _OleReader) -> str:
    """Why the header's own numbers cannot be this file's, or ``""``; the file is left at its start.

    olefile adds one sector at a time to a table it copies, so a table longer
    than the file needs costs its square. A table four times too long is
    still read, as a file cut short has one longer than it needs.
    """
    header = held.read(_OLE_HEADER)
    held.seek(0)
    if len(header) < _OLE_HEADER:
        return ""
    sector = 1 << min(int.from_bytes(header[30:32], "little"), 63)
    if sector < _OLE_HEADER:
        return OLE_SECTOR_SIZE.format(size=sector, header=_OLE_HEADER)
    stated = int.from_bytes(header[44:48], "little")
    chained = int.from_bytes(header[72:76], "little")
    sectors = -(-held.size // sector)
    needed = -(-sectors // (sector // 4))
    if chained and stated > max(_OLE_HEADER_TABLE_SECTORS, 4 * needed):
        return OLE_TABLE_OVER_FILE.format(stated=stated, needed=needed)
    return ""


class _SeenSectors(set[int]):
    """The first sectors olefile has met, asked by hash: it keeps a list and searches all of it."""

    append = set.add


def _load_directory(ole: Any, sector: int) -> None:
    """olefile's reading of the directory, without the tree it builds by calling itself.

    ``open`` calls this after it has begun its lists of the sectors met, so
    the sets take their place here, with what the header has put in them.
    """
    ole._used_streams_fat = _SeenSectors(ole._used_streams_fat)
    ole._used_streams_minifat = _SeenSectors(ole._used_streams_minifat)
    ole.directory_fp = ole._open(sector, force_FAT=True)
    ole.direntries = [None] * (ole.directory_fp.size // 128)
    ole.root = ole._load_direntry(0)


@dataclass(frozen=True, slots=True)
class _Storage:
    """A storage above a stream: its place in the path, and whether a name so far marks macros."""

    parent: _Storage | None
    name: str
    # The characters of the path down to here; the root's own name is in none.
    length: int
    macros: bool


def _names_macros(name: str) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in _OLE_MACRO_STREAMS)


def _ole_streams(held: _OleReader) -> tuple[list[str], int, bool]:
    """The stream paths that fit ``OLE_PATH_CHARACTERS``, how many do not, and the macros' presence.

    Macros are present when a stream, or a storage above one, is named as
    macros are, whether its path is listed or not. The streams are those
    olefile lists, met in the order it takes the directory's entries in, so an
    entry named twice is under the same storage. Entries are read one at a
    time and none is held.
    """
    import olefile

    ole = olefile.OleFileIO()
    ole.loaddirectory = functools.partial(_load_directory, ole)
    ole.open(held)
    paths: list[str] = []
    left = OLE_PATH_CHARACTERS
    unlisted = 0
    macros = False
    used = bytearray(len(ole.direntries))
    # Each entry still to read, with the storage it is in: ``None`` below
    # an entry that is no storage, whose own entries are in no path.
    pending: list[tuple[int, _Storage | None]] = [
        (ole.root.sid_child, _Storage(None, "", -1, False))
    ]
    while pending:
        sid, storage = pending.pop()
        if sid >= len(used) or used[sid]:
            continue
        used[sid] = 1
        entry = ole._load_direntry(sid)
        ole.direntries[sid] = None
        inside: _Storage | None = None
        if storage is not None:
            name = entry.name
            length = storage.length + 1 + len(name)
            marked = storage.macros or _names_macros(name)
            if entry.entry_type == olefile.STGTY_STORAGE:
                inside = _Storage(storage, name, length, marked)
            elif entry.entry_type == olefile.STGTY_STREAM:
                macros = macros or marked
                if length <= left:
                    left -= length
                    paths.append(_ole_path(storage, name))
                else:
                    unlisted += 1
        pending.append((entry.sid_child, inside))
        pending.append((entry.sid_right, storage))
        pending.append((entry.sid_left, storage))
    return paths, unlisted, macros


def _ole_path(storage: _Storage, name: str) -> str:
    parts = [name]
    above: _Storage | None = storage
    while above is not None and above.parent is not None:
        parts.append(above.name)
        above = above.parent
    return "/".join(reversed(parts))


def _ole_info(target: Path) -> dict[str, Any]:
    try:
        import olefile  # type: ignore[import-not-found]  # noqa: F401 - read by _ole_streams
    except ImportError:
        # Without olefile the compound-document directory cannot be walked, but
        # the macro storage name is a literal in the raw bytes, so presence is
        # still answerable.
        blob = target.read_bytes()
        return _degraded(
            {
                "format": "ole2",
                "macros_present": b"VBA" in blob or b"Macros" in blob,
            },
            "olefile is not installed",
            still="the macro storage name read out of the raw bytes",
            remediation=_missing_library_remedy(),
        )
    try:
        with _OleReader(target) as held:
            if refused := _ole_refusal(held):
                return {"error": f"OLE2 read refused: {refused}", "tool": "document_info"}
            streams, unlisted, macros = _ole_streams(held)
    except _OleReadPastBound as exc:
        return {"error": f"OLE2 read refused: {exc}", "tool": "document_info"}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"OLE2 read failed: {type(exc).__name__}: {exc}", "tool": "document_info"}
    answer: dict[str, Any] = {
        "format": "ole2",
        "streams": sorted(streams),
        "macros_present": macros,
    }
    if unlisted:
        answer["streams_not_listed"] = OLE_STREAMS_NOT_LISTED.format(
            left=unlisted, total=unlisted + len(streams), cap=OLE_PATH_CHARACTERS
        )
    return answer


def _ooxml_info(target: Path) -> dict[str, Any]:
    """The parts, the VBA project's presence, and the relationships that point outside.

    ``external_relationships`` lists each relationship a relationship part
    marks ``TargetMode="External"`` (a remote template, an external OLE link,
    a hyperlink): the part, its id, its type (the last segment of its Type)
    and its target exactly as the part writes it. A tool answer carries values
    live, as every other tool's does; the report's renderers defang them where
    they print them for reading. It is absent when there are none.
    ``relationship_parts_unread`` names a relationship part that could not be
    read and why, so its silence is never taken for "none".

    Every relationship part of the document is counted against one
    ``RELATIONSHIP_PART_CAP``: the part that would cross it, by what its
    member states or by what it inflates to, is not read, and neither is any
    relationship part after it; each is named with the reason.
    """
    external: list[dict[str, str]] = []
    unread: list[dict[str, str]] = []
    cap = RELATIONSHIP_PART_CAP
    left = cap
    reached = False
    with zipfile.ZipFile(target) as archive:
        parts = archive.namelist()
        for info in archive.infolist():
            if not _is_relationship_part(info.filename):
                continue
            if reached:
                reason = RELATIONSHIP_PART_AFTER_CAP.format(cap=cap)
                unread.append({"part": info.filename, "reason": reason})
                continue
            if info.file_size > left:
                reason = RELATIONSHIP_PART_OVER_CAP.format(size=info.file_size, left=left, cap=cap)
                unread.append({"part": info.filename, "reason": reason})
                reached = True
                continue
            counted = _CountedStream(None)
            damaged = 0
            try:
                with archive.open(info) as stream:
                    counted = _CountedStream(stream)
                    found, _ = _external_relationships(info.filename, counted, left, cap)
                external.extend(found)
            except _RelationshipPartPastCap as exc:
                unread.append({"part": info.filename, "reason": str(exc)})
                reached = True
            except _RelationshipPartUnread as exc:
                unread.append({"part": info.filename, "reason": str(exc)})
            except Exception as exc:  # noqa: BLE001 - a damaged member is stated, never raised
                reason = RELATIONSHIP_MEMBER_UNREAD.format(error=f"{type(exc).__name__}: {exc}")
                unread.append({"part": info.filename, "reason": reason})
                # A damaged member may have inflated more than it handed
                # out: zipfile checks the CRC once the last block is
                # inflated and raises with it unreturned. It inflates no
                # more than the member states, so that is what it costs.
                damaged = info.file_size
            finally:
                # What the part inflated counts however it ended: a part
                # refused at its end, or for an external entity, was
                # inflated as far as it got all the same.
                left = max(0, left - max(counted.inflated, damaged))
    lowered = [p.lower() for p in parts]
    answer: dict[str, Any] = {
        "format": "ooxml",
        "parts": sorted(parts),
        "vba_project_present": any(p.endswith("vbaproject.bin") for p in lowered),
    }
    if external:
        answer["external_relationships"] = external
    if unread:
        answer["relationship_parts_unread"] = unread
    return answer


class _RelationshipPartUnread(Exception):
    """A relationship part the reader refused or could not parse; the message says why."""


class _RelationshipPartPastCap(_RelationshipPartUnread):
    """A relationship part that inflated past what the document had left of the cap."""


class _CountedStream:
    """An archive member's stream that counts the inflated bytes it hands out."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self.inflated = 0

    def read(self, size: int = -1) -> bytes:
        chunk: bytes = self._stream.read(size)
        self.inflated += len(chunk)
        return chunk


def _is_relationship_part(name: str) -> bool:
    """A part the Open Packaging Conventions read relationships from: ``…/_rels/<source>.rels``."""
    folder, _, leaf = name.rpartition("/")
    return leaf.lower().endswith(".rels") and folder.rpartition("/")[2].lower() == "_rels"


def _external_relationships(
    part: str, stream: Any, left: int, cap: int
) -> tuple[list[dict[str, str]], int]:
    """Every ``TargetMode="External"`` relationship in one part, in order, and the bytes read.

    Read in chunks with defusedxml's expat reader, fed as it inflates, so the
    time follows the part's size and the memory its longest token. Past the
    ``left`` bytes the document has left of ``cap`` the reading stops,
    whatever the archive member stated, and the part is refused whole
    (``_RelationshipPartPastCap``). A document type is refused before anything
    in it is read: a relationship part never needs one, so no entity is ever
    declared, expanded or fetched; defusedxml also refuses an entity
    declaration and an external reference, should one be reached.
    """
    from defusedxml import DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden

    found: list[dict[str, str]] = []
    parser = _relationship_reader(part, found)
    read = 0
    try:
        while chunk := stream.read(_RELATIONSHIP_CHUNK):
            read += len(chunk)
            if read > left:
                reason = RELATIONSHIP_PART_PAST_CAP.format(left=left, cap=cap)
                raise _RelationshipPartPastCap(reason)
            parser.feed(chunk)
        parser.close()
    except (DTDForbidden, EntitiesForbidden):
        raise _RelationshipPartUnread(RELATIONSHIP_PART_DOCUMENT_TYPE) from None
    except ExternalReferenceForbidden:
        raise _RelationshipPartUnread(RELATIONSHIP_PART_EXTERNAL_ENTITY) from None
    return found, read


class _NotXml:
    """The reader's error handler: a part that is not well-formed XML is unread, and why."""

    @staticmethod
    def fatalError(exc: Any) -> None:  # noqa: N802 - the SAX handler's own name
        reason = RELATIONSHIP_PART_NOT_XML.format(error=exc.getMessage(), line=exc.getLineNumber())
        raise _RelationshipPartUnread(reason) from None

    error = fatalError

    @staticmethod
    def warning(exc: Any) -> None:
        return None


def _relationship_reader(part: str, found: list[dict[str, str]]) -> Any:
    """defusedxml's expat reader, refusing a document type, that lists ``part``'s External ones.

    Namespace-aware, as the Open Packaging Conventions name the element; each
    element's name and plain attributes come from expat itself, as before.
    """
    from defusedxml.expatreader import DefusedExpatParser

    class _Reader(DefusedExpatParser):  # type: ignore[misc]
        def start_element_ns(self, name: str, attributes: dict[str, str]) -> None:
            # expat writes a prefixed name as "namespace local prefix".
            if " ".join(name.split(" ")[:2]) != _RELATIONSHIP_ELEMENT:
                return
            if attributes.get("TargetMode") != "External":
                return
            found.append(
                {
                    "part": part,
                    "id": attributes.get("Id", ""),
                    "type": attributes.get("Type", "").rstrip("/").rpartition("/")[2],
                    "target": attributes.get("Target", ""),
                }
            )

        def end_element_ns(self, name: str) -> None:
            return None

    reader = _Reader(namespaceHandling=1, forbid_dtd=True)
    reader.setErrorHandler(_NotXml())
    return reader


def _pdf_info(target: Path) -> dict[str, Any]:
    blob = target.read_bytes()
    markers, encrypted, unread = read_markers(blob)
    answer: dict[str, Any] = {
        "format": "pdf",
        "markers": markers,
        "object_count": len(_PDF_OBJECT_RE.findall(blob)),
        "encrypted": encrypted,
        "size": len(blob),
    }
    if unread:
        answer["markers_unread"] = unread
    return answer
