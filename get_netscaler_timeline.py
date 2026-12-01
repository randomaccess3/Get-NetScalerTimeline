"""NetScaler UFS timelines using native Python bindings, without subprocesses."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import csv
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
import gzip
import hashlib
import json
import logging
from pathlib import Path
import re
import stat
import sys
import tempfile
from time import sleep
from typing import BinaryIO, Iterator
import zlib

import duckdb
import pytsk3
import pyvmdk
from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Font, PatternFill


ROOT = Path(__file__).resolve().parent
LOG = logging.getLogger("netscaler")
CHUNK_SIZE = 1024 * 1024
EXCEL_ROWS = 1_048_576
LOG_PATTERN = re.compile(
    rb"^/var/log/(ns[.]log|http[a-z-]*[.]log)([.][0-9]+)?([.]gz)?$"
)
TIMELINE_HEADER = ["Date", "Size", "Type", "Mode", "UID", "GID", "Meta", "File Name"]


def decode_bytes(value: bytes) -> str:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        LOG.warning("Non-UTF-8 evidence text decoded as Latin-1: %r", value[:120])
        return value.decode("latin-1")


def display_bytes(value: bytes) -> bytes:
    # Keep bodyfile record separators and XML-invalid controls out of names.
    return re.sub(
        rb"[\x00-\x1f\x7f]",
        lambda match: f"\\x{match[0][0]:02x}".encode("ascii"),
        value.replace(b"\\", b"\\\\")
        .replace(b"\xef\xbf\xbe", b"\\ufffe")
        .replace(b"\xef\xbf\xbf", b"\\uffff"),
    )


class VmdkImage(pytsk3.Img_Info):
    """Expose libvmdk's logical disk (including parents) to TSK."""

    def __init__(self, path: Path):
        self._resources = ExitStack()
        try:
            self._handle = self._open_chain(path.resolve(), set())
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)
        except (OSError, RuntimeError, ValueError):
            self._resources.close()
            raise

    def _open_chain(self, path: Path, active: set[Path]):
        if path in active:
            raise ValueError(f"Cyclic VMDK parent chain: {path}")
        if not path.is_file():
            raise FileNotFoundError(f"VMDK descriptor/parent not found: {path}")
        active.add(path)
        handle = pyvmdk.handle()
        handle.open(str(path), mode="r")
        with ExitStack() as pending:
            pending.callback(handle.close)
            parent_cid = handle.get_parent_content_identifier()
            for extent in handle.extent_descriptors:
                if extent.offset:
                    raise ValueError(
                        f"Nonzero VMDK extent offsets are not supported by this reader: "
                        f"{path} ({extent.filename}); supply a zero-offset image"
                    )
            if parent_cid != 0xFFFFFFFF:
                hint = handle.get_parent_filename()
                if not hint:
                    raise ValueError(f"VMDK requires a parent but has no parent hint: {path}")
                parent_path = Path(hint.replace("\\", "/"))
                if not parent_path.is_absolute():
                    parent_path = path.parent / parent_path
                parent = self._open_chain(parent_path.resolve(), active)
                if parent.get_content_identifier() != parent_cid:
                    raise ValueError(f"VMDK parent CID mismatch: {path} -> {parent_path}")
                handle.set_parent(parent)
            # Register after the parent so ExitStack closes children first.
            self._resources.callback(handle.close)
            pending.pop_all()
        handle.open_extent_data_files()
        LOG.info("Opened VMDK: %s (%d extents)", path, handle.get_number_of_extents())
        active.remove(path)
        return handle

    def read(self, offset: int, size: int) -> bytes:
        return self._handle.read_buffer_at_offset(size, offset)

    def get_size(self) -> int:
        return self._handle.get_media_size()

    def close(self) -> None:
        self._resources.close()


def open_image(path: Path):
    with path.open("rb") as source:
        header = source.read(512)
    if path.suffix.lower() == ".vmdk":
        if header.startswith((b"KDMV", b"COWD")) or b"# Disk DescriptorFile" in header:
            return VmdkImage(path)
        LOG.info("Opening descriptor-less flat VMDK as RAW; use its descriptor for split disks")
    return pytsk3.Img_Info(str(path), type=pytsk3.TSK_IMG_TYPE_RAW)


@dataclass
class FileSystem:
    offset: int
    mount: bytes
    fs: pytsk3.FS_Info
    volume: str


@dataclass
class Entry:
    path: bytes
    inode: int
    mode: str
    uid: int
    gid: int
    size: int
    atime: int
    mtime: int
    ctime: int
    crtime: int
    allocated: bool
    regular: bool
    orphan: bool
    link: bytes = b""
    reallocated: bool = False

    def body_line(self) -> bytes:
        name = display_bytes(self.path)
        if self.link:
            name += b" -> " + display_bytes(self.link)
        if not self.allocated:
            name += b" (deleted-realloc)" if self.reallocated else b" (deleted)"
        fields = (
            self.inode, self.mode, self.uid, self.gid, self.size,
            self.atime, self.mtime, self.ctime, self.crtime,
        )
        return b"0|" + name + b"|" + "|".join(map(str, fields)).encode("ascii") + b"\n"


class Issues:
    def __init__(self):
        self.count = 0

    def report(self, context: str, error: Exception) -> None:
        self.count += 1
        LOG.error("%s: %s", context, error)


def ufs_metadata(image, offset: int, fs_type: int) -> tuple[bytes, str]:
    # TSK's tsk_ffs.h: magic at 1372, last_mnt at 212; UFS2 volname at 680.
    ufs2 = fs_type == pytsk3.TSK_FS_TYPE_FFS2
    magic = 0x19540119 if ufs2 else 0x00011954
    candidates = (65536, 262144) if ufs2 else (8192,)
    for relative in candidates:
        if offset + relative + 1536 > image.get_size():
            continue
        block = image.read(offset + relative, 1536)
        if len(block) < 1536:
            continue
        if not any(int.from_bytes(block[1372:1376], order) == magic for order in ("little", "big")):
            continue
        length = 468 if ufs2 else 512
        mount = block[212:212 + length].split(b"\0", 1)[0]
        volume = decode_bytes(block[680:712].split(b"\0", 1)[0]) if ufs2 else ""
        if mount and not mount.startswith(b"/"):
            LOG.warning("Ignoring invalid UFS mount point at byte offset %d: %r", offset, mount)
            mount = b""
        if mount:
            mount = mount.rstrip(b"/") or b"/"
        return mount, volume
    raise ValueError(f"TSK recognized UFS but its superblock could not be read at byte offset {offset}")


def write_volume_report(volume, target: Path) -> list:
    parts = list(volume)
    report = {
        "offset_bytes": int(volume.info.offset),
        "block_size": int(volume.info.block_size),
        "partitions": [
            {"start": int(p.start), "length": int(p.len), "flags": int(p.flags),
             "slot": int(p.slot_num), "description": decode_bytes(p.desc)}
            for p in parts
        ],
    }
    target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return parts


def discover_filesystems(image, output: Path) -> list[FileSystem]:
    partitions_dir = output / "mmls"
    stats_dir = output / "fsstat"
    partitions_dir.mkdir()
    stats_dir.mkdir()
    found: dict[int, FileSystem] = {}

    def probe(offset: int, fallback: bytes) -> bool:
        if offset in found:
            return True
        try:
            fs = pytsk3.FS_Info(image, offset=offset, type=pytsk3.TSK_FS_TYPE_FFS_DETECT)
        except OSError as error:
            LOG.info("No UFS at byte offset %d: %s", offset, error)
            return False
        mount, volume = ufs_metadata(image, offset, fs.info.ftype)
        mount = mount or fallback
        if any(record.mount == mount for record in found.values()):
            raise ValueError(
                f"Multiple UFS filesystems have mount point {mount!r}; "
                "analyze them separately to avoid ambiguous database paths"
            )
        record = FileSystem(offset, mount, fs, volume)
        found[offset] = record
        summary = {
            "offset_bytes": offset, "mount_point": decode_bytes(mount or b"/"),
            "volume_name": volume, "type": int(fs.info.ftype),
            "block_size": int(fs.info.block_size), "block_count": int(fs.info.block_count),
            "root_inode": int(fs.info.root_inum),
        }
        (stats_dir / f"fsstat-{offset}.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
        LOG.info("UFS: %s at byte offset %d", decode_bytes(mount or b"/"), offset)
        return True

    try:
        volume = pytsk3.Volume_Info(image)
    except OSError as error:
        LOG.info("No partition table detected: %s; probing RAW UFS", error)
        if not probe(0, b""):
            raise ValueError("No partition table or UFS filesystem at offset zero") from error
        return list(found.values())

    parts = write_volume_report(volume, partitions_dir / "mmls-all.json")
    if volume.info.vstype == pytsk3.TSK_VS_TYPE_BSD:
        labels = [(0, volume, parts)]
    else:
        labels = []
        for part in parts:
            if not (part.flags & pytsk3.TSK_VS_PART_FLAG_ALLOC) or b"0xa5" not in part.desc.lower():
                continue
            offset = int(part.start) * int(volume.info.block_size)
            label = pytsk3.Volume_Info(image, offset=offset, type=pytsk3.TSK_VS_TYPE_BSD)
            label_parts = write_volume_report(label, partitions_dir / f"mmls-bsd-{offset}.json")
            labels.append((offset, label, label_parts))
    for slice_offset, label, label_parts in labels:
        for part in label_parts:
            if not (part.flags & pytsk3.TSK_VS_PART_FLAG_ALLOC) or b"0x07" not in part.desc:
                continue
            start = int(part.start) * int(label.info.block_size)
            slot = int(part.slot_num)
            fallback = f"/partition-{chr(97 + slot) if 0 <= slot < 26 else slot}".encode("ascii")
            for offset in dict.fromkeys((slice_offset + start, start)):
                if probe(offset, fallback):
                    break
            else:
                LOG.warning("BSD partition %d contains no readable UFS filesystem", slot)
    if not found:
        raise ValueError("No UFS filesystems found in FreeBSD slices/BSD disk labels")
    return list(found.values())


def type_char(kind: int, *, name: bool = False) -> str:
    prefix = "TSK_FS_NAME_TYPE_" if name else "TSK_FS_META_TYPE_"
    for suffix, char in (
        ("REG", "r"), ("DIR", "d"), ("LNK", "l"), ("FIFO", "p"),
        ("SOCK", "s"), ("BLK", "b"), ("CHR", "c"), ("SHAD", "h"),
        ("WHT", "w"), ("VIRT", "v"), ("VIRT_DIR", "V"),
    ):
        if kind == getattr(pytsk3, prefix + suffix, -1):
            return char
    return "-"


def walk_entries(filesystem: FileSystem, issues: Issues) -> Iterator[Entry]:
    fs = filesystem.fs
    root = int(fs.info.root_inum)
    stack = [(root, filesystem.mount.rstrip(b"/"), frozenset({root}), False)]
    while stack:
        inode, parent, ancestors, orphan_parent = stack.pop()
        try:
            directory = fs.open_dir(inode=inode)
        except OSError as error:
            issues.report(f"Cannot open directory {parent!r} (inode {inode})", error)
            continue
        iterator = iter(directory)
        while True:
            try:
                item = next(iterator)
            except StopIteration:
                break
            except OSError as error:
                issues.report(f"Cannot enumerate directory {parent!r}", error)
                break
            try:
                name = item.info.name
                if name is None or name.name in (b".", b".."):
                    continue
                path = parent + b"/" + name.name
                meta = item.info.meta
                named_alloc = bool(name.flags & pytsk3.TSK_FS_NAME_FLAG_ALLOC)
                meta_alloc = bool(meta and meta.flags & pytsk3.TSK_FS_META_FLAG_ALLOC)
                allocated = named_alloc and meta_alloc
                name_type = type_char(name.type, name=True)
                meta_type = type_char(meta.type) if meta else "-"
                mode = name_type + "/" + meta_type
                mode += stat.filemode(int(meta.mode) if meta else 0)[1:]
                orphan = orphan_parent or name.name == b"$OrphanFiles"
                link = meta.link if meta and meta_type == "l" and meta.link else b""
                if isinstance(link, str):
                    link = link.encode("utf-8")
                entry = Entry(
                    path, int(name.meta_addr), mode,
                    int(meta.uid) if meta else 0, int(meta.gid) if meta else 0,
                    int(meta.size) if meta else 0,
                    int(meta.atime) if meta else 0, int(meta.mtime) if meta else 0,
                    int(meta.ctime) if meta else 0, int(meta.crtime) if meta else 0,
                    allocated, meta_type == "r", orphan, link,
                    not named_alloc and meta_alloc,
                )
                yield entry
                # Like fls -r, do not recurse into deleted directories or symlinks.
                is_directory = meta_type in ("d", "V") or name_type == "V"
                if is_directory and allocated and entry.inode not in ancestors:
                    stack.append((entry.inode, path, ancestors | {entry.inode}, orphan))
            except OSError as error:
                issues.report(f"Cannot read directory entry below {parent!r}", error)


def content_chunks(fs: pytsk3.FS_Info, inode: int, size: int) -> Iterator[bytes]:
    if size < 0:
        raise OSError(f"Invalid negative size for inode {inode}: {size}")
    file = fs.open_meta(inode=inode)
    if not file.info.meta or not file.info.meta.flags & pytsk3.TSK_FS_META_FLAG_ALLOC:
        raise OSError(f"Inode {inode} is no longer allocated")
    if file.info.meta.type != pytsk3.TSK_FS_META_TYPE_REG:
        raise OSError(f"Inode {inode} is not a regular file")
    offset = 0
    while offset < size:
        block = file.read_random(offset, min(CHUNK_SIZE, size - offset))
        if not block:
            raise OSError(f"Short read of inode {inode}: {offset} of {size} bytes")
        yield block
        offset += len(block)


def utf8_copy(source: BinaryIO, target: BinaryIO) -> int:
    converted = 0
    for line in source:
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            text = line.decode("latin-1")
            converted += 1
        target.write(text.encode("utf-8"))
    return converted


def extract_log(
    filesystem: FileSystem, entry: Entry, output: Path, manifest,
) -> Path:
    name = entry.path.rsplit(b"/", 1)[-1].decode("ascii")
    relative = Path(f"fs-{filesystem.offset}") / name
    raw = output / "Logs" / "raw" / relative
    working = output / "Logs" / "utf8" / relative
    raw.parent.mkdir(parents=True, exist_ok=True)
    working.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    with raw.open("xb") as target:
        for block in content_chunks(filesystem.fs, entry.inode, entry.size):
            target.write(block)
            digest.update(block)
    manifest.writerow([relative.as_posix(), digest.hexdigest()])
    opener = gzip.open if name.endswith(".gz") else open
    with opener(raw, "rb") as source, working.open("xb") as target:
        converted = utf8_copy(source, target)
    if converted:
        LOG.warning("%s: %d log lines decoded as Latin-1", relative, converted)
    return working


def sql_literal(value: str | list[str]) -> str:
    if isinstance(value, list):
        return "[" + ", ".join(sql_literal(item) for item in value) + "]"
    return "'" + value.replace("'", "''") + "'"


def execute_query_file(connection, filename: str, variable: str, value: str | list[str]) -> None:
    query = (ROOT / "Queries" / filename).read_text(encoding="utf-8-sig")
    # getenv() is a CLI facility; bind paths locally, without modifying process environment.
    query = query.replace(f"getenv('{variable}')", sql_literal(value))
    connection.execute(query)


def process_files(
    filesystems: list[FileSystem], output: Path, hash_files: bool, issues: Issues,
) -> tuple[Path, Path | None, list[Path]]:
    body_dir = output / "fls"
    body_dir.mkdir()
    log_dir = output / "Logs"
    log_dir.mkdir()
    hash_path = output / "Hashes" / "FileHashes.csv" if hash_files else None
    if hash_path:
        hash_path.parent.mkdir()
    body_path = body_dir / "1-fls.body"
    log_paths: list[Path] = []
    with ExitStack() as resources:
        combined = resources.enter_context(body_path.open("xb"))
        manifest = csv.writer(resources.enter_context(
            (log_dir / "SHA256.csv").open("x", encoding="utf-8", newline="")
        ))
        manifest.writerow(["File", "Hash"])
        hashes = None
        if hash_path:
            hashes = csv.writer(resources.enter_context(
                hash_path.open("x", encoding="utf-8", newline="")
            ))
            hashes.writerow(["Path", "Inode", "MD5", "SHA256"])
        for filesystem in filesystems:
            cache: dict[int, tuple[str, str] | None] = {}
            partition_body = body_dir / f"1-fls_{filesystem.offset}.body"
            count = 0
            with partition_body.open("xb") as target:
                for entry in walk_entries(filesystem, issues):
                    line = entry.body_line()
                    target.write(line)
                    combined.write(line)
                    count += 1
                    if not entry.allocated or not entry.regular or entry.orphan:
                        continue
                    if LOG_PATTERN.fullmatch(entry.path):
                        try:
                            log_paths.append(extract_log(filesystem, entry, output, manifest))
                        except (OSError, EOFError, zlib.error) as error:
                            issues.report(f"Cannot extract/decompress log {entry.path!r}", error)
                    if hashes is not None:
                        if entry.inode not in cache:
                            try:
                                md5 = hashlib.md5(usedforsecurity=False)
                                sha256 = hashlib.sha256()
                                for block in content_chunks(filesystem.fs, entry.inode, entry.size):
                                    md5.update(block)
                                    sha256.update(block)
                                cache[entry.inode] = (md5.hexdigest(), sha256.hexdigest())
                            except OSError as error:
                                issues.report(f"Cannot hash {entry.path!r}", error)
                                cache[entry.inode] = None
                        digest = cache[entry.inode]
                        if digest is not None:
                            hashes.writerow([
                                decode_bytes(display_bytes(entry.path)),
                                entry.inode, *digest,
                            ])
            LOG.info("%s: %d bodyfile entries", decode_bytes(filesystem.mount or b"/"), count)
    utf8_path = body_dir / "1-fls_utf8.body"
    with body_path.open("rb") as source, utf8_path.open("xb") as target:
        converted = utf8_copy(source, target)
    if converted:
        LOG.warning("%d bodyfile lines decoded as Latin-1 (original bytes retained)", converted)
    return utf8_path, hash_path, log_paths


def import_database(connection, body: Path, hashes: Path | None, logs: list[Path]) -> None:
    execute_query_file(connection, "Bodyfile.sql", "BODYFILE", str(body))
    if hashes:
        execute_query_file(connection, "Hashes.sql", "HASHFILE", str(hashes))
    if logs:
        execute_query_file(connection, "Logs.sql", "LOGFILES", [str(path) for path in logs])
    else:
        connection.execute("CREATE TABLE Logs (LogFile VARCHAR, LineNumber BIGINT, Line VARCHAR)")
        query = (ROOT / "Queries" / "Logs.sql").read_text(encoding="utf-8-sig")
        connection.execute(query[query.index("CREATE OR REPLACE VIEW LogPoisoning"):])
    hits = connection.execute("SELECT COUNT(*) FROM LogPoisoning").fetchone()[0]
    LOG.info("%d log files imported; %d suspicious lines (LogPoisoning view)", len(logs), hits)
    coverage = connection.execute("""
        SELECT regexp_extract(Path, '^/var/log/([a-z-]+[.]log)', 1),
               MIN(LastModificationTime), MAX(LastModificationTime), COUNT(*)
        FROM NetScaler
        WHERE Status = 'Allocated' AND Type = 'Regular File'
          AND regexp_matches(Path, '^/var/log/(ns[.]log|http[a-z-]*[.]log)([.][0-9]+)?([.]gz)?$')
        GROUP BY 1 ORDER BY 1
    """).fetchall()
    for name, oldest, newest, count in coverage:
        LOG.warning("Local %s coverage (file mtimes): %s to %s UTC (%d files)",
                    name, oldest, newest, count)
    LOG.warning("Log coverage is limited to retained files, not proof of historical absence")


def timeline_query(start: date | None, end: date | None) -> tuple[str, list[int]]:
    conditions = []
    parameters = []
    if start:
        conditions.append("Epoch >= ?")
        parameters.append(int(datetime.combine(start, time(), timezone.utc).timestamp()))
    if end:
        conditions.append("Epoch < ?")
        parameters.append(int(datetime.combine(end + timedelta(days=1), time(), timezone.utc).timestamp()))
    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    query = f"""
        WITH Files AS (
            SELECT row_number() OVER () AS EntryId, * FROM NetScaler
        ), Events AS (
            SELECT f.*, greatest(coalesce(e.Epoch, 0), 0) AS Epoch, e.Tag
            FROM Files f CROSS JOIN LATERAL (
                VALUES (Mtime_Epoch, 'm'), (Atime_Epoch, 'a'),
                       (Ctime_Epoch, 'c'), (Crtime_Epoch, 'b')
            ) e(Epoch, Tag)
            WHERE e.Tag <> 'b' OR e.Epoch > 0
        ), Grouped AS (
            SELECT EntryId, Epoch, Bytes, Mode, UID, GID, Inode, Path, LinkTarget, Status,
                   CASE WHEN bool_or(Tag = 'm') THEN 'm' ELSE '.' END ||
                   CASE WHEN bool_or(Tag = 'a') THEN 'a' ELSE '.' END ||
                   CASE WHEN bool_or(Tag = 'c') THEN 'c' ELSE '.' END ||
                   CASE WHEN bool_or(Tag = 'b') THEN 'b' ELSE '.' END AS EventType
            FROM Events GROUP BY ALL
        )
        SELECT CASE WHEN Epoch = 0 THEN '0000-00-00T00:00:00Z'
                    ELSE strftime(epoch_ms(Epoch * 1000), '%Y-%m-%dT%H:%M:%SZ') END,
               Bytes, EventType, Mode, UID, GID, Inode,
               Path || CASE WHEN LinkTarget IS NULL THEN '' ELSE ' -> ' || LinkTarget END ||
               CASE Status WHEN 'Deleted' THEN ' (deleted)'
                           WHEN 'Deleted (Reallocated)' THEN ' (deleted-realloc)' ELSE '' END
        FROM Grouped {where} ORDER BY Epoch, Path, Inode, EntryId
    """
    return query, parameters


def excel_colors() -> tuple[str, str]:
    config = json.loads((ROOT / "Config.json").read_text(encoding="utf-8-sig"))["ImportExcel"]
    if isinstance(config, list):
        config = config[0]
    rgb = [int(value) for value in config["BackgroundColor"].split(",")]
    if len(rgb) != 3 or any(not 0 <= value <= 255 for value in rgb):
        raise ValueError("Config.json BackgroundColor must contain three RGB values from 0 to 255")
    background = "".join(f"{value:02X}" for value in rgb)
    font = config["FontColor"]
    colors = {"white": "FFFFFF", "black": "000000", "red": "FF0000", "blue": "0000FF",
              "green": "008000", "yellow": "FFFF00", "gray": "808080", "grey": "808080"}
    foreground = colors.get(font.lower(), font.lstrip("#"))
    if not re.fullmatch(r"[0-9A-Fa-f]{6}", foreground):
        raise ValueError("Config.json FontColor must be a basic color name or six-digit RGB hex")
    return background, foreground


def export_timeline(connection, output: Path, start: date | None, end: date | None) -> None:
    query, parameters = timeline_query(start, end)
    count = connection.execute(f"SELECT COUNT(*) FROM ({query})", parameters).fetchone()[0]
    workbook = None
    sheet = None
    if count < EXCEL_ROWS:
        background, foreground = excel_colors()
        workbook = Workbook(write_only=True)
        sheet = workbook.create_sheet("Timeline")
        sheet.freeze_panes = "A2"
        for column, width in zip("ABCDEFGH", (22, 12, 8, 14, 8, 8, 10, 120)):
            sheet.column_dimensions[column].width = width
        sheet.auto_filter.ref = f"A1:H{count + 1}"
        header = []
        for title in TIMELINE_HEADER:
            cell = WriteOnlyCell(sheet, title)
            cell.font = Font(bold=True, color=foreground)
            cell.fill = PatternFill("solid", fgColor=background)
            header.append(cell)
        sheet.append(header)
    else:
        LOG.warning("Timeline exceeds the Excel row limit; XLSX skipped (use date filters)")
    connection.execute(query, parameters)
    csv_path = output / "Timeline" / "2-mactime-timeline.csv"
    with csv_path.open("x", encoding="utf-8", newline="") as target:
        writer = csv.writer(target)
        writer.writerow(TIMELINE_HEADER)
        while rows := connection.fetchmany(4096):
            writer.writerows(rows)
            if sheet is not None:
                for row in rows:
                    cells = []
                    for value in row:
                        text = str(value) if value is not None else ""
                        if len(text) > 32767:
                            LOG.warning("XLSX cell truncated to 32767 characters; CSV retains full value")
                        # Evidence names must never become spreadsheet formulas.
                        cell = WriteOnlyCell(sheet, text[:32767])
                        cell.data_type = "s"
                        cells.append(cell)
                    sheet.append(cells)
    if workbook:
        workbook.save(output / "Timeline" / "NetScalerTimeline.xlsx")
    LOG.info("%d timeline events exported (UTC); database retains all dates", count)


def parse_date(value: str) -> date:
    try:
        parsed = date.fromisoformat(value)
        if parsed.isoformat() != value or parsed == date.max:
            raise ValueError()
        return parsed
    except ValueError as error:
        raise argparse.ArgumentTypeError("Use a valid YYYY-MM-DD date before 9999-12-31") from error


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("path", type=Path, help="VMDK descriptor, sparse VMDK, flat extent, or RAW UFS image")
    result.add_argument("--output-dir", type=Path, default=Path.cwd(), help="Output base directory (default: current directory)")
    result.add_argument("--hash", action="store_true", help="Hash allocated, non-orphan regular files with MD5 and SHA256")
    result.add_argument("--start-date", type=parse_date, help="Inclusive UTC timeline start (YYYY-MM-DD)")
    result.add_argument("--end-date", type=parse_date, help="Inclusive UTC timeline end (YYYY-MM-DD)")
    result.add_argument("--ui", action="store_true", help="Install/start DuckDB UI after analysis (internet may be required)")
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = parser()
    args = arguments.parse_args(argv)
    if args.start_date and args.end_date and args.start_date > args.end_date:
        arguments.error("--start-date must be on or before --end-date")
    if not args.path.is_file():
        arguments.error(f"Image not found: {args.path}")
    output = None
    handler = None
    try:
        base = args.output_dir.resolve() / "Get-NetScalerTimeline"
        base.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
        # Atomically reserve a unique run directory, including concurrent runs.
        output = Path(tempfile.mkdtemp(prefix=timestamp + "-", dir=base))
        handler = logging.FileHandler(output / "Transcript.txt", encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        LOG.addHandler(handler)
        LOG.setLevel(logging.INFO)
        LOG.info("Evidence: %s (read-only)", args.path.resolve())
        LOG.info("Python %s; TSK %s; libvmdk %s; DuckDB %s",
                 sys.version.split()[0], pytsk3.get_version(), pyvmdk.get_version(), duckdb.__version__)
        issues = Issues()
        with ExitStack() as resources:
            image = open_image(args.path.resolve())
            resources.callback(image.close)
            if image.get_size() % 512:
                LOG.warning("Logical image size is not a multiple of 512; check for SSH Done Markers/padding. Evidence will not be modified")
            filesystems = discover_filesystems(image, output)
            body, hashes, logs = process_files(filesystems, output, args.hash, issues)
            database_dir = output / "Timeline" / "DuckDB" / "Database"
            database_dir.mkdir(parents=True)
            database = database_dir / "Bodyfile.duckdb"
            connection = resources.enter_context(duckdb.connect(str(database)))
            import_database(connection, body, hashes, logs)
            export_timeline(connection, output, args.start_date, args.end_date)
            LOG.info("Database: %s", database)
            if issues.count:
                LOG.error("Analysis INCOMPLETE: %d read/extraction errors; see Transcript.txt", issues.count)
                return 2
            LOG.info("Analysis complete: %s", output)
            if args.ui:
                try:
                    connection.execute("INSTALL ui; LOAD ui; CALL start_ui()")
                except duckdb.Error as error:
                    LOG.error("Analysis outputs are complete, but DuckDB UI failed: %s", error)
                    return 1
                LOG.info("DuckDB UI running; press Ctrl+C to stop")
                try:
                    while True:
                        sleep(1)
                except KeyboardInterrupt:
                    LOG.info("Stopping DuckDB UI")
        return 0
    except (OSError, RuntimeError, ValueError, EOFError, duckdb.Error) as error:
        LOG.error("Analysis failed: %s%s", error, f" (output: {output})" if output else "")
        return 1
    except KeyboardInterrupt:
        LOG.error("Analysis interrupted%s", f" (partial output: {output})" if output else "")
        return 130
    finally:
        if handler is not None:
            LOG.removeHandler(handler)
            handler.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    sys.exit(main())
