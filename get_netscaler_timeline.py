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
import zipfile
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
    rb"^/var/log/(ns[.]log|http[a-z-]*[.]log)([.][0-9]+)?([.](gz|zip))?$"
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
    image: str = ""
    role: str = "image"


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
        self.records: list[dict] = []

    def report(self, context: str, error: Exception) -> None:
        self.count += 1
        self.records.append({"Context": context, "Error": str(error)})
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
            LOG.warning("Repeated UFS mount point %r; records remain distinguished by filesystem offset", mount)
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
    origin = f"{filesystem.image} (offset {filesystem.offset})"
    root = int(fs.info.root_inum)
    stack = [(root, filesystem.mount.rstrip(b"/"), frozenset({root}), False)]
    while stack:
        inode, parent, ancestors, orphan_parent = stack.pop()
        try:
            directory = fs.open_dir(inode=inode)
        except OSError as error:
            issues.report(f"Cannot open directory {origin}:{parent!r} (inode {inode})", error)
            continue
        iterator = iter(directory)
        while True:
            try:
                item = next(iterator)
            except StopIteration:
                break
            except OSError as error:
                issues.report(f"Cannot enumerate directory {origin}:{parent!r}", error)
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
                issues.report(f"Cannot read directory entry below {origin}:{parent!r}", error)


def content_chunks(
    fs: pytsk3.FS_Info, inode: int, size: int, *, recover_deleted: bool = False,
) -> Iterator[bytes]:
    if size < 0:
        raise OSError(f"Invalid negative size for inode {inode}: {size}")
    file = fs.open_meta(inode=inode)
    if not file.info.meta or (
        not recover_deleted and not file.info.meta.flags & pytsk3.TSK_FS_META_FLAG_ALLOC
    ):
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


def log_working_copies(
    filesystem: FileSystem, entry: Entry, output: Path, manifest,
) -> list[Path]:
    if not entry.path.endswith(b".zip"):
        return [extract_log(filesystem, entry, output, manifest)]
    name = decode_bytes(entry.path.rsplit(b"/", 1)[-1])
    relative = Path(f"fs-{filesystem.offset}") / name
    raw = output / "Logs" / "raw" / relative
    raw.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    with raw.open("xb") as target:
        for block in content_chunks(filesystem.fs, entry.inode, entry.size):
            target.write(block)
            digest.update(block)
    manifest.writerow([relative.as_posix(), digest.hexdigest()])
    paths = []
    with zipfile.ZipFile(raw) as archive:
        for index, member in enumerate(archive.infolist()):
            if member.is_dir():
                continue
            # Never materialize archive-controlled paths.
            working = output / "Logs" / "utf8" / relative / f"{name}.member-{index}.log"
            working.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source, working.open("xb") as target:
                converted = utf8_copy(source, target)
            if converted:
                LOG.warning("%s:%s: %d lines decoded as Latin-1", relative, member.filename, converted)
            paths.append(working)
    return paths


class RecordWriter:
    """Stream consistent CSV and JSON arrays, including empty result sets."""

    def __init__(self, base: Path, fields: list[str], formats: tuple[str, ...]):
        base.parent.mkdir(parents=True, exist_ok=True)
        self.resources = ExitStack()
        self.json = None
        self.csv = None
        self.first = True
        try:
            if "csv" in formats:
                target = self.resources.enter_context(
                    base.with_suffix(".csv").open("x", encoding="utf-8", newline="")
                )
                self.csv = csv.DictWriter(target, fieldnames=fields)
                self.csv.writeheader()
            if "json" in formats:
                self.json = self.resources.enter_context(
                    base.with_suffix(".json").open("x", encoding="utf-8")
                )
                self.json.write("[")
        except OSError:
            self.resources.close()
            raise

    def write(self, record: dict) -> None:
        if self.csv is not None:
            self.csv.writerow({
                key: json.dumps(value, ensure_ascii=True) if isinstance(value, (dict, list)) else value
                for key, value in record.items()
            })
        if self.json is not None:
            self.json.write(("\n" if self.first else ",\n") + json.dumps(record, ensure_ascii=True))
            self.first = False

    def close(self) -> None:
        try:
            if self.json is not None:
                self.json.write("\n]\n")
        finally:
            self.resources.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def utc_timestamp(epoch: int) -> str | None:
    if epoch <= 0:
        return None
    try:
        return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")
    except (OSError, OverflowError, ValueError):
        LOG.warning("Unavailable out-of-range evidence timestamp: %s", epoch)
        return None


class YaraScanner:
    def __init__(self, rules_dir: Path, output: Path):
        try:
            import yara
            import pyzipper
        except ImportError as error:
            raise RuntimeError("YARA requires: pip install -r requirements-yara.txt") from error
        self.yara = yara
        self.pyzipper = pyzipper
        files = sorted(rules_dir.glob("*.yar"))
        if not files:
            raise ValueError(f"No .yar rules found in {rules_dir}")
        self.sources = {f"rules_{index}": str(path.resolve()) for index, path in enumerate(files)}
        try:
            self.rules = yara.compile(filepaths=self.sources, externals={
                "filename": "", "filepath": "", "extension": "", "filetype": "",
            })
        except yara.Error as error:
            raise ValueError(f"Cannot compile YARA rules: {error}") from error
        self.output = output / "YARA"
        self.output.mkdir()
        self.writer = RecordWriter(self.output / "Matches", [
            "Path", "Image", "ImageRole", "OffsetBytes", "Inode", "Status",
            "LastAccessTime", "LastModificationTime", "LastChangeTime", "CreationTime",
            "SHA1", "SHA256", "Rule", "Namespace", "RuleSource", "Author", "Metadata", "Archive",
        ], ("json", "csv"))
        self.scanned = 0

    def scan(self, filesystem: FileSystem, entry: Entry) -> None:
        if entry.reallocated:
            LOG.warning("YARA skipped reallocated deleted name: %s:%r", filesystem.image, entry.path)
            return
        path = decode_bytes(entry.path)
        filename = path.rsplit("/", 1)[-1]
        # All content, including large files, is scanned from temporary disk, not RAM.
        with tempfile.TemporaryDirectory(prefix="netscaler-yara-") as directory:
            temporary = Path(directory) / "evidence"
            sha1 = hashlib.sha1(usedforsecurity=False)
            sha256 = hashlib.sha256()
            with temporary.open("xb") as target:
                chunks = (
                    content_chunks(filesystem.fs, entry.inode, entry.size)
                    if entry.allocated else
                    content_chunks(filesystem.fs, entry.inode, entry.size, recover_deleted=True)
                )
                for block in chunks:
                    target.write(block)
                    sha1.update(block)
                    sha256.update(block)
            try:
                matches = self.rules.match(str(temporary), externals={
                    "filename": filename, "filepath": path,
                    "extension": Path(filename).suffix.lstrip("."), "filetype": "",
                }, timeout=120)
            except self.yara.Error as error:
                raise OSError(f"YARA scan failed for {path}: {error}") from error
            self.scanned += 1
            if not matches:
                return
            safe_name = re.sub(r'[\\/:*?"<>|\x00-\x1f\x7f]', "_", filename).strip(". ")
            safe_name = safe_name.encode("utf-8")[:120].decode("utf-8", errors="ignore") or "file"
            name = f"{safe_name}_{sha256.hexdigest()}"
            image_id = hashlib.sha256(filesystem.image.encode()).hexdigest()[:16]
            relative = Path(image_id) / f"fs-{filesystem.offset}" / str(entry.inode) / f"{name}.zip"
            archive = self.output / relative
            archive.parent.mkdir(parents=True, exist_ok=True)
            if not archive.exists():
                try:
                    with self.pyzipper.AESZipFile(
                        archive, "x", compression=zipfile.ZIP_DEFLATED,
                        encryption=self.pyzipper.WZ_AES,
                    ) as target:
                        target.setpassword(b"infected")
                        target.write(temporary, arcname=name)
                except (OSError, RuntimeError, ValueError):
                    archive.unlink(missing_ok=True)
                    raise
            for match in matches:
                self.writer.write({
                    "Path": path, "Image": filesystem.image, "ImageRole": filesystem.role,
                    "OffsetBytes": filesystem.offset, "Inode": entry.inode,
                    "Status": "Allocated" if entry.allocated else "Deleted",
                    "LastAccessTime": utc_timestamp(entry.atime),
                    "LastModificationTime": utc_timestamp(entry.mtime),
                    "LastChangeTime": utc_timestamp(entry.ctime),
                    "CreationTime": utc_timestamp(entry.crtime),
                    "SHA1": sha1.hexdigest(), "SHA256": sha256.hexdigest(),
                    "Rule": match.rule, "Namespace": match.namespace,
                    "RuleSource": self.sources[match.namespace],
                    "Author": match.meta.get("author"), "Metadata": match.meta,
                    "Archive": relative.as_posix(),
                })

    def close(self) -> None:
        self.writer.close()
        LOG.info("YARA scanned %d regular file entries; results: %s", self.scanned, self.output)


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
    *, scanner: YaraScanner | None = None, formats: tuple[str, ...] = (),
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
        log_records = resources.enter_context(RecordWriter(log_dir / "Records", [
            "Image", "ImageRole", "OffsetBytes", "Path", "Member", "LineNumber", "Text",
        ], formats)) if formats else None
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
                    if scanner is not None and entry.regular:
                        try:
                            scanner.scan(filesystem, entry)
                        except (OSError, RuntimeError, ValueError) as error:
                            issues.report(
                                f"Cannot YARA scan {filesystem.image}:{entry.path!r} "
                                f"(offset {filesystem.offset}, inode {entry.inode})", error,
                            )
                    if not entry.allocated or not entry.regular or entry.orphan:
                        continue
                    if LOG_PATTERN.fullmatch(entry.path):
                        try:
                            copies = log_working_copies(filesystem, entry, output, manifest)
                            log_paths.extend(copies)
                            if log_records is not None:
                                members = [""]
                                if entry.path.endswith(b".zip"):
                                    raw = output / "Logs" / "raw" / f"fs-{filesystem.offset}" / decode_bytes(entry.path.rsplit(b"/", 1)[-1])
                                    with zipfile.ZipFile(raw) as archive:
                                        members = [member.filename for member in archive.infolist() if not member.is_dir()]
                                for working, member in zip(copies, members):
                                    with working.open(encoding="utf-8", newline="") as source:
                                        for number, text in enumerate(source, 1):
                                            log_records.write({
                                                "Image": filesystem.image, "ImageRole": filesystem.role,
                                                "OffsetBytes": filesystem.offset, "Path": decode_bytes(entry.path),
                                                "Member": member, "LineNumber": number, "Text": text,
                                            })
                        except (OSError, EOFError, RuntimeError, zipfile.BadZipFile, zlib.error) as error:
                            issues.report(
                                f"Cannot extract/decompress log {filesystem.image}:{entry.path!r} "
                                f"(offset {filesystem.offset}, inode {entry.inode})", error,
                            )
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
                                issues.report(
                                    f"Cannot hash {filesystem.image}:{entry.path!r} "
                                    f"(offset {filesystem.offset}, inode {entry.inode})", error,
                                )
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
        connection.execute("CREATE OR REPLACE TABLE Logs (LogFile VARCHAR, LineNumber BIGINT, Line VARCHAR)")
        query = (ROOT / "Queries" / "Logs.sql").read_text(encoding="utf-8-sig")
        connection.execute(query[query.index("CREATE OR REPLACE VIEW LogPoisoning"):])
    hits = connection.execute("SELECT COUNT(*) FROM LogPoisoning").fetchone()[0]
    LOG.info("%d log files imported; %d suspicious lines (LogPoisoning view)", len(logs), hits)
    coverage = connection.execute("""
        SELECT regexp_extract(Path, '^/var/log/([a-z-]+[.]log)', 1),
               MIN(LastModificationTime), MAX(LastModificationTime), COUNT(*)
        FROM NetScaler
        WHERE Status = 'Allocated' AND Type = 'Regular File'
          AND regexp_matches(Path, '^/var/log/(ns[.]log|http[a-z-]*[.]log)([.][0-9]+)?([.](gz|zip))?$')
        GROUP BY 1 ORDER BY 1
    """).fetchall()
    for name, oldest, newest, count in coverage:
        LOG.warning("Local %s coverage (file mtimes): %s to %s UTC (%d files)",
                    name, oldest, newest, count)
    LOG.warning("Log coverage is limited to retained files, not proof of historical absence")


def timeline_query(
    start: date | None, end: date | None, *, provenance: bool = False,
) -> tuple[str, list[int]]:
    conditions = []
    parameters = []
    if start:
        conditions.append("Epoch >= ?")
        parameters.append(int(datetime.combine(start, time(), timezone.utc).timestamp()))
    if end:
        conditions.append("Epoch < ?")
        parameters.append(int(datetime.combine(end + timedelta(days=1), time(), timezone.utc).timestamp()))
    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    origins = ", Image, ImageRole, OffsetBytes" if provenance else ""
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
            SELECT EntryId, Epoch, Bytes, Mode, UID, GID, Inode, Path, LinkTarget, Status{origins},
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
                           WHEN 'Deleted (Reallocated)' THEN ' (deleted-realloc)' ELSE '' END{origins}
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


def export_timeline(
    connection, output: Path, start: date | None, end: date | None, *, provenance: bool = False,
) -> None:
    query, parameters = timeline_query(start, end, provenance=provenance)
    titles = TIMELINE_HEADER + (["Image", "ImageRole", "OffsetBytes"] if provenance else [])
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
        sheet.auto_filter.ref = f"A1:{'K' if provenance else 'H'}{count + 1}"
        header = []
        for title in titles:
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
        writer.writerow(titles)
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


def export_query(connection, query: str, target: Path, formats: tuple[str, ...], parameters=None) -> None:
    connection.execute(query, parameters or [])
    fields = [column[0] for column in connection.description]
    with RecordWriter(target, fields, formats) as writer:
        while rows := connection.fetchmany(4096):
            for row in rows:
                writer.write({
                    key: value.isoformat() + "Z" if isinstance(value, datetime) else value
                    for key, value in zip(fields, row)
                })


def export_collected(connection, output: Path, formats: tuple[str, ...]) -> None:
    relations = connection.execute(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main' ORDER BY table_name"
    ).fetchall()
    for (name,) in relations:
        export_query(connection, f'SELECT * FROM "{name.replace(chr(34), chr(34) * 2)}"',
                     output / "Exports" / name, formats)


def export_reports(output: Path, formats: tuple[str, ...], issues: Issues) -> None:
    with RecordWriter(output / "Diagnostics", ["Context", "Error"], formats) as writer:
        for record in issues.records:
            writer.write(record)
    if "json" in formats:
        for path in sorted(output.rglob("*.csv")):
            if path.with_suffix(".json").exists():
                continue
            with path.open(encoding="utf-8-sig", newline="") as source:
                reader = csv.DictReader(source)
                with RecordWriter(path.with_suffix(""), reader.fieldnames or [], ("json",)) as writer:
                    for record in reader:
                        writer.write(record)
    for path in sorted(output.rglob("*.json")):
        if path.parent.name not in ("mmls", "fsstat") or "csv" not in formats:
            continue
        report = json.loads(path.read_text(encoding="utf-8"))
        records = report.pop("partitions", None)
        rows = [{**report, **record} for record in records] if records is not None else [report]
        fields = list(rows[0]) if rows else list(report)
        with RecordWriter(path.with_suffix(""), fields, ("csv",)) as writer:
            for record in rows:
                writer.write(record)


def export_transcript(output: Path, formats: tuple[str, ...]) -> None:
    for handler in LOG.handlers:
        handler.flush()
    with RecordWriter(output / "Transcript", ["LineNumber", "Text"], formats) as writer:
        with (output / "Transcript.txt").open(encoding="utf-8", newline="") as source:
            for number, text in enumerate(source, 1):
                writer.write({"LineNumber": number, "Text": text})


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
    result.add_argument("path", nargs="?", type=Path, help="VMDK descriptor, sparse VMDK, flat extent, or RAW UFS image")
    result.add_argument("--ramdisk", type=Path, help="RAM disk image, treated as the root filesystem; requires --persistent-disk")
    result.add_argument("--persistent-disk", type=Path, help="Persistent disk image; requires --ramdisk")
    result.add_argument("--output-dir", type=Path, default=Path.cwd(), help="Output base directory (default: current directory)")
    result.add_argument("--hash", action="store_true", help="Hash allocated, non-orphan regular files with MD5 and SHA256")
    result.add_argument("--start-date", type=parse_date, help="Inclusive UTC timeline start (YYYY-MM-DD)")
    result.add_argument("--end-date", type=parse_date, help="Inclusive UTC timeline end (YYYY-MM-DD)")
    result.add_argument("--ui", action="store_true", help="Install/start DuckDB UI after analysis (internet may be required)")
    result.add_argument("--yara", nargs="?", choices=("Y", "N"), type=str.upper, const="Y", default="N",
                        help="Scan every readable regular file with YARA (default: N)")
    result.add_argument("--yara-rules", type=Path, default=ROOT / "YARA", help="Directory containing .yar rules")
    result.add_argument("--json", action="store_true", help="Additionally export all collected records as JSON")
    result.add_argument("--csv", action="store_true", help="Additionally export all collected records as CSV")
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = parser()
    args = arguments.parse_args(argv)
    if args.start_date and args.end_date and args.start_date > args.end_date:
        arguments.error("--start-date must be on or before --end-date")
    paired = args.ramdisk is not None or args.persistent_disk is not None
    if paired and (args.path is not None or not args.ramdisk or not args.persistent_disk):
        arguments.error("Supply either PATH or both --ramdisk and --persistent-disk")
    if not paired and args.path is None:
        arguments.error("Supply PATH or both --ramdisk and --persistent-disk")
    inputs = [("ramdisk", args.ramdisk), ("persistent", args.persistent_disk)] if paired else [("image", args.path)]
    for role, path in inputs:
        if not path.is_file():
            arguments.error(f"{role} image not found: {path}")
    if paired and args.ramdisk.resolve() == args.persistent_disk.resolve():
        arguments.error("RAM disk and persistent disk must be different image files")
    formats = tuple(name for name in ("json", "csv") if getattr(args, name))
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
        LOG.info("Python %s; TSK %s; libvmdk %s; DuckDB %s",
                 sys.version.split()[0], pytsk3.get_version(), pyvmdk.get_version(), duckdb.__version__)
        issues = Issues()
        with ExitStack() as resources:
            scanner = YaraScanner(args.yara_rules, output) if args.yara == "Y" else None
            if scanner is not None:
                resources.callback(scanner.close)
            filesystems = []
            for role, path in inputs:
                path = path.resolve()
                LOG.info("Evidence (%s): %s (read-only)", role, path)
                image = open_image(path)
                resources.callback(image.close)
                if image.get_size() % 512:
                    LOG.warning("Logical image size is not a multiple of 512; check for SSH Done Markers/padding. Evidence will not be modified")
                reports = output / "Images" / role if paired else output
                reports.mkdir(parents=True, exist_ok=True)
                detected = discover_filesystems(image, reports)
                if role == "ramdisk":
                    if len(detected) != 1 or detected[0].offset != 0:
                        raise ValueError("--ramdisk must contain one RAW UFS root filesystem at offset zero")
                    detected[0].mount = b"/"
                for filesystem in detected:
                    filesystem.image, filesystem.role = str(path), role
                    stats_path = reports / "fsstat" / f"fsstat-{filesystem.offset}.json"
                    stats = json.loads(stats_path.read_text(encoding="utf-8"))
                    stats.update({
                        "image": str(path), "image_role": role,
                        "recorded_mount_point": stats["mount_point"],
                        "mount_point": decode_bytes(filesystem.mount or b"/"),
                    })
                    stats_path.write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
                for report_path in (reports / "mmls").glob("*.json"):
                    report = json.loads(report_path.read_text(encoding="utf-8"))
                    report.update({"image": str(path), "image_role": role})
                    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
                filesystems.extend(detected)
            database_dir = output / "Timeline" / "DuckDB" / "Database"
            database_dir.mkdir(parents=True)
            database = database_dir / "Bodyfile.duckdb"
            connection = resources.enter_context(duckdb.connect(str(database)))
            for index, filesystem in enumerate(filesystems):
                work = output if len(filesystems) == 1 else (
                    output / "Images" / filesystem.role / f"fs-{filesystem.offset}"
                )
                work.mkdir(parents=True, exist_ok=True)
                body, hashes, logs = process_files(
                    [filesystem], work, args.hash, issues, scanner=scanner, formats=formats,
                )
                import_database(connection, body, hashes, logs)
                for table in ("NetScaler", "Logs"):
                    connection.execute(f"ALTER TABLE {table} ADD COLUMN Image VARCHAR")
                    connection.execute(f"ALTER TABLE {table} ADD COLUMN ImageRole VARCHAR")
                    connection.execute(f"ALTER TABLE {table} ADD COLUMN OffsetBytes BIGINT")
                    connection.execute(
                        f"UPDATE {table} SET Image = ?, ImageRole = ?, OffsetBytes = ?",
                        [filesystem.image, filesystem.role, filesystem.offset],
                    )
                    if index == 0:
                        connection.execute(f"CREATE TABLE Collected{table} AS SELECT * FROM {table}")
                    else:
                        connection.execute(f"INSERT INTO Collected{table} SELECT * FROM {table}")
            for table in ("NetScaler", "Logs"):
                connection.execute(f"CREATE OR REPLACE TABLE {table} AS SELECT * FROM Collected{table}")
                connection.execute(f"DROP TABLE Collected{table}")
            body_sql = (ROOT / "Queries" / "Bodyfile.sql").read_text(encoding="utf-8-sig")
            view = body_sql[body_sql.index("CREATE OR REPLACE VIEW Timeline"):]
            connection.execute(view.replace(", Path, FileName", ", Image, ImageRole, OffsetBytes, Path, FileName"))
            log_sql = (ROOT / "Queries" / "Logs.sql").read_text(encoding="utf-8-sig")
            view = log_sql[log_sql.index("CREATE OR REPLACE VIEW LogPoisoning"):]
            connection.execute(view.replace("        LogFile,", "        Image, ImageRole, OffsetBytes, LogFile,"))
            export_timeline(connection, output, args.start_date, args.end_date, provenance=paired)
            if formats:
                export_collected(connection, output, formats)
                query, params = timeline_query(args.start_date, args.end_date, provenance=True)
                # Alias mactime's computed columns for useful structured field names.
                aliases = TIMELINE_HEADER + ["Image", "ImageRole", "OffsetBytes"]
                columns = ", ".join('"' + name + '"' for name in aliases)
                export_query(connection, f"SELECT * FROM ({query}) AS t({columns})",
                             output / "Timeline" / "Timeline", formats, params)
                export_reports(output, formats, issues)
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
            try:
                if formats:
                    export_transcript(output, formats)
            except OSError as error:
                LOG.error("Cannot export final transcript: %s", error)
                raise
            finally:
                LOG.removeHandler(handler)
                handler.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    sys.exit(main())
