"""Synthetic evidence only.

The small gzip fixtures were created with NetBSD makefs 20190105, FFS versions
1/2, 8 MiB, from synthetic files, hardlinks and a symlink. The UFS2 superblock
was mirrored from 8 KiB to FreeBSD's 64 KiB location; last_mnt is /var.
Tests expand them locally and construct disk labels and VMDKs in temporary
directories. No forensic executables or Perl are needed to run the tests.
"""

from contextlib import contextmanager
import csv
from datetime import date
import gzip
import hashlib
import io
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

import duckdb
from openpyxl import load_workbook
import pytsk3

_MODULE_SPEC = importlib.util.spec_from_file_location(
    "get_netscaler_timeline", Path(__file__).parents[1] / "Get-NetScalerTimeline.py"
)
app = importlib.util.module_from_spec(_MODULE_SPEC)
sys.modules[_MODULE_SPEC.name] = app
_MODULE_SPEC.loader.exec_module(app)


FIXTURES = Path(__file__).parent / "fixtures"


def fixture(version=2):
    return gzip.decompress((FIXTURES / f"ufs{version}.img.gz").read_bytes())


def write_descriptor(path, extents, parent=None, cid="12345678"):
    lines = [
        "# Disk DescriptorFile", "version=1", f"CID={cid}",
        f"parentCID={parent[1] if parent else 'ffffffff'}",
        'createType="twoGbMaxExtentFlat"',
    ]
    if parent:
        lines.append(f'parentFileNameHint="{parent[0]}"')
    lines.extend(["", "# Extent description"])
    for filename, sectors, offset in extents:
        lines.append(f'RW {sectors} FLAT "{filename}" {offset}')
    path.write_text("\n".join(lines) + "\n\n# The Disk Data Base\n#DDB\n", encoding="ascii")


def partitioned_image(raw, *, absolute=False, standalone=False):
    slice_start = 0 if standalone else 63
    relative_start = 2048
    fs_start = slice_start + relative_start
    disk = bytearray(fs_start * 512 + len(raw) + 512)
    if not standalone:
        struct.pack_into(
            "<B3sB3sII", disk, 446, 0, b"\0" * 3, 0xA5,
            b"\0" * 3, slice_start, len(disk) // 512 - slice_start,
        )
        disk[510:512] = b"\x55\xaa"
    label = memoryview(disk)[(slice_start + 1) * 512:(slice_start + 2) * 512]
    struct.pack_into("<I", label, 0, 0x82564557)
    struct.pack_into("<I", label, 40, 512)
    struct.pack_into("<I", label, 132, 0x82564557)
    struct.pack_into("<H", label, 138, 3)
    struct.pack_into(
        "<IIIBBH", label, 148, len(raw) // 512,
        fs_start if absolute else relative_start, 1024, 7, 8, 0,
    )
    struct.pack_into("<IIIBBH", label, 180, len(disk) // 512, 0, 0, 0, 0, 0)
    checksum = 0
    for offset in range(0, 148 + 3 * 16, 2):
        checksum ^= struct.unpack_from("<H", label, offset)[0]
    struct.pack_into("<H", label, 136, checksum)
    disk[fs_start * 512:fs_start * 512 + len(raw)] = raw
    return bytes(disk), fs_start * 512


def write_sparse(path, raw, *, parent=None, changed_grains=None):
    """Build a minimal hosted-sparse disk with one grain table."""
    grain_size = 128 * 512
    data = bytearray(grain_size)
    data[:4] = b"KDMV"
    struct.pack_into(
        "<IIQQQQIQQQ", data, 4,
        1, 1, len(raw) // 512, 128, 1, 2, 512, 0, 3, 128,
    )
    data[73:77] = b"\n \r\n"
    descriptor = (
        '# Disk DescriptorFile\nversion=1\nCID=87654321\n'
        f"parentCID={parent[1] if parent else 'ffffffff'}\n"
        'createType="monolithicSparse"\n'
    )
    if parent:
        descriptor += f'parentFileNameHint="{parent[0]}"\n'
    descriptor += (
        f'\n# Extent description\nRW {len(raw) // 512} SPARSE "{path.name}"\n'
        '\n# The Disk Data Base\n#DDB\n'
    )
    encoded = descriptor.encode("ascii")
    data[512:512 + len(encoded)] = encoded
    struct.pack_into("<I", data, 3 * 512, 4)
    for index in range(len(raw) // grain_size):
        grain = raw[index * grain_size:(index + 1) * grain_size]
        if changed_grains is not None and index not in changed_grains:
            continue
        if any(grain):
            struct.pack_into("<I", data, 4 * 512 + index * 4, len(data) // 512)
            data.extend(grain)
    path.write_bytes(data)


class NativeImageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    @contextmanager
    def opened(self, path):
        image = app.open_image(path)
        try:
            yield image
        finally:
            image.close()

    def test_raw_ufs1_and_ufs2_mounts_symlinks_and_native_reads(self):
        for version in (1, 2):
            with self.subTest(version=version):
                path = self.root / f"ufs{version}.img"
                path.write_bytes(fixture(version))
                output = self.root / f"out{version}"
                output.mkdir()
                with self.opened(path) as image:
                    systems = app.discover_filesystems(image, output)
                    self.assertEqual([(fs.offset, fs.mount) for fs in systems], [(0, b"/var")])
                    issues = app.Issues()
                    entries = {e.path: e for e in app.walk_entries(systems[0], issues)}
                    sample = entries[b"/var/sample.txt"]
                    self.assertEqual(sample.inode, entries[b"/var/hardlink"].inode)
                    self.assertEqual(entries[b"/var/link"].link, b"sample.txt")
                    self.assertTrue(entries[b"/var/$OrphanFiles"].orphan)
                    self.assertIn(b"/var/pipe|name.txt", entries)
                    self.assertIn(b"/var/latin-\xe9.txt", entries)
                    self.assertIn(b"/var/control-\n\x1f.txt", entries)
                    self.assertEqual(
                        b"".join(app.content_chunks(systems[0].fs, sample.inode, sample.size)),
                        b"synthetic evidence\n",
                    )
                    self.assertEqual(issues.count, 0)

    def test_mbr_bsd_relative_absolute_and_standalone_labels(self):
        raw = fixture()
        for absolute, standalone in ((False, False), (True, False), (False, True)):
            with self.subTest(absolute=absolute, standalone=standalone):
                data, expected_offset = partitioned_image(raw, absolute=absolute, standalone=standalone)
                path = self.root / f"disk-{absolute}-{standalone}.img"
                path.write_bytes(data)
                output = self.root / f"out-{absolute}-{standalone}"
                output.mkdir()
                with self.opened(path) as image:
                    systems = app.discover_filesystems(image, output)
                    self.assertEqual(
                        [(fs.offset, fs.mount) for fs in systems], [(expected_offset, b"/var")]
                    )

    def test_partition_root_mount_is_not_replaced_with_fallback(self):
        raw = bytearray(fixture(1))
        raw[8192 + 212:8192 + 212 + 512] = b"/" + b"\0" * 511
        disk, _ = partitioned_image(raw)
        path = self.root / "root.img"
        path.write_bytes(disk)
        output = self.root / "out"
        output.mkdir()
        with self.opened(path) as image:
            systems = app.discover_filesystems(image, output)
            self.assertEqual(systems[0].mount, b"/")
            entries = list(app.walk_entries(systems[0], app.Issues()))
            self.assertIn(b"/sample.txt", [entry.path for entry in entries])

    def test_vmdk_split_extents_are_read_logically(self):
        raw = fixture()
        split = len(raw) // 2
        (self.root / "first-flat.vmdk").write_bytes(raw[:split])
        (self.root / "second-flat.vmdk").write_bytes(raw[split:])
        descriptor = self.root / "disk.vmdk"
        write_descriptor(descriptor, [
            ("first-flat.vmdk", split // 512, 0),
            ("second-flat.vmdk", (len(raw) - split) // 512, 0),
        ])
        with self.opened(descriptor) as image:
            self.assertIsInstance(image, app.VmdkImage)
            self.assertEqual(image.get_size(), len(raw))
            self.assertEqual(image.read(split - 16, 32), raw[split - 16:split + 16])
            self.assertEqual(image.read(0, len(raw)), raw)
            output = self.root / "out"
            output.mkdir()
            self.assertEqual(app.discover_filesystems(image, output)[0].mount, b"/var")

    def test_nonzero_extent_offsets_are_rejected_rather_than_misread(self):
        descriptor = self.root / "offset.vmdk"
        write_descriptor(descriptor, [("flat.vmdk", 16384, 1)])
        with self.assertRaisesRegex(ValueError, "Nonzero VMDK extent offsets"):
            app.open_image(descriptor)

    def test_sparse_vmdk_and_snapshot_resolve_parent_content(self):
        raw = fixture()
        parent = self.root / "parent.vmdk"
        (self.root / "parent-flat.vmdk").write_bytes(raw)
        write_descriptor(parent, [("parent-flat.vmdk", len(raw) // 512, 0)])
        for snapshot in (False, True):
            with self.subTest(snapshot=snapshot):
                path = self.root / f"sparse-{snapshot}.vmdk"
                if snapshot:
                    modified = raw.replace(b"synthetic evidence\n", b"modified evidence!\n")
                    grain = raw.index(b"synthetic evidence\n") // (128 * 512)
                    write_sparse(path, modified, parent=("parent.vmdk", "12345678"),
                                 changed_grains={grain})
                    expected = modified
                else:
                    write_sparse(path, raw)
                    expected = raw
                with self.opened(path) as image:
                    self.assertEqual(image.get_size(), len(expected))
                    self.assertEqual(image.read(0, len(expected)), expected)
                    output = self.root / f"out-{snapshot}"
                    output.mkdir()
                    systems = app.discover_filesystems(image, output)
                    self.assertEqual(systems[0].mount, b"/var")

    def test_descriptorless_flat_vmdk_uses_raw_reader(self):
        path = self.root / "disk-flat.vmdk"
        raw = fixture(1)
        path.write_bytes(raw)
        with self.opened(path) as image:
            self.assertNotIsInstance(image, app.VmdkImage)
            self.assertEqual(image.read(8192, 1536), raw[8192:8192 + 1536])

    def test_missing_vmdk_extent_is_an_error_not_raw_fallback(self):
        path = self.root / "missing.vmdk"
        write_descriptor(path, [("missing-flat.vmdk", 16384, 0)])
        with self.assertRaisesRegex(OSError, "extent"):
            app.open_image(path)

    def test_vmdk_parent_chain_validation(self):
        path = self.root / "child.vmdk"
        write_descriptor(path, [("child-flat.vmdk", 16384, 0)],
                         parent=("missing.vmdk", "12345678"))
        with self.assertRaisesRegex(FileNotFoundError, "parent not found"):
            app.open_image(path)
        write_descriptor(path, [("child-flat.vmdk", 16384, 0)],
                         parent=("child.vmdk", "12345678"))
        with self.assertRaisesRegex(ValueError, "Cyclic VMDK"):
            app.open_image(path)
        (self.root / "parent-flat.vmdk").write_bytes(fixture())
        write_descriptor(self.root / "parent.vmdk", [("parent-flat.vmdk", 16384, 0)])
        write_descriptor(path, [("child-flat.vmdk", 16384, 0)],
                         parent=("parent.vmdk", "87654321"))
        with self.assertRaisesRegex(ValueError, "CID mismatch"):
            app.open_image(path)

    def test_cli_pipeline_preserves_evidence_database_and_exports(self):
        image = self.root / "evidence.img"
        raw = fixture()
        image.write_bytes(raw)
        with self.assertLogs("netscaler", level="WARNING"):
            result = app.main([str(image), "--output-dir", str(self.root), "--hash",
                               "--start-date", "2023-11-14", "--end-date", "2023-11-14"])
        self.assertEqual(result, 0)
        self.assertEqual(image.read_bytes(), raw)
        output = next((self.root / "Get-NetScalerTimeline").iterdir())
        database = output / "Timeline/DuckDB/Database/Bodyfile.duckdb"
        with duckdb.connect(str(database), read_only=True) as connection:
            sample = connection.execute(
                "SELECT MD5, SHA256, LastModificationTime FROM NetScaler WHERE Path = '/var/sample.txt'"
            ).fetchone()
            self.assertEqual(sample[0], hashlib.md5(b"synthetic evidence\n").hexdigest())
            self.assertEqual(sample[1], hashlib.sha256(b"synthetic evidence\n").hexdigest())
            self.assertEqual(sample[2].isoformat(), "2023-11-14T22:13:20")
            self.assertEqual(connection.execute(
                "SELECT LinkTarget FROM NetScaler WHERE Path = '/var/link'"
            ).fetchone(), ("sample.txt",))
            for path in ("/var/pipe|name.txt", "/var/latin-\xe9.txt", r"/var/control-\x0a\x1f.txt"):
                self.assertEqual(connection.execute(
                    "SELECT COUNT(*) FROM NetScaler WHERE Path = ?", [path]
                ).fetchone()[0], 1)
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM NetScaler WHERE Orphan AND MD5 IS NOT NULL"
            ).fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM LogPoisoning").fetchone()[0], 1)
            self.assertIn("invalid \xff", connection.execute(
                "SELECT Line FROM Logs WHERE Line LIKE '%invalid%'"
            ).fetchone()[0])
            self.assertGreater(connection.execute("SELECT COUNT(*) FROM Timeline").fetchone()[0], 10)
        with (output / "Logs/SHA256.csv").open(newline="", encoding="utf-8") as source:
            manifest = list(csv.DictReader(source))
        self.assertEqual(len(manifest), 2)
        for record in manifest:
            content = (output / "Logs/raw" / record["File"]).read_bytes()
            self.assertEqual(hashlib.sha256(content).hexdigest(), record["Hash"])
        self.assertEqual(
            (output / "Logs/raw/fs-0/ns.log").read_bytes(), b"Nov 14 normal log\nNov 14 invalid \xff\n"
        )
        self.assertEqual(
            gzip.decompress((output / "Logs/raw/fs-0/httpaccess.log.0.gz").read_bytes()),
            (output / "Logs/utf8/fs-0/httpaccess.log.0.gz").read_bytes(),
        )
        with (output / "Timeline/2-mactime-timeline.csv").open(newline="", encoding="utf-8") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(len(rows), 10)
        self.assertTrue(all(row["Date"] == "2023-11-14T22:13:20Z" for row in rows))
        book = load_workbook(output / "Timeline/NetScalerTimeline.xlsx", read_only=True)
        try:
            sheet = book["Timeline"]
            values = list(sheet.values)
            self.assertEqual(values[0], tuple(app.TIMELINE_HEADER))
            self.assertEqual(len(values), len(rows) + 1)
            self.assertTrue(all(cell.data_type == "s" for row in sheet for cell in row))
        finally:
            book.close()
        self.assertIn("Analysis complete", (output / "Transcript.txt").read_text())

    def test_partitioned_vmdk_runs_full_pipeline_with_quoted_output_path(self):
        raw, _ = partitioned_image(fixture(1))
        (self.root / "disk-flat.vmdk").write_bytes(raw)
        descriptor = self.root / "disk.vmdk"
        write_descriptor(descriptor, [("disk-flat.vmdk", len(raw) // 512, 0)])
        case = self.root / "case's evidence"
        with self.assertLogs("netscaler", level="WARNING"):
            self.assertEqual(app.main([
                str(descriptor), "--output-dir", str(case), "--hash",
            ]), 0)
        output = next((case / "Get-NetScalerTimeline").iterdir())
        with duckdb.connect(str(output / "Timeline/DuckDB/Database/Bodyfile.duckdb")) as connection:
            self.assertEqual(connection.execute(
                "SELECT SHA256 FROM NetScaler WHERE Path = '/var/sample.txt'"
            ).fetchone(), (hashlib.sha256(b"synthetic evidence\n").hexdigest(),))
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM LogPoisoning").fetchone()[0], 1)

    def test_empty_logs_hashes_and_unique_run_directories(self):
        image = self.root / "evidence.img"
        image.write_bytes(fixture(1))
        with patch.object(app, "LOG_PATTERN", app.re.compile(b"^never$")):
            for _ in range(2):
                with self.assertLogs("netscaler", level="WARNING"):
                    self.assertEqual(app.main([
                        str(image), "--output-dir", str(self.root),
                        "--start-date", "2030-01-01",
                    ]), 0)
        outputs = list((self.root / "Get-NetScalerTimeline").iterdir())
        self.assertEqual(len(outputs), 2)
        for output in outputs:
            with duckdb.connect(str(output / "Timeline/DuckDB/Database/Bodyfile.duckdb")) as connection:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM Logs").fetchone()[0], 0)
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM LogPoisoning").fetchone()[0], 0)
                self.assertIsNone(connection.execute("SELECT MAX(MD5) FROM NetScaler").fetchone()[0])
            with (output / "Timeline/2-mactime-timeline.csv").open() as source:
                self.assertEqual(len(list(csv.reader(source))), 1)

    def test_invalid_image_failure_is_recorded_in_transcript(self):
        path = self.root / "invalid.img"
        path.write_bytes(b"not an image")
        with self.assertLogs("netscaler", level="ERROR"):
            self.assertEqual(app.main([str(path), "--output-dir", str(self.root), "--json"]), 1)
        transcript = next((self.root / "Get-NetScalerTimeline").glob("*/Transcript.txt"))
        self.assertIn("Analysis failed", transcript.read_text())
        records = json.loads(transcript.with_suffix(".json").read_text())
        self.assertIn("Analysis failed", records[-1]["Text"])

    def test_hash_read_failure_leaves_partial_outputs_and_nonzero_status(self):
        image = self.root / "evidence.img"
        image.write_bytes(fixture(1))
        original_read = app.content_chunks

        def damaged(fs, inode, size):
            if inode == 4:
                raise OSError("synthetic read failure")
            return original_read(fs, inode, size)

        with patch.object(app, "content_chunks", side_effect=damaged), \
             self.assertLogs("netscaler", level="ERROR"):
            result = app.main([str(image), "--output-dir", str(self.root), "--hash"])
        self.assertEqual(result, 2)
        output = next((self.root / "Get-NetScalerTimeline").iterdir())
        self.assertIn("INCOMPLETE", (output / "Transcript.txt").read_text())
        with duckdb.connect(str(output / "Timeline/DuckDB/Database/Bodyfile.duckdb")) as connection:
            self.assertEqual(connection.execute(
                "SELECT MD5, SHA256 FROM NetScaler WHERE Path = '/var/sample.txt'"
            ).fetchone(), (None, None))
        self.assertTrue((output / "Timeline/2-mactime-timeline.csv").exists())

    def test_paired_images_export_provenance_logs_and_distinct_hashes(self):
        ram = self.root / "md0.img"
        persistent = self.root / "da0.img"
        ram.write_bytes(fixture())
        raw = fixture().replace(b"synthetic evidence\n", b"different evidence\n")
        persistent.write_bytes(partitioned_image(raw)[0])
        before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in (ram, persistent)}
        with self.assertLogs("netscaler", level="WARNING"):
            result = app.main([
                "--ramdisk", str(ram), "--persistent-disk", str(persistent),
                "--output-dir", str(self.root), "--hash", "--json", "--csv",
            ])
        self.assertEqual(result, 0)
        output = next((self.root / "Get-NetScalerTimeline").iterdir())
        with duckdb.connect(str(output / "Timeline/DuckDB/Database/Bodyfile.duckdb")) as connection:
            rows = connection.execute(
                "SELECT Path, ImageRole, SHA256 FROM NetScaler WHERE FileName = 'sample.txt' ORDER BY ImageRole"
            ).fetchall()
            self.assertEqual(rows, [
                ("/sample.txt", "ramdisk", hashlib.sha256(b"synthetic evidence\n").hexdigest()),
                ("/var/sample.txt", "persistent", hashlib.sha256(b"different evidence\n").hexdigest()),
            ][::-1])
            self.assertEqual(connection.execute(
                "SELECT DISTINCT ImageRole FROM Timeline ORDER BY ImageRole"
            ).fetchall(), [("persistent",), ("ramdisk",)])
        records = json.loads((output / "Exports/NetScaler.json").read_text())
        self.assertEqual({row["Image"] for row in records}, {str(ram), str(persistent)})
        timeline = json.loads((output / "Timeline/Timeline.json").read_text())
        self.assertEqual({row["ImageRole"] for row in timeline}, {"persistent", "ramdisk"})
        self.assertEqual([row["Date"] for row in timeline], sorted(row["Date"] for row in timeline))
        logs = list(output.glob("Images/*/fs-*/Logs/Records.json"))
        text = [row for path in logs for row in json.loads(path.read_text())]
        self.assertTrue(any("invalid \xff\n" in row["Text"] for row in text))
        self.assertTrue(any(row["Path"].endswith(".gz") for row in text))
        self.assertTrue(list(output.glob("Images/*/fsstat/*.csv")))
        transcript = json.loads((output / "Transcript.json").read_text())
        self.assertIn("Analysis complete:", transcript[-1]["Text"])
        for path, digest in before.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)

    def test_paired_root_filesystems_do_not_cross_assign_hashes(self):
        ram = self.root / "md0.img"
        persistent = self.root / "da0.img"
        ram.write_bytes(fixture())
        raw = bytearray(fixture().replace(b"synthetic evidence\n", b"different evidence\n"))
        raw[65536 + 212:65536 + 217] = b"/\0\0\0\0"
        persistent.write_bytes(raw)
        with patch.object(app, "LOG_PATTERN", app.re.compile(b"^never$")), \
             self.assertLogs("netscaler", level="WARNING") as messages:
            result = app.main([
                "--ramdisk", str(ram), "--persistent-disk", str(persistent),
                "--output-dir", str(self.root), "--hash", "--json",
            ])
        self.assertEqual(result, 0, messages.output)
        output = next((self.root / "Get-NetScalerTimeline").iterdir())
        with duckdb.connect(str(output / "Timeline/DuckDB/Database/Bodyfile.duckdb")) as connection:
            rows = connection.execute(
                "SELECT ImageRole, SHA256 FROM NetScaler WHERE Path = '/sample.txt' ORDER BY ImageRole"
            ).fetchall()
            self.assertEqual(rows, [
                ("persistent", hashlib.sha256(b"different evidence\n").hexdigest()),
                ("ramdisk", hashlib.sha256(b"synthetic evidence\n").hexdigest()),
            ])

    @unittest.skipUnless(importlib.util.find_spec("yara") and importlib.util.find_spec("pyzipper"),
                         "optional YARA dependencies not installed")
    def test_yara_reports_real_hits_and_encrypts_only_matches(self):
        import pyzipper
        image = self.root / "evidence.img"
        image.write_bytes(fixture())
        rules = self.root / "rules"
        rules.mkdir()
        (rules / "test.yar").write_text(
            'rule Synthetic { meta: author = "Test author" '
            'strings: $a = "synthetic evidence" condition: $a and filepath contains "/var/" }'
        )
        with self.assertLogs("netscaler", level="WARNING"):
            self.assertEqual(app.main([
                str(image), "--output-dir", str(self.root), "--yara",
                "--yara-rules", str(rules),
            ]), 0)
        output = next((self.root / "Get-NetScalerTimeline").iterdir()) / "YARA"
        records = json.loads((output / "Matches.json").read_text())
        self.assertGreaterEqual(len(records), 2)
        sample = next(row for row in records if row["Path"] == "/var/sample.txt")
        self.assertEqual(sample["Author"], "Test author")
        self.assertEqual(sample["SHA1"], hashlib.sha1(b"synthetic evidence\n").hexdigest())
        self.assertEqual(sample["CreationTime"], None)
        self.assertEqual(sample["LastModificationTime"], "2023-11-14T22:13:20Z")
        self.assertEqual(sample["Image"], str(image))
        self.assertEqual(len(list(output.rglob("*.zip"))), len({row["Archive"] for row in records}))
        with pyzipper.AESZipFile(output / sample["Archive"]) as archive:
            name, = archive.namelist()
            self.assertEqual(name, f"sample.txt_{sample['SHA256']}")
            with self.assertRaises(RuntimeError):
                archive.read(name)
            archive.setpassword(b"wrong")
            with self.assertRaises(RuntimeError):
                archive.read(name)
            archive.setpassword(b"infected")
            self.assertEqual(archive.read(name), b"synthetic evidence\n")
        self.assertEqual({path.suffix for path in output.rglob("*") if path.is_file()},
                         {".zip", ".csv", ".json"})


def fake_item(name, inode, *, allocated=True, meta_allocated=True, directory=False):
    return SimpleNamespace(info=SimpleNamespace(
        name=SimpleNamespace(
            name=name, meta_addr=inode,
            flags=pytsk3.TSK_FS_NAME_FLAG_ALLOC if allocated else pytsk3.TSK_FS_NAME_FLAG_UNALLOC,
            type=pytsk3.TSK_FS_NAME_TYPE_DIR if directory else pytsk3.TSK_FS_NAME_TYPE_REG,
        ),
        meta=SimpleNamespace(
            flags=pytsk3.TSK_FS_META_FLAG_ALLOC if meta_allocated else pytsk3.TSK_FS_META_FLAG_UNALLOC,
            type=pytsk3.TSK_FS_META_TYPE_DIR if directory else pytsk3.TSK_FS_META_TYPE_REG,
            mode=0o644, uid=0, gid=0, size=1, atime=1, mtime=2, ctime=3, crtime=0, link=None,
        ),
    ))


class EdgeCaseTests(unittest.TestCase):
    def test_zip_log_conversion_keeps_members_and_lines_without_path_traversal(self):
        compressed = io.BytesIO()
        with zipfile.ZipFile(compressed, "w") as archive:
            archive.writestr("../../outside.log", b"first\r\nlast \xe9")
            archive.writestr("/absolute.log", b"second\n")
        entry = app.Entry(b"/var/log/ns.log.0.zip", 3, "r/rrw-r--r--", 0, 0,
                          len(compressed.getvalue()), 1, 2, 3, 0, True, True, False)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with patch.object(app, "walk_entries", return_value=iter([entry])), \
                 patch.object(app, "content_chunks", return_value=iter([compressed.getvalue()])), \
                 self.assertLogs("netscaler", level="WARNING"):
                _, _, logs = app.process_files(
                    [app.FileSystem(0, b"/var", None, "", "image.img")], output,
                    False, app.Issues(), formats=("json", "csv"),
                )
            self.assertEqual(len(logs), 2)
            records = json.loads((output / "Logs/Records.json").read_text())
            self.assertEqual([(row["Member"], row["LineNumber"], row["Text"]) for row in records], [
                ("../../outside.log", 1, "first\r\n"), ("../../outside.log", 2, "last \xe9"),
                ("/absolute.log", 1, "second\n"),
            ])
            self.assertFalse((output / "outside.log").exists())
            self.assertEqual(logs[0].read_bytes(), "first\r\nlast \xe9".encode())

    @unittest.skipUnless(importlib.util.find_spec("yara") and importlib.util.find_spec("pyzipper"),
                         "optional YARA dependencies not installed")
    def test_yara_empty_results_and_deleted_reallocated_read_policy(self):
        entries = [
            app.Entry(b"/var/deleted", 3, "r/rrw-r--r--", 0, 0, 1, 1, 2, 3, 0,
                      False, True, False),
            app.Entry(b"/var/reallocated", 4, "r/rrw-r--r--", 0, 0, 1, 1, 2, 3, 0,
                      False, True, False, reallocated=True),
        ]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            rules = output / "rules"
            rules.mkdir()
            (rules / "test.yar").write_text("rule NoMatch { condition: false }")
            scanner = app.YaraScanner(rules, output)
            try:
                with patch.object(app, "content_chunks", return_value=iter([b"x"])) as read, \
                     self.assertLogs("netscaler", level="WARNING"):
                    for entry in entries:
                        scanner.scan(app.FileSystem(0, b"/var", None, "", "image.img"), entry)
                read.assert_called_once_with(None, 3, 1, recover_deleted=True)
            finally:
                scanner.close()
            self.assertEqual(json.loads((output / "YARA/Matches.json").read_text()), [])
            with (output / "YARA/Matches.csv").open() as source:
                self.assertEqual(list(csv.DictReader(source)), [])
            self.assertEqual(list((output / "YARA").rglob("*.zip")), [])

    @unittest.skipUnless(importlib.util.find_spec("yara") and importlib.util.find_spec("pyzipper"),
                         "optional YARA dependencies not installed")
    def test_bundled_webshell_rules_compile_with_required_externals(self):
        entry = app.Entry(b"/var/harmless.txt", 3, "r/rrw-r--r--", 0, 0,
                          8, 1, 2, 3, 0, True, True, False)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            scanner = app.YaraScanner(app.ROOT / "YARA", output)
            try:
                with patch.object(app, "content_chunks", return_value=iter([b"harmless"])):
                    scanner.scan(app.FileSystem(0, b"/var", None, "", "image.img"), entry)
            finally:
                scanner.close()
            self.assertEqual(json.loads((output / "YARA/Matches.json").read_text()), [])

    def test_paired_arguments_require_two_distinct_images(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image.img"
            path.touch()
            for arguments in (
                ["--ramdisk", str(path)],
                ["--ramdisk", str(path), "--persistent-disk", str(path)],
                [str(path), "--ramdisk", str(path), "--persistent-disk", str(path)],
            ):
                with self.subTest(arguments=arguments), \
                     self.assertRaises(SystemExit), patch("sys.stderr", new=io.StringIO()):
                    app.main(arguments)

    def test_deleted_entries_reallocated_inodes_and_directory_cycles(self):
        items = [
            fake_item(b"deleted", 3, allocated=False, meta_allocated=False),
            fake_item(b"reallocated", 4, allocated=False),
            fake_item(b"stale", 5, meta_allocated=False),
            fake_item(b"deleted-dir", 6, allocated=False, directory=True),
            fake_item(b"stale-dir", 9, meta_allocated=False, directory=True),
            fake_item(b"cycle", 2, directory=True),
            fake_item(b"$OrphanFiles", 7, directory=True),
        ]
        fs = SimpleNamespace(
            info=SimpleNamespace(root_inum=2),
            open_dir=lambda inode: items if inode == 2 else [fake_item(b"orphan", 8)],
        )
        entries = list(app.walk_entries(app.FileSystem(0, b"/var", fs, ""), app.Issues()))
        self.assertEqual(len(entries), 8)
        self.assertTrue(entries[0].body_line().startswith(b"0|/var/deleted (deleted)|"))
        self.assertIn(b"reallocated (deleted-realloc)", entries[1].body_line())
        self.assertFalse(entries[2].allocated)
        self.assertTrue(entries[-1].orphan)

    def test_unreadable_directory_is_reported(self):
        def broken(inode):
            raise OSError("corrupt directory")
        fs = SimpleNamespace(info=SimpleNamespace(root_inum=2), open_dir=broken)
        issues = app.Issues()
        with self.assertLogs("netscaler", level="ERROR"):
            self.assertEqual(list(app.walk_entries(app.FileSystem(0, b"", fs, ""), issues)), [])
        self.assertEqual(issues.count, 1)

    def test_short_reads_are_not_successfully_hashed(self):
        file = SimpleNamespace(
            info=SimpleNamespace(meta=SimpleNamespace(
                flags=pytsk3.TSK_FS_META_FLAG_ALLOC, type=pytsk3.TSK_FS_META_TYPE_REG,
            )), read_random=lambda offset, size: b"",
        )
        fs = SimpleNamespace(open_meta=lambda inode: file)
        with self.assertRaisesRegex(OSError, "Short read"):
            list(app.content_chunks(fs, 3, 12))

    def test_deleted_and_orphan_files_are_not_read_and_hardlinks_are_cached(self):
        entries = [
            app.Entry(b"/var/file", 3, "r/rrw-r--r--", 0, 0, 1, 1, 2, 3, 0, True, True, False),
            app.Entry(b"/var/hardlink", 3, "r/rrw-r--r--", 0, 0, 1, 1, 2, 3, 0, True, True, False),
            app.Entry(b"/var/deleted", 4, "r/rrw-r--r--", 0, 0, 1, 1, 2, 3, 0, False, True, False),
            app.Entry(b"/var/$OrphanFiles/file", 5, "r/rrw-r--r--", 0, 0, 1, 1, 2, 3, 0, True, True, True),
        ]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(app, "walk_entries", return_value=iter(entries)), \
                 patch.object(app, "content_chunks", return_value=iter([b"x"])) as read:
                _, hashes, _ = app.process_files(
                    [app.FileSystem(0, b"/var", None, "")], Path(directory), True, app.Issues()
                )
            self.assertEqual(read.call_count, 1)
            with hashes.open() as source:
                rows = list(csv.DictReader(source))
            self.assertEqual([row["Path"] for row in rows], ["/var/file", "/var/hardlink"])
            self.assertEqual(rows[0]["MD5"], rows[1]["MD5"])

    def test_log_plain_and_gzip_working_copies_cannot_overwrite_each_other(self):
        plain = b"one\n"
        compressed = gzip.compress(b"two\n", mtime=0)
        entries = [
            app.Entry(b"/var/log/ns.log", 3, "r/rrw-r--r--", 0, 0, len(plain),
                      1, 2, 3, 0, True, True, False),
            app.Entry(b"/var/log/ns.log.gz", 4, "r/rrw-r--r--", 0, 0, len(compressed),
                      1, 2, 3, 0, True, True, False),
        ]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with patch.object(app, "content_chunks", side_effect=[iter([plain]), iter([compressed])]):
                paths = [
                    app.extract_log(app.FileSystem(0, b"/var", None, ""), entry, output,
                                    csv.writer(io.StringIO()))
                    for entry in entries
                ]
            self.assertEqual([path.read_bytes() for path in paths], [b"one\n", b"two\n"])
            self.assertEqual((output / "Logs/raw/fs-0/ns.log.gz").read_bytes(), compressed)

    def test_log_conversion_preserves_missing_final_newline(self):
        target = io.BytesIO()
        self.assertEqual(app.utf8_copy(io.BytesIO(b"first\nlast \xe9"), target), 1)
        self.assertEqual(target.getvalue(), "first\nlast \xe9".encode())

    def test_corrupt_gzip_log_is_reported_without_importing_partial_working_copy(self):
        entry = app.Entry(b"/var/log/ns.log.gz", 3, "r/rrw-r--r--", 0, 0, 3,
                          1, 2, 3, 0, True, True, False)
        issues = app.Issues()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with patch.object(app, "walk_entries", return_value=iter([entry])), \
                 patch.object(app, "content_chunks", return_value=iter([b"bad"])), \
                 self.assertLogs("netscaler", level="ERROR"):
                _, _, logs = app.process_files(
                    [app.FileSystem(0, b"/var", None, "")], output, False, issues
                )
            self.assertEqual(logs, [])
            self.assertEqual(issues.count, 1)
            self.assertEqual((output / "Logs/raw/fs-0/ns.log.gz").read_bytes(), b"bad")

    def test_date_range_validation(self):
        for invalid in ("2024-02-30", "20240101", "2024-1-01", "9999-12-31"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(app.argparse.ArgumentTypeError):
                    app.parse_date(invalid)
        self.assertEqual(app.parse_date("2024-02-29"), date(2024, 2, 29))
        with self.assertRaises(SystemExit), patch("sys.stderr", new=io.StringIO()):
            app.main(["unused.img", "--start-date", "2024-02-02", "--end-date", "2024-02-01"])

    def test_empty_bodyfile_and_hash_csv_create_empty_database(self):
        with tempfile.TemporaryDirectory() as directory:
            body = Path(directory) / "empty.body"
            body.write_bytes(b"")
            hashes = Path(directory) / "hashes.csv"
            hashes.write_text("Path,Inode,MD5,SHA256\n")
            with duckdb.connect() as connection, self.assertLogs("netscaler", level="WARNING"):
                app.import_database(connection, body, hashes, [])
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM NetScaler").fetchone()[0], 0)

    def test_timeline_groups_macb_and_retains_undated_mac_only(self):
        body = (
            "0|/var/same|1|r/rrw-r--r--|0|0|1|1700000000|1700000000|1700000000|1700000000\n"
            "0|/var/unknown|2|r/rrw-r--r--|0|0|1|0|0|0|0\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "timeline.body"
            path.write_text(body)
            with duckdb.connect() as connection, self.assertLogs("netscaler", level="WARNING"):
                app.import_database(connection, path, None, [])
                query, params = app.timeline_query(None, None)
                rows = connection.execute(query, params).fetchall()
                self.assertEqual([(r[0], r[2]) for r in rows], [
                    ("0000-00-00T00:00:00Z", "mac."),
                    ("2023-11-14T22:13:20Z", "macb"),
                ])
                query, params = app.timeline_query(date(2023, 11, 14), date(2023, 11, 14))
                self.assertEqual(len(connection.execute(query, params).fetchall()), 1)

    def test_hash_import_does_not_assign_allocated_hashes_to_deleted_entries(self):
        body = (
            "0|/var/file|1|r/rrw-r--r--|0|0|1|1|2|3|0\n"
            "0|/var/file (deleted-realloc)|1|r/rrw-r--r--|0|0|1|1|2|3|0\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "entries.body"
            path.write_text(body)
            hashes = Path(directory) / "hashes.csv"
            hashes.write_text("Path,Inode,MD5,SHA256\n/var/file,1,allocated-md5,allocated-sha256\n")
            with duckdb.connect() as connection, self.assertLogs("netscaler", level="WARNING"):
                app.import_database(connection, path, hashes, [])
                rows = connection.execute(
                    "SELECT Status, MD5 FROM NetScaler ORDER BY Status"
                ).fetchall()
                self.assertEqual(rows, [
                    ("Allocated", "allocated-md5"), ("Deleted (Reallocated)", None),
                ])

    def test_excel_row_limit_includes_header_and_preserves_csv(self):
        body = "0|/var/file|1|r/rrw-r--r--|0|0|1|1|1|1|0\n"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "Timeline").mkdir()
            path = output / "entries.body"
            path.write_text(body)
            with duckdb.connect() as connection, self.assertLogs("netscaler", level="WARNING"):
                app.import_database(connection, path, None, [])
                with patch.object(app, "EXCEL_ROWS", 1):
                    app.export_timeline(connection, output, None, None)
            self.assertFalse((output / "Timeline/NetScalerTimeline.xlsx").exists())
            with (output / "Timeline/2-mactime-timeline.csv").open() as source:
                self.assertEqual(len(list(csv.reader(source))), 2)


if __name__ == "__main__":
    unittest.main()
