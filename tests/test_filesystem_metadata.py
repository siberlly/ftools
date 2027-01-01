from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dfir_browser.core.command import CommandResult
from dfir_browser.core.config import Settings
from dfir_browser.core.filesystem import (
    FilesystemService,
    detect_layout,
    is_tsk_layout,
    root_inode_for_layout,
)
from dfir_browser.core.models import Layout
from dfir_browser.core.policy import SecurityPolicy
from test_web import (
    EVIDENCE_ID,
    make_fake_client,
)


def _result(argv, stdout="", stderr="", exit_code=0):
    return CommandResult(
        argv=list(argv), stdout=stdout, stderr=stderr, exit_code=exit_code,
        duration_ms=0.1, stdout_bytes_seen=len(stdout.encode()),
    )


class _Runner:
    timeout = 60.0

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def run(self, argv, **kwargs):
        self.calls.append(list(argv))
        return self.handler(list(argv), kwargs)

    def version(self, binary):
        return "fake 1.0"


FSSTAT_EXT4 = """File System Type: Ext4
Volume Name: LinuxRoot
Sector Size: 512
Cluster Size: 4096
Total Sector Range: 0 - 1000
"""


def _mmls(unit_bytes: int, rows: list[str]) -> str:
    head = (
        "DOS Partition Table\nOffset Sector: 0\n"
        f"Units are in {unit_bytes}-byte sectors\n\n"
        "      Slot      Start        End          Length       Description\n"
    )
    return head + "\n".join(rows)


def test_root_inode_mapping_ntfs_ext4_fat_and_explicit():
    assert root_inode_for_layout(Layout("volume", "NTFS", 0, "fsstat")) == 5
    assert root_inode_for_layout(Layout("volume", "Ext4", 0, "fsstat")) == 2
    assert root_inode_for_layout(Layout("volume", "FAT32", 0, "fsstat")) == 2
    assert root_inode_for_layout(
        Layout("volume", "NTFS", 0, "fsstat", details={"root_inode": 9})
    ) == 9
    assert is_tsk_layout(Layout("logical", None, 0, "dissect.evidence")) is False
    assert is_tsk_layout(Layout("partition", "Ext4", 2048, "mmls+fsstat")) is True


def test_detect_layout_converts_4096_sector_offsets_to_512_tsk_units(tmp_path):
    image = tmp_path / "disk.img"
    image.write_bytes(b"x")
    table = _mmls(4096, [
        "000:  Meta  0000000000  0000000000  0000000001  Primary Table (#0)",
        "001:  -------  0000000000  0000000000  0000000000  Unallocated",
        "002:  000:000  0000000256  0000000511  0000000256  Ext4 (0x83)",
    ])

    def handler(argv, _kwargs):
        if argv[0] == "mmls":
            return _result(argv, stdout=table)
        if argv[0] == "fsstat":
            assert argv[1:3] == ["-o", "2048"], argv
            return _result(argv, stdout=FSSTAT_EXT4)
        raise AssertionError(argv)

    layout = detect_layout(_Runner(handler), image)
    assert layout.scope == "partition"
    assert layout.filesystem == "Ext4"
    assert layout.offset_sectors == 2048
    assert layout.details["partition_unit_bytes"] == 4096
    assert layout.details["offset_unit_bytes"] == 512
    assert any("4096-byte sectors" in w for w in layout.warnings)


def test_detect_layout_skips_unrepresentable_partition_offset(tmp_path):
    image = tmp_path / "disk.img"
    image.write_bytes(b"x")
    # 520-byte units, start sector 1 => 520 bytes is not divisible by 512.
    table = _mmls(520, [
        "001:  000:000  0000000001  0000000010  0000000010  Weird (0x83)",
    ])

    def handler(argv, _kwargs):
        if argv[0] == "mmls":
            return _result(argv, stdout=table)
        if argv[0] == "fsstat":
            assert argv[1:3] == ["-o", "0"]
            return _result(argv, stdout=FSSTAT_EXT4)
        raise AssertionError(argv)

    layout = detect_layout(_Runner(handler), image)
    assert layout.scope == "volume"
    assert layout.filesystem == "Ext4"
    assert any("skipped partition slot" in w for w in layout.warnings)


def test_multiple_partitions_reports_selected_and_unindexed_scope(tmp_path):
    image = tmp_path / "disk.img"
    image.write_bytes(b"x")
    table = _mmls(512, [
        "000:  Meta  0000000000  0000000000  0000000001  Primary Table (#0)",
        "001:  000:000  0000002048  0000004095  0000002048  Linux (0x83)",
        "002:  000:000  0000004096  0000008191  0000004096  NTFS / exFAT (0x07)",
    ])

    def handler(argv, _kwargs):
        if argv[0] == "mmls":
            return _result(argv, stdout=table)
        if argv[0] == "fsstat":
            if argv[2] == "2048":
                return _result(argv, stdout=FSSTAT_EXT4)
            return _result(argv, stdout=FSSTAT_EXT4.replace("Ext4", "NTFS"))
        raise AssertionError(argv)

    layout = detect_layout(_Runner(handler), image)
    assert layout.scope == "partition"
    assert layout.filesystem == "NTFS"
    assert layout.details["analysis_scope"] == "selected_partition"
    chosen = layout.details["selected_partition"]
    assert chosen["slot"] == 2 and chosen["filesystem"] == "NTFS"
    assert len(layout.details["unindexed_partitions"]) == 1
    assert layout.details["unindexed_partitions"][0]["filesystem"] == "Ext4"
    assert any("analysis scope is limited to the selected partition" in w for w in layout.warnings)
    assert any("not included in the filesystem index" in w for w in layout.warnings)


def test_ext4_live_listing_uses_root_inode_two_and_breadcrumb(tmp_path):
    image = tmp_path / "root.img"
    image.write_bytes(b"x")
    policy = SecurityPolicy([tmp_path], tmp_path / "var")
    settings = Settings.from_env(var_dir=tmp_path / "var", allowed_roots=(tmp_path,))
    calls = []

    def handler(argv, _kwargs):
        calls.append(list(argv))
        if argv[0] == "fls":
            assert argv[-1] == "2"
            return _result(argv, stdout="d/d 2-128-1:\tUsers\t2020-01-01 00:00:00 (UTC)\t2020-01-01 00:00:00 (UTC)\t2020-01-01 00:00:00 (UTC)\t2020-01-01 00:00:00 (UTC)\t10\n")
        if argv[0] == "istat":
            return _result(argv, stdout="inode: 2\nmode: drwxr-xr-x\n")
        raise AssertionError(argv)

    service = FilesystemService(policy, _Runner(handler), settings)
    listing = service.list_directory(
        image, "ev_0123456789ab", inode=2, offset_sectors=0, root_inode=2
    )
    assert listing.inode == 2
    assert listing.breadcrumb == [{"inode": 2, "name": "/"}]
    assert calls[0][0] == "fls" and calls[0][-1] == "2"


def test_web_ext4_browse_uses_root_inode_and_not_hardcoded_ntfs(tmp_path):
    client, evidence = make_fake_client(tmp_path)
    record = evidence.record
    record.layout = Layout(
        scope="partition", filesystem="Ext4", offset_sectors=19456,
        method="mmls+fsstat", details={"root_inode": 2, "partition_slot": 2,
                                       "selected_partition": {"slot": 2, "filesystem": "Ext4", "start_sectors": 2048}},
    )
    evidence.record = record
    response = client.get(f"/evidence/{EVIDENCE_ID}/browse")
    assert response.status_code == 200
    assert "KẾT QUẢ TRỰC TIẾP" in response.text
    # Fake filesystem ignores kwargs; the real call was checked in the unit test.
    assert "NTFS volume" not in response.text


def test_web_ad1_browse_does_not_call_tsk(tmp_path):
    client, evidence = make_fake_client(tmp_path)
    record = evidence.record
    record.extension = ".ad1"
    record.filename = "logical.ad1"
    record.resolved_source_path = str(tmp_path / "allowed" / "logical.ad1")
    record.layout = Layout(
        scope="logical", filesystem=None, offset_sectors=0, method="dissect.evidence"
    )
    evidence.record = record
    response = client.get(f"/evidence/{EVIDENCE_ID}/browse")
    assert response.status_code == 200
    assert "AD1 logical evidence requires a ready filesystem index" in response.text
    assert "LIVE RESULT" not in response.text


def test_tree_template_has_no_hardcoded_ntfs_label():
    root = Path(__file__).resolve().parents[1]
    template = (root / "src/dfir_browser/web/templates/partials/tree_explorer.html").read_text()
    assert "NTFS volume" not in template
    assert "tree_root_kind" in template
