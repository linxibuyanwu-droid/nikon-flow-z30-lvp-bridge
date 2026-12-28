# SPDX-License-Identifier: MIT
"""Zero-source-dependency WLCP Format 2 injector for Z30/WL.PATCH.

Reads ANY Wonder Lantern Z30 GUI-built `WL.PATCH`, preserves original TAIL,
RELOCS, EDITS, INIT, META, and unknown/future extra sections byte-for-byte,
appends `lvp_ptp` linked at `old_link_base + aligned_len` with a single new
INIT entry at the end (so it chains any prior `prev_ext_handler`), guards
against duplicate injection via `NFLOWLVP1`, enforces `<= 8 MiB`, recomputes
CRC-32, and verifies the resulting file strictly (and optionally via upstream
`card.parse()` when `--verify-repo` is supplied).

Modes:
  - `--interactive`: prompt menu to choose [1] auto-SD or [2] file picker (default for inject_patch.bat).
  - `--pick`       : open a Windows file picker to select any local WL.PATCH, validate it,
                     and write the patched copy to `<project>\\output\\Z30\\WL.PATCH`
                     (keeping the selected source file untouched; optional `--in-place`).
  - `--auto-sd`    : discover Windows DRIVE_REMOVABLE cards containing Z30\\WL.PATCH
                     (skipping fixed disks and C:), prompt selection if multiple,
                     confirm Y/N, back up `.bak`, temp-write + verify + atomic replace.
  - `--in-place`   : same inspect -> confirm Y/N -> `.bak` -> temp-write + verify ->
                     atomic replace workflow on a specific WL.PATCH (drag-and-drop).
  - `-o` / `--out-dir` : non-destructive write to a separate output file/folder.

Requires only Python 3 + Keystone (no wonder-lantern-z30 source or Z_30_0120.bin).
"""
from __future__ import annotations

import argparse
import binascii
import ctypes
import datetime as dt
import hashlib
import json
import os
import shutil
import string
import struct
import sys
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import lvp_ptp

MAGIC = b'WLCP'
FORMAT = 2
ALIGN_BASE = 0x10000
TAIL_PAD_ALIGN = 16
MAX_BODY = 0x00800000  # 8 MiB (loader.MAX_BODY)

SEC_TAIL = 1
SEC_RELOCS = 2
SEC_EDITS = 3
SEC_INIT = 4
SEC_META = 5
SEC_FLAG_REQUIRED = 1

HEADER = struct.Struct('<4sIIIII')  # magic, format, resident_id, link_base, body_bytes, body_crc32
SECTION = struct.Struct('<HHI')      # kind, flags, payload_bytes

DRIVE_REMOVABLE = 2

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_ALREADY_INJECTED = 2
EXIT_NO_CARD = 3
EXIT_CANCELLED = 4


class AlreadyInjectedError(ValueError):
    """Raised when the input WL.PATCH already contains NFLOWLVP1."""


def _parse_raw_wlcp(blob: bytes) -> dict:
    if len(blob) < HEADER.size:
        raise ValueError(f'Truncated WL.PATCH ({len(blob)} bytes)')
    magic, fmt, resident_id, link_base, body_len, body_crc = HEADER.unpack_from(blob, 0)
    if magic != MAGIC or fmt != FORMAT:
        raise ValueError(f'Unsupported WL.PATCH header (magic={magic!r}, format={fmt})')
    if link_base % ALIGN_BASE:
        raise ValueError(f'link_base is not 64 KiB aligned: {link_base:#x}')
    body = blob[HEADER.size:]
    if len(body) != body_len:
        raise ValueError(f'WL.PATCH body length mismatch (header={body_len}, actual={len(body)})')
    actual_crc = binascii.crc32(body) & 0xFFFFFFFF
    if actual_crc != body_crc:
        raise ValueError(f'WL.PATCH CRC-32 mismatch (header={body_crc:#010x}, actual={actual_crc:#010x})')

    sections: list[tuple[int, int, bytes]] = []
    at = 0
    seen_core: set[int] = set()
    while at < len(body):
        if at + SECTION.size > len(body):
            raise ValueError(f'Truncated section header at body+{at:#x}')
        kind, flags, length = SECTION.unpack_from(body, at)
        end = at + SECTION.size + length
        if length % 4 or end > len(body):
            raise ValueError(f'Bad section length (kind={kind}, length={length})')
        if kind in (SEC_TAIL, SEC_RELOCS, SEC_EDITS, SEC_INIT):
            if kind in seen_core:
                raise ValueError(f'Duplicate core section kind={kind}')
            seen_core.add(kind)
        sections.append((kind, flags, bytes(body[at + SECTION.size:end])))
        at = end

    if not sections or sections[0][0] != SEC_TAIL:
        raise ValueError('First section must be TAIL (type 1)')
    if SEC_RELOCS not in seen_core:
        raise ValueError('Missing RELOCS section (type 2)')
    if SEC_EDITS not in seen_core:
        raise ValueError('Missing EDITS section (type 3)')

    return dict(
        resident_id=resident_id,
        link_base=link_base,
        body_len=body_len,
        body_crc=body_crc,
        sections=sections,
    )


def _pack_section(kind: int, flags: int, payload: bytes) -> bytes:
    if len(payload) % 4:
        raise ValueError(f'Section {kind} payload is not 4-byte aligned ({len(payload)} bytes)')
    return SECTION.pack(kind, flags, len(payload)) + payload


def _pick_deltas(lvp_base: int) -> tuple[int, int]:
    candidates = (
        (0x11230000, 0x22460000),
        (-0x11230000, -0x22460000),
        (0x01010000, 0x02020000),
    )
    for d1, d2 in candidates:
        if 0 <= lvp_base + d1 < 0x100000000 and 0 <= lvp_base + d2 < 0x100000000:
            return d1, d2
    raise ValueError(f'Cannot find non-wrapping relocation deltas for {lvp_base:#x}')


def _validate_reloc_words(payload: bytes, limit: int) -> list[tuple[int, int]]:
    out = []
    for i in range(0, len(payload), 4):
        word, = struct.unpack_from('<I', payload, i)
        off, kind = word & 0x0FFFFFFF, word >> 28
        if kind not in (lvp_ptp.RELOC_ABS32, lvp_ptp.RELOC_MOVT) or (off % 2) or off + 4 > limit:
            raise ValueError(f'Bad relocation word {word:#010x} (limit={limit:#x})')
        out.append((off, kind))
    return out


def _validate_init_words(payload: bytes, limit: int) -> list[int]:
    if not payload:
        return []
    vals = list(struct.unpack(f'<{len(payload) // 4}I', payload))
    for off in vals:
        if (off % 2) or off >= limit:
            raise ValueError(f'Bad INIT offset {off:#x} (tail limit={limit:#x})')
    return vals


def inspect_patch_file(path: Path) -> dict:
    """Return human-readable metadata for a WL.PATCH / WL.PAT file without modifying it."""
    stat = path.stat()
    raw = path.read_bytes()
    mtime = dt.datetime.fromtimestamp(stat.st_mtime).astimezone().strftime('%Y-%m-%d %H:%M:%S')
    info = dict(
        path=path,
        size=stat.st_size,
        mtime=mtime,
        sha256=hashlib.sha256(raw).hexdigest(),
        valid=False,
        error=None,
        resident_id=None,
        link_base=None,
        already_injected=False,
    )
    try:
        parsed = _parse_raw_wlcp(raw)
        info['valid'] = True
        info['resident_id'] = parsed['resident_id']
        info['link_base'] = parsed['link_base']
        info['already_injected'] = lvp_ptp.DELETE_MARKER_ASCII in parsed['sections'][0][2]
        info['legacy_lvp_only'] = (
            lvp_ptp.MARKER_ASCII in parsed['sections'][0][2]
            and lvp_ptp.DELETE_MARKER_ASCII not in parsed['sections'][0][2]
        )
    except Exception as exc:
        info['error'] = str(exc)
    return info


def inject_bytes(
    patch_bytes: bytes,
    *,
    expected_resident_id: int | None = lvp_ptp.RESIDENT_ID_DEFAULT,
    allow_universal: bool = False,
    verify_card_parse: Callable[[bytes], object] | None = None,
) -> tuple[bytes, dict]:
    """Append lvp_ptp cleanly to raw WLCP Format 2 bytes without mutating original sections."""
    parsed = _parse_raw_wlcp(patch_bytes)
    resident_id = parsed['resident_id']
    link_base = parsed['link_base']
    sections = parsed['sections']

    if expected_resident_id is not None:
        allowed = {expected_resident_id}
        if allow_universal:
            allowed.add(0)
        if resident_id not in allowed:
            raise ValueError(
                f'resident_id mismatch: patch={resident_id:#010x}, expected={expected_resident_id:#010x}'
                + (' (or 0 for universal)' if allow_universal else '')
            )

    old_tail = sections[0][2]
    if lvp_ptp.DELETE_MARKER_ASCII in old_tail:
        raise AlreadyInjectedError('该 WL.PATCH 已包含实况读写删补丁 (NFLOWLVP1 / NFLOWLVPDEL1)，无需重复注入。')
    upgraded_from_legacy = lvp_ptp.MARKER_ASCII in old_tail

    # Validate existing RELOCS and INIT before modifying anything
    old_relocs_payload = b''
    old_init_payload = b''
    old_edits_payload = b''
    has_init = False
    for kind, _flags, payload in sections:
        if kind == SEC_RELOCS:
            old_relocs_payload = payload
            _validate_reloc_words(payload, len(old_tail))
        elif kind == SEC_EDITS:
            old_edits_payload = payload
        elif kind == SEC_INIT:
            old_init_payload = payload
            has_init = True
            _validate_init_words(payload, len(old_tail))

    aligned_len = (len(old_tail) + TAIL_PAD_ALIGN - 1) & ~(TAIL_PAD_ALIGN - 1)
    pad_len = aligned_len - len(old_tail)
    old_tail_padded = old_tail + (b'\x00' * pad_len)
    lvp_base = link_base + aligned_len
    if lvp_base >= 0x100000000:
        raise ValueError(f'Appended tail overflows 32-bit link space: {lvp_base:#x}')

    deltas = _pick_deltas(lvp_base)
    lvp = lvp_ptp.build_standalone(lvp_base, deltas=deltas)
    lvp_tail = lvp['tail']
    lvp_relocs = lvp['relocs']
    lvp_init_off = lvp['init_offset']

    new_tail = old_tail_padded + lvp_tail
    shifted_relocs = [(aligned_len + off, kind) for off, kind in lvp_relocs]
    new_reloc_words = b''.join(struct.pack('<I', (kind << 28) | off) for off, kind in shifted_relocs)
    new_relocs_payload = old_relocs_payload + new_reloc_words
    new_init_entry = aligned_len + lvp_init_off
    new_init_payload = old_init_payload + struct.pack('<I', new_init_entry)

    # Rebuild body keeping exact original order, flags, EDITS, META, and unknown extra sections.
    new_sections: list[tuple[int, int, bytes]] = []
    for kind, flags, payload in sections:
        if kind == SEC_TAIL:
            new_sections.append((kind, flags, new_tail))
        elif kind == SEC_RELOCS:
            new_sections.append((kind, flags, new_relocs_payload))
        elif kind == SEC_INIT:
            new_sections.append((kind, flags, new_init_payload))
        else:
            new_sections.append((kind, flags, payload))
    if not has_init:
        new_sections.append((SEC_INIT, SEC_FLAG_REQUIRED, new_init_payload))

    new_body = b''.join(_pack_section(k, fl, pl) for k, fl, pl in new_sections)
    if len(new_body) > MAX_BODY:
        raise ValueError(f'Injected WL.PATCH body ({len(new_body)} B) exceeds loader limit ({MAX_BODY} B)')

    new_crc = binascii.crc32(new_body) & 0xFFFFFFFF
    new_blob = HEADER.pack(MAGIC, FORMAT, resident_id, link_base, len(new_body), new_crc) + new_body

    # Strict built-in reverse verification (independent of upstream repo)
    reparsed = _parse_raw_wlcp(new_blob)
    rep_map = {k: (fl, pl) for k, fl, pl in reparsed['sections']}
    assert reparsed['resident_id'] == resident_id
    assert reparsed['link_base'] == link_base
    assert reparsed['sections'][0][2][:len(old_tail)] == old_tail
    assert lvp_ptp.MARKER_ASCII in reparsed['sections'][0][2][aligned_len:]
    assert lvp_ptp.DELETE_MARKER_ASCII in reparsed['sections'][0][2][aligned_len:]
    assert rep_map[SEC_RELOCS][1][:len(old_relocs_payload)] == old_relocs_payload
    assert rep_map[SEC_EDITS][1] == old_edits_payload
    assert rep_map[SEC_INIT][1][:len(old_init_payload)] == old_init_payload
    _validate_reloc_words(rep_map[SEC_RELOCS][1], len(new_tail))
    _validate_init_words(rep_map[SEC_INIT][1], len(new_tail))
    orig_extras = [(k, fl, pl) for k, fl, pl in sections if k not in (SEC_TAIL, SEC_RELOCS, SEC_INIT)]
    new_extras = [(k, fl, pl) for k, fl, pl in reparsed['sections'] if k not in (SEC_TAIL, SEC_RELOCS, SEC_INIT)]
    if orig_extras != new_extras:
        raise AssertionError('Original EDITS/META/extra sections changed unexpectedly')

    card_parse_verified = False
    if verify_card_parse is not None:
        cp_old = verify_card_parse(patch_bytes)
        cp_new = verify_card_parse(new_blob)
        if cp_new.tail[:len(cp_old.tail)] != cp_old.tail:
            raise AssertionError('card.parse reverse check: original TAIL modified')
        if cp_new.relocs[:len(cp_old.relocs)] != cp_old.relocs:
            raise AssertionError('card.parse reverse check: original RELOCS modified')
        if cp_new.edits != cp_old.edits:
            raise AssertionError('card.parse reverse check: EDITS modified')
        if cp_new.init[:-1] != cp_old.init:
            raise AssertionError('card.parse reverse check: original INIT modified')
        if cp_new.meta != cp_old.meta:
            raise AssertionError('card.parse reverse check: META modified')
        if cp_new.extra != cp_old.extra:
            raise AssertionError('card.parse reverse check: extra sections modified')
        card_parse_verified = True

    old_init_count = len(old_init_payload) // 4
    new_init_count = len(new_init_payload) // 4
    old_edits_count, = struct.unpack_from('<I', old_edits_payload, 0) if len(old_edits_payload) >= 4 else (0,)
    report = dict(
        tool='inject_wl_patch.py',
        timestamp=dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec='seconds'),
        resident_id=f'{resident_id:#010x}',
        link_base=f'{link_base:#010x}',
        marker=lvp['marker'],
        delete_marker=lvp['info']['delete_marker'],
        upgraded_from_legacy=upgraded_from_legacy,
        input_bytes=len(patch_bytes),
        input_sha256=hashlib.sha256(patch_bytes).hexdigest(),
        output_bytes=len(new_blob),
        output_sha256=hashlib.sha256(new_blob).hexdigest(),
        output_body_bytes=len(new_body),
        output_body_crc32=f'{new_crc:#010x}',
        old_tail_bytes=len(old_tail),
        tail_pad_bytes=pad_len,
        aligned_offset=aligned_len,
        lvp_link_base=f'{lvp_base:#010x}',
        lvp_tail_bytes=len(lvp_tail),
        added_tail_bytes=len(new_tail) - len(old_tail),
        new_tail_bytes=len(new_tail),
        old_relocs=len(old_relocs_payload) // 4,
        added_relocs=len(shifted_relocs),
        new_relocs=len(new_relocs_payload) // 4,
        edits_count=old_edits_count,
        added_edits=0,
        old_init_functions=old_init_count,
        new_init_functions=new_init_count,
        appended_init_offset=f'{new_init_entry:#010x}',
        relocation_deltas=[hex(d) for d in deltas],
        three_base_reloc_ok=True,
        card_parse_verified=card_parse_verified,
        preserved_sections=[k for k, _, _ in sections],
        lvp_ptp=lvp['info'],
    )
    return new_blob, report


# --- Windows removable-drive discovery & safe atomic in-place replacement ---

def list_windows_drives() -> list[dict]:
    """Enumerate Windows logical drives as dicts(letter, root, drive_type, label).

    Uses GetDriveTypeW + GetVolumeInformationW directly without third-party packages.
    """
    if os.name != 'nt':
        return []
    k32 = ctypes.windll.kernel32
    mask = k32.GetLogicalDrives()
    drives: list[dict] = []
    for i, letter in enumerate(string.ascii_uppercase):
        if not (mask & (1 << i)):
            continue
        root = f'{letter}:\\'
        dtype = int(k32.GetDriveTypeW(root))
        label = ''
        if dtype == DRIVE_REMOVABLE and letter != 'C':
            vol_buf = ctypes.create_unicode_buffer(261)
            fs_buf = ctypes.create_unicode_buffer(64)
            if k32.GetVolumeInformationW(root, vol_buf, len(vol_buf), None, None, None, fs_buf, len(fs_buf)):
                label = vol_buf.value.strip()
        drives.append(dict(letter=letter, root=Path(root), drive_type=dtype, label=label))
    return drives


def find_sd_patch_candidates(drives: list[dict] | None = None) -> list[dict]:
    """Return removable (DRIVE_REMOVABLE, non-C:) drives that hold Z30\\WL.PATCH (or Z30\\WL.PAT)."""
    entries = list_windows_drives() if drives is None else drives
    sys_drive = os.environ.get('SystemDrive', 'C:').rstrip('\\/').upper()
    candidates: list[dict] = []
    for drv in entries:
        letter = str(drv.get('letter', '')).upper()
        root = Path(drv['root'])
        dtype = int(drv.get('drive_type', -1))
        root_norm = str(root).rstrip('\\/').upper()
        # Strictly allow only DRIVE_REMOVABLE and never touch system drive C: (or SystemDrive root).
        if dtype != DRIVE_REMOVABLE or letter in ('C', sys_drive.rstrip(':')) or root_norm in ('C:', sys_drive):
            continue
        z30_dir = root / 'Z30'
        patch_path = z30_dir / 'WL.PATCH'
        pat_path = z30_dir / 'WL.PAT'
        has_patch = patch_path.is_file()
        has_pat = pat_path.is_file()
        if not has_patch and not has_pat:
            continue
        primary = patch_path if has_patch else pat_path
        sibling_pat = pat_path if (has_patch and has_pat) else None
        meta = inspect_patch_file(primary)
        candidates.append(dict(
            letter=letter,
            label=str(drv.get('label') or ''),
            root=root,
            primary=primary,
            sibling_pat=sibling_pat,
            meta=meta,
        ))
    return candidates


def _print_candidate(cand: dict, index: int | None = None) -> None:
    prefix = f'[{index}] ' if index is not None else ''
    meta = cand['meta']
    label = cand['label'] or '(无卷标)'
    rid = f'{meta["resident_id"]:#010x}' if meta['resident_id'] is not None else f'无效 ({meta["error"]})'
    status = '已包含 NFLOWLVP1（无需重复注入）' if meta['already_injected'] else ('未注入' if meta['valid'] else '文件异常')
    print(f'{prefix}盘符: {cand["letter"]}:  卷标: {label}')
    print(f'    路径: {cand["primary"]}')
    if cand['sibling_pat'] is not None:
        print(f'    同目录短名文件: {cand["sibling_pat"]}（确认后将同步备份为 .bak 并更新）')
    print(f'    大小: {meta["size"]} B  修改时间: {meta["mtime"]}')
    print(f'    resident_id: {rid}  状态: {status}')


def _atomic_write_verified(
    target: Path,
    payload: bytes,
    expected_sha256: str,
    verify_card_parse: Callable[[bytes], object] | None,
) -> None:
    """Write `payload` to a same-dir temp file, fsync, re-read & verify, then atomically replace `target`."""
    tmp_path = target.parent / f'.{target.name}.{os.getpid()}.tmp'
    try:
        with tmp_path.open('wb') as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        written = tmp_path.read_bytes()
        if hashlib.sha256(written).hexdigest() != expected_sha256:
            raise IOError(f'Temp file SHA-256 verification failed: {tmp_path}')
        _parse_raw_wlcp(written)
        if verify_card_parse is not None:
            verify_card_parse(written)
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _backup_file(path: Path) -> Path:
    bak_path = path.with_name(path.name + '.bak')
    shutil.copy2(path, bak_path)
    return bak_path


def _prompt_line(prompt: str, input_fn: Callable[[str], str]) -> str:
    try:
        return input_fn(prompt)
    except (EOFError, KeyboardInterrupt):
        return ''


def safe_inject_in_place(
    primary: Path,
    *,
    sibling_pat: Path | None = None,
    expected_resident_id: int | None = lvp_ptp.RESIDENT_ID_DEFAULT,
    allow_universal: bool = False,
    verify_card_parse: Callable[[bytes], object] | None = None,
    dry_run: bool = False,
    assume_yes: bool = False,
    input_fn: Callable[[str], str] = input,
) -> tuple[int, dict | None]:
    """Inspect, confirm (Y/N), back up `.bak`, verify via temp file, and atomically replace."""
    primary = primary.resolve()
    if sibling_pat is None and primary.name.upper() == 'WL.PATCH':
        cand_pat = primary.parent / 'WL.PAT'
        if cand_pat.is_file():
            sibling_pat = cand_pat

    if not primary.is_file():
        print(f'[ERROR] File not found: {primary}', file=sys.stderr)
        return EXIT_ERROR, None

    raw = primary.read_bytes()
    try:
        new_blob, report = inject_bytes(
            raw,
            expected_resident_id=expected_resident_id,
            allow_universal=allow_universal,
            verify_card_parse=verify_card_parse,
        )
    except AlreadyInjectedError as exc:
        print(f'[SKIP] {exc}', file=sys.stderr)
        return EXIT_ALREADY_INJECTED, None
    except Exception as exc:
        print(f'[ERROR] 校验或注入失败（未修改原文件）: {exc}', file=sys.stderr)
        return EXIT_ERROR, None

    bak_primary = primary.with_name(primary.name + '.bak')
    bak_pat = sibling_pat.with_name(sibling_pat.name + '.bak') if sibling_pat is not None else None
    print('准备无损注入 NFLOWLVP1 实况读取补丁:')
    print(f'  目标文件: {primary} (备份 -> {bak_primary.name})')
    if sibling_pat is not None and bak_pat is not None:
        print(f'  同步短名: {sibling_pat} (FAT32 WL.PAT, 备份 -> {bak_pat.name})')
    print(
        f'  大小变化: {report["input_bytes"]} -> {report["output_bytes"]} B '
        f'(tail +{report["added_tail_bytes"]} B, pad {report["tail_pad_bytes"]} B)'
    )
    print(
        f'  结构校验: edits={report["edits_count"]} (+0), '
        f'init {report["old_init_functions"]}->{report["new_init_functions"]}, '
        f'CRC32={report["output_body_crc32"]}, '
        f'card.parse={"OK" if report["card_parse_verified"] else "skipped"}'
    )
    print(f'  原 SHA-256: {report["input_sha256"]}')
    print(f'  新 SHA-256: {report["output_sha256"]}')

    if dry_run:
        print('[DRY-RUN] 预演完成：未创建备份，未写入或修改任何文件。')
        return EXIT_OK, report

    if not assume_yes:
        ans = _prompt_line('警告：即将备份并覆盖上述文件。确认继续吗？[Y/N] (默认 N): ', input_fn).strip().lower()
        if ans not in ('y', 'yes'):
            print('[CANCEL] 已取消，未改动任何文件。')
            return EXIT_CANCELLED, None

    # Create .bak backups first, then temp-write + verify + atomic os.replace.
    # Also prepare sibling WL.PAT temp file check before mutating anything if possible.
    _backup_file(primary)
    report['backup_path'] = str(bak_primary)
    if sibling_pat is not None:
        _backup_file(sibling_pat)
        report['sibling_pat_backup_path'] = str(bak_pat)

    try:
        _atomic_write_verified(primary, new_blob, report['output_sha256'], verify_card_parse)
        if sibling_pat is not None:
            _atomic_write_verified(sibling_pat, new_blob, report['output_sha256'], verify_card_parse)
            report['sibling_pat_updated'] = str(sibling_pat)
    except Exception as exc:
        print(f'[ERROR] 写入失败，原文件或 .bak 备份保留: {exc}', file=sys.stderr)
        return EXIT_ERROR, None

    print(f'[OK] 备份与原子覆盖完成: {primary}')
    print(f'     原文件备份: {bak_primary}')
    if sibling_pat is not None:
        print(f'     已同步更新: {sibling_pat} (备份: {bak_pat})')
    print('     安全提示: 开机后请检查 Z30\\WL.LOG 首行是否为 S=01；如遇异常可放空文件 Z30\\WL.SKIP 跳过加载。')
    return EXIT_OK, report


def run_auto_sd(
    *,
    expected_resident_id: int | None = lvp_ptp.RESIDENT_ID_DEFAULT,
    allow_universal: bool = False,
    verify_card_parse: Callable[[bytes], object] | None = None,
    dry_run: bool = False,
    assume_yes: bool = False,
    drives: list[dict] | None = None,
    input_fn: Callable[[str], str] = input,
) -> tuple[int, dict | None]:
    candidates = find_sd_patch_candidates(drives)
    if not candidates:
        print('[INFO] 未检测到包含 Z30\\WL.PATCH（或 Z30\\WL.PAT）的可移动 SD 卡/U 盘。')
        print('       仅扫描可移动驱动器（已严格跳过固定硬盘与系统盘 C:）。')
        print('       请插入相机 SD 卡后重试，或直接将 WL.PATCH 拖拽到 inject_patch.bat。')
        return EXIT_NO_CARD, None

    if len(candidates) == 1:
        chosen = candidates[0]
        print('检测到 1 张可移动卡:')
        _print_candidate(chosen)
    else:
        print(f'检测到 {len(candidates)} 张含 Z30\\WL.PATCH 的可移动卡，请选择编号:')
        for idx, cand in enumerate(candidates, 1):
            _print_candidate(cand, index=idx)
        chosen = None
        for _attempt in range(3):
            raw_choice = _prompt_line(f'请输入编号 1-{len(candidates)}（直接回车取消）: ', input_fn).strip()
            if not raw_choice or raw_choice.lower() in ('q', 'n', 'no'):
                print('[CANCEL] 已取消，未改动任何文件。')
                return EXIT_CANCELLED, None
            if raw_choice.isdigit() and 1 <= int(raw_choice) <= len(candidates):
                chosen = candidates[int(raw_choice) - 1]
                break
            print(f'[WARN] 无效编号 {raw_choice!r}，请输入 1 到 {len(candidates)}。')
        if chosen is None:
            print('[CANCEL] 未选择有效编号，已取消，未改动任何文件。')
            return EXIT_CANCELLED, None

    print()
    return safe_inject_in_place(
        chosen['primary'],
        sibling_pat=chosen['sibling_pat'],
        expected_resident_id=expected_resident_id,
        allow_universal=allow_universal,
        verify_card_parse=verify_card_parse,
        dry_run=dry_run,
        assume_yes=assume_yes,
        input_fn=input_fn,
    )


def _load_card_parse(verify_repo: Path) -> Callable[[bytes], object]:
    src = verify_repo / 'src'
    if not (src / 'z30_extensions' / 'card.py').is_file():
        raise RuntimeError(f'--verify-repo is not a wonder-lantern-z30 checkout: {verify_repo}')
    if str(src) not in sys.path:
        sys.path.insert(0, str(src))
    from z30_extensions import card

    return card.parse


def _default_out_dir(_input_path: Path | None = None) -> Path:
    return HERE / 'output'


def _pick_patch_file_gui() -> Path | None:
    """Open a native Windows file dialog to choose a WL.PATCH file; returns None if cancelled."""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    try:
        root.withdraw()
        try:
            root.attributes('-topmost', True)
        except tk.TclError:
            pass
        selected = filedialog.askopenfilename(
            parent=root,
            title='请选择要打包的 WL.PATCH 文件',
            filetypes=[
                ('Wonder Lantern 补丁', 'WL.PATCH WL.PAT *.PATCH *.PAT'),
                ('所有文件', '*.*'),
            ],
        )
    finally:
        root.destroy()
    return Path(selected) if selected else None


def _prompt_patch_file(
    picker_fn: Callable[[], Path | None] | None,
    input_fn: Callable[[str], str],
) -> Path | None:
    active_picker = picker_fn or _pick_patch_file_gui
    try:
        return active_picker()
    except Exception as exc:
        print(f'[WARN] 无法打开系统文件选择窗口（{exc}），切换为手动输入路径。', file=sys.stderr)
        raw = _prompt_line('请输入 WL.PATCH 文件路径（可直接拖入窗口，回车取消）: ', input_fn).strip()
        if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
            raw = raw[1:-1]
        return Path(raw) if raw else None


def _write_separate_output(
    in_path: Path,
    new_blob: bytes,
    report: dict,
    *,
    output_path: Path | None = None,
    out_dir: Path | None = None,
    verify_card_parse: Callable[[bytes], object] | None = None,
    overwrite: bool = False,
    interactive_overwrite: bool = False,
    assume_yes: bool = False,
    input_fn: Callable[[str], str] = input,
) -> tuple[int, dict | None]:
    if output_path is not None:
        out_patch = output_path.resolve()
        if out_patch == in_path:
            print('[ERROR] Refusing to overwrite input WL.PATCH in place; use --in-place or a separate output path.', file=sys.stderr)
            return EXIT_ERROR, None
        report_path = out_patch.with_suffix('.inject-report.json')
        sums_path = out_patch.parent / 'SHA256SUMS.txt'
        rel_patch = out_patch.name
        rel_report = report_path.name
    else:
        target_dir = (out_dir or _default_out_dir(in_path)).resolve()
        out_patch = target_dir / 'Z30' / 'WL.PATCH'
        if out_patch == in_path:
            print('[ERROR] Refusing to overwrite input WL.PATCH in place; use --in-place or a separate --out-dir.', file=sys.stderr)
            return EXIT_ERROR, None
        report_path = target_dir / 'inject-report.json'
        sums_path = target_dir / 'SHA256SUMS.txt'
        rel_patch = 'Z30/WL.PATCH'
        rel_report = 'inject-report.json'

    existing = [p for p in (out_patch, report_path, sums_path) if p.exists()]
    bak_path = None
    if existing and not overwrite:
        if interactive_overwrite:
            if not assume_yes:
                print(f'输出位置已存在旧文件: {out_patch}')
                ans = _prompt_line('是否先将旧 WL.PATCH 备份为 .bak 并覆盖输出？[Y/N] (默认 N): ', input_fn).strip().lower()
                if ans not in ('y', 'yes'):
                    print('[CANCEL] 已取消，未改动任何文件。')
                    return EXIT_CANCELLED, None
            if out_patch.is_file():
                bak_path = _backup_file(out_patch)
                report['backup_path'] = str(bak_path)
        else:
            print(f'[ERROR] Output already exists: {", ".join(str(p) for p in existing)} (pass --overwrite to replace)', file=sys.stderr)
            return EXIT_ERROR, None

    out_patch.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_verified(out_patch, new_blob, report['output_sha256'], verify_card_parse)
    report['output_path'] = str(out_patch)
    report_bytes = (json.dumps(report, indent=2, ensure_ascii=False) + '\n').encode('utf-8')
    report_path.write_bytes(report_bytes)
    sums_text = (
        f'{report["output_sha256"]}  {rel_patch}\n'
        f'{hashlib.sha256(report_bytes).hexdigest()}  {rel_report}\n'
    )
    sums_path.write_text(sums_text, encoding='utf-8', newline='\n')

    markers = report['marker']
    if lvp_ptp.ASSET_MARKER_ASCII in new_blob:
        markers = f'{markers} + {lvp_ptp.ASSET_MARKER_ASCII.decode("ascii")}'
    if lvp_ptp.DELETE_MARKER_ASCII in new_blob:
        markers = f'{markers} + {lvp_ptp.DELETE_MARKER_ASCII.decode("ascii")} (flags={lvp_ptp.LVP_FLAGS})'
    print(f'[OK] 打包注入完成（原文件未修改）: {out_patch}')
    if bak_path is not None:
        print(f'     旧输出已备份: {bak_path}')
    print(f'     大小: {report["input_bytes"]} -> {report["output_bytes"]} B (tail +{report["added_tail_bytes"]} B, pad {report["tail_pad_bytes"]} B)')
    print(f'     结构: edits={report["edits_count"]} (+0), init {report["old_init_functions"]}->{report["new_init_functions"]}, relocs {report["old_relocs"]}->{report["new_relocs"]}')
    print(f'     标识: {markers}, CRC32={report["output_body_crc32"]}, card.parse={"OK" if report["card_parse_verified"] else "skipped"}')
    print(f'     SHA-256: {report["output_sha256"]}')
    print(f'     报告: {report_path}')
    print('     提示: 可直接将该 WL.PATCH 传到手机，通过 NikonFlow 设置页「更新相机 WL.PATCH」无线推送。')
    return EXIT_OK, report


def run_pick_file(
    *,
    in_place: bool = False,
    output_path: Path | None = None,
    out_dir: Path | None = None,
    expected_resident_id: int | None = lvp_ptp.RESIDENT_ID_DEFAULT,
    allow_universal: bool = False,
    verify_card_parse: Callable[[bytes], object] | None = None,
    overwrite: bool = False,
    dry_run: bool = False,
    assume_yes: bool = False,
    picker_fn: Callable[[], Path | None] | None = None,
    input_fn: Callable[[str], str] = input,
) -> tuple[int, dict | None]:
    print('正在打开文件选择器，请选择作者构建器生成的 WL.PATCH ...')
    selected = _prompt_patch_file(picker_fn, input_fn)
    if selected is None:
        print('[CANCEL] 未选择文件，已取消，未改动任何文件。')
        return EXIT_CANCELLED, None
    in_path = selected.resolve()
    print(f'已选择文件: {in_path}')
    if not in_path.is_file():
        print(f'[ERROR] 找不到所选文件: {in_path}', file=sys.stderr)
        return EXIT_ERROR, None

    if in_place:
        return safe_inject_in_place(
            in_path,
            expected_resident_id=expected_resident_id,
            allow_universal=allow_universal,
            verify_card_parse=verify_card_parse,
            dry_run=dry_run,
            assume_yes=assume_yes,
            input_fn=input_fn,
        )

    raw = in_path.read_bytes()
    try:
        new_blob, report = inject_bytes(
            raw,
            expected_resident_id=expected_resident_id,
            allow_universal=allow_universal,
            verify_card_parse=verify_card_parse,
        )
    except AlreadyInjectedError as exc:
        print(f'[SKIP] {exc}', file=sys.stderr)
        return EXIT_ALREADY_INJECTED, None
    except Exception as exc:
        print(f'[ERROR] 校验或注入失败（未写入任何文件）: {exc}', file=sys.stderr)
        return EXIT_ERROR, None

    report['input_path'] = str(in_path)
    if dry_run:
        print(
            f'[CHECK OK] {in_path}: {report["input_bytes"]} -> {report["output_bytes"]} B '
            f'(tail +{report["added_tail_bytes"]} B, init {report["old_init_functions"]}->{report["new_init_functions"]}, '
            f'edits={report["edits_count"]} unchanged, sha256={report["output_sha256"]})'
        )
        return EXIT_OK, report

    return _write_separate_output(
        in_path,
        new_blob,
        report,
        output_path=output_path,
        out_dir=out_dir,
        verify_card_parse=verify_card_parse,
        overwrite=overwrite,
        interactive_overwrite=True,
        assume_yes=assume_yes,
        input_fn=input_fn,
    )


def run_interactive_mode(
    *,
    output_path: Path | None = None,
    out_dir: Path | None = None,
    expected_resident_id: int | None = lvp_ptp.RESIDENT_ID_DEFAULT,
    allow_universal: bool = False,
    verify_card_parse: Callable[[bytes], object] | None = None,
    overwrite: bool = False,
    dry_run: bool = False,
    assume_yes: bool = False,
    drives: list[dict] | None = None,
    picker_fn: Callable[[], Path | None] | None = None,
    input_fn: Callable[[str], str] = input,
) -> tuple[int, dict | None]:
    target_dir = (out_dir or _default_out_dir()).resolve()
    print('请选择运行模式:')
    print('  [1] 自动检测已插入的 SD 卡 / U 盘（原位备份 .bak 并覆盖卡内 WL.PATCH）')
    print(f'  [2] 打开文件管理器选择本地 WL.PATCH（不改原文件，输出至 {target_dir / "Z30" / "WL.PATCH"}）')
    print('  [Q] 取消退出')
    print()
    choice = _prompt_line('请输入模式编号 [1/2/Q]: ', input_fn).strip().lower()
    if choice == '1':
        print()
        return run_auto_sd(
            expected_resident_id=expected_resident_id,
            allow_universal=allow_universal,
            verify_card_parse=verify_card_parse,
            dry_run=dry_run,
            assume_yes=assume_yes,
            drives=drives,
            input_fn=input_fn,
        )
    if choice == '2':
        print()
        return run_pick_file(
            output_path=output_path,
            out_dir=out_dir,
            expected_resident_id=expected_resident_id,
            allow_universal=allow_universal,
            verify_card_parse=verify_card_parse,
            overwrite=overwrite,
            dry_run=dry_run,
            assume_yes=assume_yes,
            picker_fn=picker_fn,
            input_fn=input_fn,
        )
    print('[CANCEL] 已取消，未改动任何文件。')
    return EXIT_CANCELLED, None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('input_patch', nargs='?', type=Path, default=None, help='Author-built WL.PATCH input file')
    p.add_argument('--interactive', action='store_true', help='Choose between [1] auto-SD and [2] file picker')
    p.add_argument('--pick', action='store_true', help='Open Windows file picker to select a WL.PATCH file')
    p.add_argument('--auto-sd', action='store_true', help='Scan Windows removable drives (non-C:) for Z30\\WL.PATCH')
    p.add_argument('--in-place', action='store_true', help='Confirm (Y/N), back up .bak, and atomically replace input_patch')
    p.add_argument('-o', '--output', type=Path, default=None, help='Output WL.PATCH path (overrides --out-dir)')
    p.add_argument('--out-dir', type=Path, default=None, help='Output folder (default: <project>\\output; writes Z30/WL.PATCH, inject-report.json, SHA256SUMS.txt)')
    p.add_argument('--resident-id', default=f'{lvp_ptp.RESIDENT_ID_DEFAULT:#010x}',
                   help='Expected resident_id (hex, default 0x6926a9df; pass "any" to skip check)')
    p.add_argument('--allow-universal', action='store_true', help='Also accept universal patches with resident_id == 0')
    p.add_argument('--verify-repo', type=Path, default=None, help='Optional wonder-lantern-z30 repo to verify via upstream card.parse()')
    p.add_argument('--overwrite', action='store_true', help='Allow overwriting existing separate output WL.PATCH')
    p.add_argument('--dry-run', action='store_true', help='Validate and preview without writing any files or .bak backups')
    p.add_argument('--check-only', action='store_true', help='Alias for --dry-run (non-destructive validate)')
    p.add_argument('--yes', '-y', action='store_true', help='Skip interactive Y/N confirmation (automation/tests)')
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            try:
                stream.reconfigure(encoding='utf-8', errors='replace')
            except (AttributeError, OSError, ValueError):
                pass
    args = parse_args(argv)
    dry_run = bool(args.dry_run or args.check_only)
    expected_rid = None if args.resident_id.lower() == 'any' else int(args.resident_id, 0)
    verify_fn = _load_card_parse(args.verify_repo.resolve()) if args.verify_repo else None

    mode_count = sum(bool(x) for x in (args.auto_sd, args.pick, args.interactive))
    if mode_count > 1:
        print('[ERROR] --auto-sd, --pick, and --interactive are mutually exclusive.', file=sys.stderr)
        return EXIT_ERROR

    if args.interactive:
        if args.input_patch is not None:
            print('[ERROR] --interactive cannot be combined with an explicit input_patch path.', file=sys.stderr)
            return EXIT_ERROR
        code, _ = run_interactive_mode(
            output_path=args.output,
            out_dir=args.out_dir,
            expected_resident_id=expected_rid,
            allow_universal=args.allow_universal,
            verify_card_parse=verify_fn,
            overwrite=args.overwrite,
            dry_run=dry_run,
            assume_yes=args.yes,
        )
        return code

    if args.pick:
        if args.input_patch is not None:
            print('[ERROR] --pick cannot be combined with an explicit input_patch path.', file=sys.stderr)
            return EXIT_ERROR
        code, _ = run_pick_file(
            in_place=args.in_place,
            output_path=args.output,
            out_dir=args.out_dir,
            expected_resident_id=expected_rid,
            allow_universal=args.allow_universal,
            verify_card_parse=verify_fn,
            overwrite=args.overwrite,
            dry_run=dry_run,
            assume_yes=args.yes,
        )
        return code

    if args.auto_sd:
        if args.input_patch is not None:
            print('[ERROR] --auto-sd cannot be combined with an explicit input_patch path.', file=sys.stderr)
            return EXIT_ERROR
        code, _ = run_auto_sd(
            expected_resident_id=expected_rid,
            allow_universal=args.allow_universal,
            verify_card_parse=verify_fn,
            dry_run=dry_run,
            assume_yes=args.yes,
        )
        return code

    if args.input_patch is None:
        print('[ERROR] 请指定 WL.PATCH 路径，或使用 --interactive / --pick / --auto-sd。', file=sys.stderr)
        return EXIT_ERROR

    if args.in_place:
        code, _ = safe_inject_in_place(
            args.input_patch,
            expected_resident_id=expected_rid,
            allow_universal=args.allow_universal,
            verify_card_parse=verify_fn,
            dry_run=dry_run,
            assume_yes=args.yes,
        )
        return code

    in_path = args.input_patch.resolve()
    if not in_path.is_file():
        print(f'[ERROR] Input WL.PATCH not found: {in_path}', file=sys.stderr)
        return EXIT_ERROR

    raw = in_path.read_bytes()
    try:
        new_blob, report = inject_bytes(
            raw,
            expected_resident_id=expected_rid,
            allow_universal=args.allow_universal,
            verify_card_parse=verify_fn,
        )
    except AlreadyInjectedError as exc:
        print(f'[SKIP] {exc}', file=sys.stderr)
        return EXIT_ALREADY_INJECTED
    except Exception as exc:
        print(f'[ERROR] 注入失败: {exc}', file=sys.stderr)
        return EXIT_ERROR

    report['input_path'] = str(in_path)
    if dry_run:
        print(
            f'[CHECK OK] {in_path}: {report["input_bytes"]} -> {report["output_bytes"]} B '
            f'(tail +{report["added_tail_bytes"]} B, init {report["old_init_functions"]}->{report["new_init_functions"]}, '
            f'edits={report["edits_count"]} unchanged, sha256={report["output_sha256"]})'
        )
        return EXIT_OK

    code, _ = _write_separate_output(
        in_path,
        new_blob,
        report,
        output_path=args.output,
        out_dir=args.out_dir,
        verify_card_parse=verify_fn,
        overwrite=args.overwrite,
        interactive_overwrite=False,
        assume_yes=args.yes,
    )
    return code


if __name__ == '__main__':
    raise SystemExit(main())
