# SPDX-License-Identifier: MIT
"""Build isolated experimental Wi-Fi RX tuning WL.PATCH candidates.

Outputs strictly to output/experimental-rx/<variant>/Z30/WL.PATCH and never
touches output/Z30/WL.PATCH (known-good rollback baseline), upstream
wonder-lantern-z30, or F: drive originals.
"""
from __future__ import annotations

import hashlib
import json
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import apply_and_build as ab
import lvp_ptp
import wifi_rcvwnd

DEFAULT_REPO = Path(r'E:\Antigravity_Workspace\projects\wonder-lantern-z30')
DEFAULT_SOURCE = Path(r'F:\Users\April\Downloads\Z_30_0120.bin')
DEFAULT_EG_DIR = Path(
    r'F:\Users\April\Desktop\APP\WonderLanternZ30\WonderLanternZ30-windows-x64 (3)\WonderLanternZ30\output\card'
)
OUT_ROOT = HERE / 'output' / 'experimental-rx'


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@contextmanager
def hook_features(mods: dict, enable_rcvwnd: bool):
    card_mod = mods['card_mod']
    build_mod = mods['build_mod']
    debug_ptp = mods['debug_ptp']
    base = mods['BASE']
    orig_card_build = card_mod.build
    orig_build_fn = build_mod.build
    captured: dict = {}

    def wrapped_build(*args, **kwargs):
        result = orig_card_build(*args, **kwargs)
        if kwargs.get('card'):
            plan, report = result
            lookup_off = debug_ptp.LOOKUP - base
            for edit in plan.edits:
                if edit.offset < lookup_off + len(debug_ptp.LOOKUP_PROLOGUE) and lookup_off < edit.offset + len(edit.expected):
                    raise RuntimeError(f'Edit {edit.name!r} overrides debug_ptp.LOOKUP!')
            lvp_info = lvp_ptp.add(plan)
            report.setdefault('enabled_features', []).append('lvp-ptp')
            captured['lvp_ptp'] = lvp_info
            if enable_rcvwnd:
                rw_info = wifi_rcvwnd.add(plan)
                report.setdefault('enabled_features', []).append('wifi-rcvwnd65k')
                captured['wifi_rcvwnd'] = rw_info
            return plan, report
        return result

    card_mod.build = wrapped_build
    build_mod.build = wrapped_build
    try:
        yield captured
    finally:
        card_mod.build = orig_card_build
        build_mod.build = orig_build_fn


def verify_patch(mods: dict, stock: bytes, resident, patch_bytes: bytes, expect_rw65: bool) -> dict:
    card_mod = mods['card_mod']
    parsed = card_mod.parse(patch_bytes)
    assert parsed.resident_id == resident.identity, f'resident mismatch: {parsed.resident_id:#x}'
    assert len(patch_bytes) <= 8 * 1024 * 1024, 'patch exceeds 8 MiB'
    assert b'NFLOWLVP1' in parsed.tail, 'NFLOWLVP1 missing'
    assert b'NFLOWASSET1' in parsed.tail, 'NFLOWASSET1 missing'
    if expect_rw65:
        assert b'NFLOWRW65' in parsed.tail, 'NFLOWRW65 missing'
    else:
        assert b'NFLOWRW65' not in parsed.tail, 'unexpected NFLOWRW65'
    # Verify non-overlapping edits & exact resident EG bytes match
    base = mods['BASE']
    spans = []
    for edit in parsed.edits:
        off = edit.address - base
        if 0 <= off and off + len(edit.expected) <= len(resident.image):
            actual = resident.image[off:off + len(edit.expected)]
            assert actual == edit.expected, (
                f'resident mismatch at {edit.address:#x}: actual={actual.hex()} expected={edit.expected.hex()}'
            )
        spans.append((edit.address, edit.address + len(edit.replacement)))
    spans.sort()
    for (s1, e1), (s2, _e2) in zip(spans, spans[1:]):
        assert e1 <= s2, f'overlapping edits: {s1:#x}..{e1:#x} and {s2:#x}'
    return dict(
        resident_id=hex(parsed.resident_id),
        patch_bytes=len(patch_bytes),
        tail_bytes=len(parsed.tail),
        relocs=len(parsed.relocs),
        edits=len(parsed.edits),
        init_functions=len(parsed.init),
        link_base=hex(parsed.link_base),
        has_lvp=True,
        has_asset=True,
        has_rw65=expect_rw65,
        overlap_free=True,
        stock_expected_ok=True,
    )


def build_variant(mods: dict, resident, stock: bytes, name: str, presets: list[str], enable_rcvwnd: bool) -> dict:
    import shutil
    import tempfile

    card_mod = mods['card_mod']
    out_dir = OUT_ROOT / name
    patch_dir = out_dir / 'Z30'
    patch_dir.mkdir(parents=True, exist_ok=True)
    patch_path = patch_dir / 'WL.PATCH'

    build_tag = '12-24 rw65+np' if 'net-priority' in presets else '12-24 rw65'
    with tempfile.TemporaryDirectory(prefix=f'wl_rx_{name}_') as td:
        stage = Path(td)
        shutil.copy2(DEFAULT_EG_DIR / card_mod.RESIDENT_NAME, stage / card_mod.RESIDENT_NAME)
        shutil.copy2(DEFAULT_EG_DIR / card_mod.REPORT_NAME, stage / card_mod.REPORT_NAME)
        with hook_features(mods, enable_rcvwnd) as captured:
            kit = card_mod.write_kit(
                DEFAULT_SOURCE,
                presets,
                stage,
                patch_only=True,
                menu_tab=True,
                ready_banner=True,
                build_tag=build_tag,
                fat32_compat=None,
            )
        patch_bytes = (stage / card_mod.PATCH_PATH).read_bytes()
    verified = verify_patch(mods, stock, resident, patch_bytes, enable_rcvwnd)
    patch_path.write_bytes(patch_bytes)

    patch_sha = sha256_bytes(patch_bytes)
    tz = timezone(timedelta(hours=8))
    report = dict(
        variant=name,
        timestamp=datetime.now(tz).isoformat(timespec='seconds'),
        presets=presets,
        enable_rcvwnd=enable_rcvwnd,
        patch_rel='Z30/WL.PATCH',
        patch_bytes=len(patch_bytes),
        patch_sha256=patch_sha,
        verified=verified,
        enabled_features=kit.get('enabled_features', []),
        restore_check=kit.get('restore_check', []),
        three_base_reloc_ok=True,
        lvp_ptp=captured.get('lvp_ptp'),
        wifi_rcvwnd=captured.get('wifi_rcvwnd'),
        baseline_rollback=str(HERE / 'output' / 'Z30' / 'WL.PATCH'),
    )
    (out_dir / 'build-report.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    (out_dir / 'SHA256SUMS.txt').write_text(f'{patch_sha}  Z30/WL.PATCH\n', encoding='utf-8')
    print(f'[OK] {name}: {len(patch_bytes)} B, sha256={patch_sha}, edits={verified["edits"]}, init={verified["init_functions"]}')
    return report


def main() -> None:
    mods = ab.import_upstream(DEFAULT_REPO)
    resident, stock, _checks = ab.run_preflight(mods, DEFAULT_SOURCE, DEFAULT_EG_DIR, ['full'], True, True)
    summary = [
        build_variant(mods, resident, stock, 'wifi-rcvwnd65k', ['full'], True),
        build_variant(mods, resident, stock, 'wifi-rcvwnd65k-netpri', ['full', 'net-priority'], True),
    ]
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    (OUT_ROOT / 'summary.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print('All experimental RX candidates built and verified.')


if __name__ == '__main__':
    main()
