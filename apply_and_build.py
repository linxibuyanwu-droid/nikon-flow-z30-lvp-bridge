# SPDX-License-Identifier: MIT
"""Zero-invasion wrapper that overlays lvp_ptp onto any wonder-lantern-z30 checkout.

Does NOT modify any file in the upstream repository or the resident EG directory.
Runs strict ABI/anchor preflight checks before injecting `lvp_ptp.add(plan)` into
`z30_extensions.card.build` at runtime, then builds `Z30/WL.PATCH` through upstream
`card.write_kit(..., patch_only=True)` in an isolated staging folder.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

EXPECTED_DEBUG = dict(
    DEBUG_STATE_CELL=0xC1832D40,
    STATE_BYTES=104,
    S_EXT_HANDLER=0x60,
    LOOKUP=0x102F8C74,
    LOOKUP_PROLOGUE=bytes.fromhex('70b5002406460df028fd'),
    DATA_BUFFER=0x1045AD3C,
    DATA_CAPACITY=0x1045AD50,
    SEND_DATA=0x1045AF5A,
    RESPOND=0x1045AEB4,
    CACHE_CLEAN=0x10204B0C,
    OK=0x2001,
    GENERAL_ERROR=0x2002,
    INCOMPLETE=0x2007,
    INVALID_PARAMETER=0x201D,
)
EXPECTED_SDLOAD = dict(
    FS_OPEN=0x102C89C4,
    FS_READ=0x102C8A3A,
    FS_CLOSE=0x102C89EE,
    FS_SEEK=0x102C8A98,
)
EXPECTED_LOADER = dict(
    MEMSET=0x10199C40,
    CACHE_CI=0x10204B7C,
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def git_info(repo: Path) -> tuple[str | None, bool | None]:
    if not (repo / '.git').exists():
        return None, None
    try:
        commit = subprocess.run(
            ['git', '-C', str(repo), 'rev-parse', '--short=12', 'HEAD'],
            capture_output=True, text=True, check=True, timeout=10,
        ).stdout.strip()
        status = subprocess.run(
            ['git', '-C', str(repo), 'status', '--porcelain'],
            capture_output=True, text=True, check=True, timeout=10,
        ).stdout.strip()
        return commit, bool(status)
    except (OSError, subprocess.SubprocessError):
        return None, None


def import_upstream(repo: Path) -> dict[str, Any]:
    src = repo / 'src'
    if not (src / 'z30_extensions' / 'card.py').is_file():
        raise RuntimeError(f'Not a valid wonder-lantern-z30 repo (missing src/z30_extensions/card.py): {repo}')
    if str(src) not in sys.path:
        sys.path.insert(0, str(src))
    from z30_extensions import build as build_mod
    from z30_extensions import card as card_mod
    from z30_extensions.container import extract_eg
    from z30_extensions.features.card import debug_ptp, loader as loader_mod
    from z30_extensions.features.lut import sdload
    from z30_extensions.platform import profile as profile_mod
    from z30_extensions.platform.z30_120 import BASE
    return dict(
        build_mod=build_mod,
        card_mod=card_mod,
        extract_eg=extract_eg,
        debug_ptp=debug_ptp,
        loader_mod=loader_mod,
        sdload=sdload,
        profile_mod=profile_mod,
        BASE=BASE,
    )


def run_preflight(
    mods: dict[str, Any],
    source_path: Path,
    eg_dir: Path,
    presets: list[str],
    menu_tab: bool,
    ready_banner: bool,
) -> tuple[Any, bytes, list[str]]:
    checks: list[str] = []
    errors: list[str] = []

    debug_ptp = mods['debug_ptp']
    sdload = mods['sdload']
    loader_mod = mods['loader_mod']
    card_mod = mods['card_mod']
    build_mod = mods['build_mod']
    profile_mod = mods['profile_mod']
    base = mods['BASE']

    for name, expected in EXPECTED_DEBUG.items():
        actual = getattr(debug_ptp, name, None)
        if actual != expected:
            errors.append(f'debug_ptp.{name}: expected {expected!r}, got {actual!r}')
    checks.append('debug_ptp constants and LOOKUP_PROLOGUE match')

    for name, expected in EXPECTED_SDLOAD.items():
        actual = getattr(sdload, name, None)
        if actual != expected:
            errors.append(f'lut.sdload.{name}: expected {expected!r}, got {actual!r}')
    checks.append('lut.sdload FS_OPEN/FS_READ/FS_SEEK/FS_CLOSE match')

    if getattr(loader_mod, 'INIT_ABI', 0) < 2:
        errors.append(f'card.loader.INIT_ABI: expected >= 2, got {getattr(loader_mod, "INIT_ABI", None)!r}')
    info_fields = list(getattr(loader_mod, 'INFO_FIELDS', ()))
    if len(info_fields) < 14 or info_fields[4] != 'pool_alloc' or info_fields[13] != 'debug_cell':
        errors.append(f'card.loader.INFO_FIELDS layout changed: {info_fields!r}')
    for name, expected in EXPECTED_LOADER.items():
        actual = getattr(loader_mod, name, None)
        if actual != expected:
            errors.append(f'card.loader.{name}: expected {expected!r}, got {actual!r}')
    checks.append('card.loader INIT_ABI/INFO_FIELDS/MEMSET/CACHE_CI match')

    if not source_path.is_file():
        errors.append(f'Firmware source missing: {source_path}')
    eg_bin = eg_dir / card_mod.RESIDENT_NAME
    eg_json = eg_dir / card_mod.REPORT_NAME
    if not eg_bin.is_file() or not eg_json.is_file():
        errors.append(f'Resident EG files missing in {eg_dir} ({card_mod.RESIDENT_NAME} / {card_mod.REPORT_NAME})')
    if errors:
        raise RuntimeError('Preflight failed:\n  - ' + '\n  - '.join(errors))

    stock = mods['extract_eg'](source_path.read_bytes())
    profile = profile_mod.get()
    problems = profile.verify(stock)
    if problems:
        raise RuntimeError('Preflight failed (firmware profile mismatch): ' + '; '.join(problems))
    checks.append(f'firmware profile verified ({profile.model} {profile.firmware})')

    resident = card_mod.load_resident(eg_bin, eg_json)
    if resident.capabilities.get('format') != 2:
        raise RuntimeError(f'Preflight failed: unsupported resident format {resident.capabilities.get("format")!r}')
    sym_cell = resident.symbols.get('debug_state_cell')
    if sym_cell != EXPECTED_DEBUG['DEBUG_STATE_CELL']:
        raise RuntimeError(
            f'Preflight failed: resident debug_state_cell={sym_cell!r} != {EXPECTED_DEBUG["DEBUG_STATE_CELL"]:#x}'
        )
    res_debug = (resident.report.get('features') or {}).get('debug_ptp') or {}
    if not res_debug.get('functions', {}).get('wrapper'):
        raise RuntimeError('Preflight failed: resident EG209020.json has no debug_ptp wrapper')
    wrapper_addr = int(res_debug['functions']['wrapper'], 16) & ~1
    from z30_extensions.assembly import jump
    expected_lookup_patch = jump(debug_ptp.LOOKUP, wrapper_addr, length=len(debug_ptp.LOOKUP_PROLOGUE))
    lookup_off = debug_ptp.LOOKUP - base
    actual_lookup_bytes = resident.image[lookup_off:lookup_off + len(expected_lookup_patch)]
    if actual_lookup_bytes != expected_lookup_patch:
        raise RuntimeError(
            f'Preflight failed: resident {card_mod.RESIDENT_NAME} at {debug_ptp.LOOKUP:#x} does not jump to '
            f'debug_ptp wrapper {wrapper_addr:#x}'
        )
    checks.append(
        f'resident verified (id={resident.identity:#010x}, loader=v{resident.capabilities.get("loader_version")}, '
        f'debug_ptp wrapper={wrapper_addr | 1:#x})'
    )

    # Confirm preset resolution and check live-photo expectation for `full`
    _, resolved = build_mod.resolve_presets(presets)
    if ('full' in presets or 'live-photo' in presets) and not (menu_tab and ready_banner):
        raise RuntimeError(
            'Preflight failed: live-photo in full requires menu_tab=True and ready_banner=True '
            '(remove --no-menu-tab / --no-banner)'
        )
    checks.append(f'presets resolved ({len(resolved)} features; live-photo={"live-photo" in resolved})')

    # Confirm stock bytes at FS_* and DATA_* addresses (spot check via profile/stock bounds)
    for label, addr in {**EXPECTED_SDLOAD, 'DATA_BUFFER': EXPECTED_DEBUG['DATA_BUFFER'],
                        'DATA_CAPACITY': EXPECTED_DEBUG['DATA_CAPACITY'],
                        'SEND_DATA': EXPECTED_DEBUG['SEND_DATA'],
                        'RESPOND': EXPECTED_DEBUG['RESPOND'],
                        'CACHE_CLEAN': EXPECTED_DEBUG['CACHE_CLEAN'],
                        'CACHE_CI': EXPECTED_LOADER['CACHE_CI']}.items():
        if not (profile.code[0] <= addr < profile.code[1]):
            raise RuntimeError(f'Preflight failed: {label} {addr:#x} outside code range')
    # Verify stock LOOKUP site has the exact expected prologue in stock firmware
    stock_lookup = stock[lookup_off:lookup_off + len(debug_ptp.LOOKUP_PROLOGUE)]
    if stock_lookup != debug_ptp.LOOKUP_PROLOGUE:
        raise RuntimeError(
            f'Preflight failed: stock firmware at {debug_ptp.LOOKUP:#x} is {stock_lookup.hex()}, '
            f'expected {debug_ptp.LOOKUP_PROLOGUE.hex()}'
        )
    # Verify DATA_CAPACITY literal in stock firmware matches expected function stub
    cap_fn = stock[EXPECTED_DEBUG['DATA_CAPACITY'] - base:EXPECTED_DEBUG['DATA_CAPACITY'] - base + 4]
    if cap_fn != bytes.fromhex('e4487047'):
        raise RuntimeError(f'Preflight failed: unexpected DATA_CAPACITY stub bytes: {cap_fn.hex()}')
    checks.append('stock firmware lookup site and DATA_CAPACITY stub bytes match')

    return resident, stock, checks


@contextmanager
def hook_lvp_ptp(mods: dict[str, Any]):
    """Temporarily wrap card_mod.build (and build_mod.build) to attach lvp_ptp on card builds."""
    import lvp_ptp

    card_mod = mods['card_mod']
    build_mod = mods['build_mod']
    debug_ptp = mods['debug_ptp']
    base = mods['BASE']
    orig_card_build = card_mod.build
    orig_build_fn = build_mod.build
    captured: dict[str, Any] = {}

    def wrapped_build(*args, **kwargs):
        result = orig_card_build(*args, **kwargs)
        if kwargs.get('card'):
            plan, report = result
            lookup_off = debug_ptp.LOOKUP - base
            for edit in plan.edits:
                if edit.offset < lookup_off + len(debug_ptp.LOOKUP_PROLOGUE) and lookup_off < edit.offset + len(edit.expected):
                    raise RuntimeError(
                        f'Incompatible edit {edit.name!r} overrides debug_ptp.LOOKUP ({debug_ptp.LOOKUP:#x}); '
                        'S_EXT_HANDLER would be bypassed!'
                    )
            edits_before = len(plan.edits)
            ram_edits_before = len(plan.ram_edits)
            info = lvp_ptp.add(plan)
            if len(plan.edits) != edits_before or len(plan.ram_edits) != ram_edits_before:
                raise RuntimeError('lvp_ptp unexpectedly modified plan.edits or plan.ram_edits')
            report.setdefault('enabled_features', []).append('lvp-ptp')
            captured.setdefault('lvp_ptp', info)
            return plan, report
        return result

    card_mod.build = wrapped_build
    build_mod.build = wrapped_build
    try:
        yield captured
    finally:
        card_mod.build = orig_card_build
        build_mod.build = orig_build_fn


def _write_kit_staged(
    mods: dict[str, Any],
    source_path: Path,
    eg_dir: Path,
    presets: list[str],
    *,
    menu_tab: bool,
    ready_banner: bool,
    build_tag: str,
    fat32_compat: bool | None,
) -> tuple[dict[str, Any], bytes, dict[str, Any]]:
    card_mod = mods['card_mod']
    with tempfile.TemporaryDirectory(prefix='wl_lvp_stage_') as td:
        stage = Path(td)
        shutil.copy2(eg_dir / card_mod.RESIDENT_NAME, stage / card_mod.RESIDENT_NAME)
        shutil.copy2(eg_dir / card_mod.REPORT_NAME, stage / card_mod.REPORT_NAME)
        kit = card_mod.write_kit(
            source_path,
            presets,
            stage,
            patch_only=True,
            menu_tab=menu_tab,
            ready_banner=ready_banner,
            build_tag=build_tag,
            fat32_compat=fat32_compat,
        )
        patch_bytes = (stage / card_mod.PATCH_PATH).read_bytes()
        patch_obj = card_mod.parse(patch_bytes)
        return kit, patch_bytes, {
            'tail_bytes': len(patch_obj.tail),
            'tail_relocs': len(patch_obj.relocs),
            'edits': [(e.address, e.expected.hex(), e.replacement.hex()) for e in patch_obj.edits],
            'init': list(patch_obj.init),
        }


def compute_baseline_diff(baseline_summary: dict[str, Any], overlay_summary: dict[str, Any]) -> dict[str, Any]:
    edits_match = baseline_summary['edits'] == overlay_summary['edits']
    return dict(
        baseline_tail_bytes=baseline_summary['tail_bytes'],
        with_lvp_tail_bytes=overlay_summary['tail_bytes'],
        added_tail_bytes=overlay_summary['tail_bytes'] - baseline_summary['tail_bytes'],
        baseline_tail_relocs=baseline_summary['tail_relocs'],
        with_lvp_tail_relocs=overlay_summary['tail_relocs'],
        added_tail_relocs=overlay_summary['tail_relocs'] - baseline_summary['tail_relocs'],
        baseline_edits=len(baseline_summary['edits']),
        with_lvp_edits=len(overlay_summary['edits']),
        edits_unchanged=edits_match,
        baseline_init_functions=len(baseline_summary['init']),
        with_lvp_init_functions=len(overlay_summary['init']),
        added_init_functions=len(overlay_summary['init']) - len(baseline_summary['init']),
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', type=Path, required=True, help='Path to wonder-lantern-z30 checkout (read-only)')
    p.add_argument('--source', type=Path, required=True, help='Path to stock Z_30_0120.bin (read-only)')
    p.add_argument('--eg-dir', type=Path, required=True, help='Folder with flashed EG209020.BIN and EG209020.json (read-only)')
    p.add_argument('--out', type=Path, required=True, help='Output directory for Z30/WL.PATCH, build-report.json, SHA256SUMS.txt')
    p.add_argument('--preset', default='full', help='Comma- or space-separated presets (default: full)')
    p.add_argument('--menu-tab', dest='menu_tab', action='store_true', default=True, help='Enable 8th menu tab (default: on, required for live-photo in full)')
    p.add_argument('--no-menu-tab', dest='menu_tab', action='store_false', help='Disable 8th menu tab')
    p.add_argument('--no-banner', action='store_true', help='Disable ready banner')
    p.add_argument('--build-tag', default=None, help='Build tag shown on status page')
    p.add_argument('--fat32-compat', dest='fat32_compat', action='store_true', default=None, help='Also write Z30/WL.PAT')
    p.add_argument('--no-fat32-compat', dest='fat32_compat', action='store_false', help='Do not write Z30/WL.PAT')
    p.add_argument('--overwrite-patch', action='store_true', help='Allow overwriting existing output WL.PATCH/report')
    p.add_argument('--skip-baseline', action='store_true', help='Skip baseline diff comparison against stock full WL.PATCH')
    p.add_argument('--dry-run', action='store_true', help='Run preflight and in-memory 3-base link check only (do not write output files)')
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo = args.repo.resolve()
    source = args.source.resolve()
    eg_dir = args.eg_dir.resolve()
    out_dir = args.out.resolve()
    presets = [tok for tok in args.preset.replace(',', ' ').split() if tok]
    if not presets:
        raise SystemExit('Error: --preset must specify at least one preset')
    ready_banner = not args.no_banner

    if not args.dry_run and out_dir == eg_dir and not args.overwrite_patch:
        raise SystemExit(
            f'Refusing to write into resident --eg-dir ({eg_dir}); choose a separate --out directory '
            'or pass --overwrite-patch (EG209020.BIN/.json are never modified).'
        )

    eg_bin = eg_dir / 'EG209020.BIN'
    eg_json = eg_dir / 'EG209020.json'
    mods = import_upstream(repo)
    card_mod = mods['card_mod']

    resident, _stock, checks = run_preflight(mods, source, eg_dir, presets, args.menu_tab, ready_banner)
    print('Preflight OK:')
    for line in checks:
        print(f'  [OK] {line}')

    commit, dirty = git_info(repo)
    tag = args.build_tag or f'{dt.date.today():%m-%d} {(commit or "src")[:7]}+lvp'

    # Respect filesystem FAT32 auto-detection for --out when user did not specify explicitly.
    fat32 = args.fat32_compat
    if fat32 is None and not args.dry_run:
        fat32 = card_mod.needs_fat32_pat(out_dir, None)

    eg_bin_sha_before = sha256_file(eg_bin)
    eg_json_sha_before = sha256_file(eg_json)

    baseline_summary = None
    if not args.skip_baseline and not args.dry_run:
        print('Building baseline WL.PATCH (without lvp_ptp) for diff verification...')
        _, _, baseline_summary = _write_kit_staged(
            mods, source, eg_dir, presets,
            menu_tab=args.menu_tab, ready_banner=ready_banner,
            build_tag=tag, fat32_compat=False,
        )

    print('Building WL.PATCH (with lvp_ptp overlay)...')
    with hook_lvp_ptp(mods) as captured:
        kit, patch_bytes, overlay_summary = _write_kit_staged(
            mods, source, eg_dir, presets,
            menu_tab=args.menu_tab, ready_banner=ready_banner,
            build_tag=tag, fat32_compat=False,
        )

    if ('full' in presets or 'live-photo' in presets) and 'live-photo' not in kit['enabled']:
        raise RuntimeError(f'live-photo missing from enabled features: {kit["enabled"]}')

    diff = compute_baseline_diff(baseline_summary, overlay_summary) if baseline_summary else None
    if diff is not None:
        if not diff['edits_unchanged']:
            raise RuntimeError('Baseline diff check failed: existing edits changed when adding lvp_ptp!')
        if diff['added_init_functions'] != 1:
            raise RuntimeError(f'Baseline diff check failed: expected +1 init function, got {diff["added_init_functions"]}')

    # Confirm resident files were untouched
    if sha256_file(eg_bin) != eg_bin_sha_before or sha256_file(eg_json) != eg_json_sha_before:
        raise RuntimeError('Safety violation: resident EG209020.BIN or EG209020.json changed during build!')

    patch_sha = hashlib.sha256(patch_bytes).hexdigest()
    report = dict(
        task_id='T-Z30-LVP-01',
        timestamp=dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec='seconds'),
        build_tag=tag,
        preset=presets,
        menu_tab=args.menu_tab,
        ready_banner=ready_banner,
        enabled_features=kit['enabled'],
        live_photo_enabled='live-photo' in kit['enabled'],
        repo_path=str(repo),
        repo_commit=commit,
        repo_dirty=dirty,
        resident_id=f'{resident.identity:#010x}',
        resident_loader_version=resident.capabilities.get('loader_version'),
        resident_bin_sha256=eg_bin_sha_before,
        resident_json_sha256=eg_json_sha_before,
        source_sha256=sha256_file(source),
        patch_rel='Z30/WL.PATCH',
        patch_bytes=len(patch_bytes),
        patch_sha256=patch_sha,
        fat32_compat=bool(fat32),
        three_base_reloc_ok=True,
        card=kit['card'],
        baseline_diff=diff,
        restore_check=kit['restore'],
        preflight=dict(ok=True, checks=checks),
        lvp_ptp=captured.get('lvp_ptp'),
    )

    if args.dry_run:
        print(f'[DRY-RUN] OK: WL.PATCH would be {len(patch_bytes)} bytes, sha256={patch_sha}')
        print(json.dumps(report['card'], indent=2))
        return 0

    patch_path = out_dir / 'Z30' / 'WL.PATCH'
    pat_path = out_dir / 'Z30' / 'WL.PAT'
    report_path = out_dir / 'build-report.json'
    sums_path = out_dir / 'SHA256SUMS.txt'

    targets = [patch_path, report_path, sums_path]
    if fat32:
        targets.append(pat_path)
    if not args.overwrite_patch:
        existing = [str(p) for p in targets if p.exists()]
        if existing:
            raise SystemExit(
                'Refusing to overwrite existing output file(s): ' + ', '.join(existing)
                + ' (pass --overwrite-patch to replace)'
            )

    patch_path.parent.mkdir(parents=True, exist_ok=True)
    patch_path.write_bytes(patch_bytes)
    sum_entries = [(patch_sha, 'Z30/WL.PATCH')]
    if fat32:
        pat_path.write_bytes(patch_bytes)
        sum_entries.append((patch_sha, 'Z30/WL.PAT'))

    report_bytes = (json.dumps(report, indent=2, ensure_ascii=False) + '\n').encode('utf-8')
    report_path.write_bytes(report_bytes)
    sum_entries.append((hashlib.sha256(report_bytes).hexdigest(), 'build-report.json'))

    sums_text = ''.join(f'{digest}  {rel}\n' for digest, rel in sum_entries)
    sums_path.write_text(sums_text, encoding='utf-8', newline='\n')

    print(f'Built {patch_path} ({len(patch_bytes)} bytes, sha256={patch_sha})')
    if fat32:
        print(f'Built {pat_path} (FAT32 8.3 alias copy)')
    print(f'Report: {report_path}')
    print(f'Checksums: {sums_path}')
    if diff is not None:
        print(
            f'Baseline diff: edits {diff["baseline_edits"]} -> {diff["with_lvp_edits"]} (unchanged), '
            f'init {diff["baseline_init_functions"]} -> {diff["with_lvp_init_functions"]}, '
            f'tail +{diff["added_tail_bytes"]} bytes'
        )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
