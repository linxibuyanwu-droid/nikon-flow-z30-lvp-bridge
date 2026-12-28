# SPDX-License-Identifier: MIT
"""Read-only whitelisted Live Photo (LVP_nnnn.JPG) PTP extension for Nikon Z30 C 1.20.

Hooks into resident `debug_ptp` (EG209020.BIN v2.5) via DEBUG_STATE_CELL (0xC1832D40)
+ S_EXT_HANDLER (0x60) at patch load time (`plan.on_load` or appended INIT entry).
Never patches ROM site 0x102F8C74 and chains any prior `prev_ext_handler` for opcodes
outside 0x9FA0..0x9FA2.

Appends readable idempotency marker `NFLOWLVP1` at the end of the emitted tail block so
`inject_wl_patch.py` refuses duplicate injection.

Supports two integration paths:
  - `add(plan)`           : used by `apply_and_build.py` (upstream Card Plan overlay)
  - `build_standalone(b)` : zero-dependency standalone emitter used by `inject_wl_patch.py`

Opcodes (all WL.DEV-free, strictly read-only, whitelisted A:\\DCIM\\<folder>\\LVP_<num>.JPG):
  0x9FA0 LvpCaps()
    -> 16 B LE: {u32 magic="LVP1"(0x3150564C), u32 version=1, u32 flags=1, u32 max_chunk}
  0x9FA1 ReadLvp(folder_le0, folder_le1, num, offset, max_len)
    -> up to min(max_len, DATA_CAPACITY(), remaining) bytes from offset
  0x9FA2 ProbeLvp(folder_le0, folder_le1, start_num, count)
    -> {u32 found_count, {u32 num, u32 size} * found_count} LE
  0x9FA3 AssetList(kind)                       [kind: 1=LUT, 2=NP3, 3=SHUTTER]
    -> {u32 kind, u32 count, {u32 slot, u32 present, u32 size, char name[32]} * count}
  0x9FA4 AssetBeginWrite(kind, slot, total_size, expected_crc32)
  0x9FA5 AssetWriteChunk(offset)               [DATA_OUT host -> camera]
  0x9FA6 AssetCommitWrite()                    [CRC-32 + delete + atomic rename]
  0x9FA7 AssetAbortWrite()                     [close & delete .TMP]

Verified against wonder-lantern-z30:
  - src/z30_extensions/features/card/debug_ptp.py
  - src/z30_extensions/features/card/loader.py
  - src/z30_extensions/features/lut/sdload.py
  - src/z30_extensions/platform/profile.py
  - research/live_photo/live_photo.c
  - Stock Z_30_0120.bin disassembly (0x102C89C4/A3A/A98/9EE, 0x10595570, 0x1045AD3C/50/AEB4/AF5A)
"""
from __future__ import annotations

import struct

# --- Verified Z30 C 1.20 resident & stock addresses ---
RESIDENT_ID_DEFAULT = 0x6926A9DF
DEBUG_STATE_CELL = 0xC1832D40
DEBUG_STATE_BYTES = 104
S_EXT_HANDLER = 0x60

# Resident loader INFO table offsets (INIT_ABI 2, 14 words = 56 bytes)
INFO_ABI_OFFSET = 0x00
INFO_SIZE_OFFSET = 0x04
INFO_POOL_ALLOC_OFFSET = 0x10
INFO_DEBUG_CELL_OFFSET = 0x34
INFO_MIN_SIZE = 56
INFO_MIN_ABI = 2

# Stock memory / cache helpers (0x10199C40 is 2-arg bzero(dst, len))
MEMSET_ZERO = 0x10199C40
CACHE_CLEAN = 0x10204B0C
CACHE_CI = 0x10204B7C

# Stock raw SD filesystem API (verified in sdload.py, live_photo.c, 0x10595570)
FS_OPEN = 0x102C89C4   # (path, flags=0, mode=0x20) -> int fd (<0 on error)
FS_READ = 0x102C8A3A   # (fd, buf, len, &got) -> 0 on success
FS_CLOSE = 0x102C89EE  # (fd) -> status
FS_SEEK = 0x102C8A98   # (fd, offset, whence, &out_pos); r0 IGNORED (whence: 0=SET, 2=END)
FS_OPEN_MODE = 0x20    # matches stock 0x10595570 and live_photo.c:619

# Stock object-based FS & atomic write API (verified in debug_ptp.py, loader.py, profile.py)
SET_PATH = 0x1033829E    # (fobj, cstr) -> status
OBJ_OPEN = 0x103382A2    # (fobj, flags, mode) -> status
OBJ_CLOSE = 0x1033832E   # (fobj) -> status
FD_WRITE = 0x102C8A6A    # (fd, buf, len, &got) -> 0 on success
FILE_DELETE = 0x10338460 # (cstr) -> status
FILE_RENAME = 0x103384F6 # (src_cstr, dst_cstr) -> status
FS_SUCCESS = 0x04370080
FS_CREATE = 0x301

# Stock PTP transport API (verified in debug_ptp.py, ptp_read.py, ptp_xfer.py)
DATA_BUFFER = 0x1045AD3C    # () -> void *buf
DATA_CAPACITY = 0x1045AD50  # () -> u32 max_bytes (stock literal 0x1FFFF8)
DATA_HEADER = 0x1045AD84    # () -> void *hdr ([hdr] = 12 + payload_len)
DATA_OUT_GETTER = 0x10306D2F
SEND_DATA = 0x1045AF5A      # (cmd, buf, len, -1) -> non-zero on success
RESPOND = 0x1045AEB4        # (cmd, resp_code, 0, 0, 0) [5th arg on stack]

# PTP response codes
OK = 0x2001
GENERAL_ERROR = 0x2002
INCOMPLETE = 0x2007
INVALID_OBJECT_HANDLE = 0x2009
INVALID_PARAMETER = 0x201D

# Custom LVP & whitelisted asset bridge opcodes
OP_LVP_CAPS = 0x9FA0
OP_LVP_READ = 0x9FA1
OP_LVP_PROBE = 0x9FA2
OP_ASSET_LIST = 0x9FA3
OP_ASSET_BEGIN = 0x9FA4
OP_ASSET_CHUNK = 0x9FA5
OP_ASSET_COMMIT = 0x9FA6
OP_ASSET_ABORT = 0x9FA7
OP_ASSET_STATS = 0x9FA8
OP_LVP_DELETE = 0x9FA9

MS_CLOCK = 0xC18EB098
ASSET_STATS_MAGIC = 0x31545341  # "AST1" LE
ASSET_STATS_BYTES = 28

ASSET_LUT = 1
ASSET_NP3 = 2
ASSET_SHUTTER = 3
ASSET_LUT_MAX = 18 * 1024 * 1024  # 18,874,368 B (DLTP v5 RGB65 is 17,306,112 B)
ASSET_NP3_MAX = 2048              # 2 KiB (Direct-ISP RGB65 .YF4 is 1,024 B)
ASSET_WAV_MIN = 46
ASSET_WAV_MAX = 17324             # 8 kHz mono 16-bit PCM <= 1.08 s + 44 B header
YF4_MAGIC = 0x3446595A            # 'ZYF4' LE

ASSET_REC_BYTES = 44              # {u32 slot, u32 present, u32 size, char name[32]}
ASSET_STATE_BYTES = 128
AS_STATE, AS_KIND, AS_SLOT, AS_TOTAL = 0x00, 0x04, 0x08, 0x0C
AS_EXP_CRC, AS_WRITTEN, AS_CRC, AS_COUNT = 0x10, 0x14, 0x18, 0x1C
AS_OPEN, AS_FOBJ, AS_FD = 0x20, 0x28, 0x30
AS_CACHE_MS, AS_WRITE_MS, AS_CRC_MS = 0x60, 0x64, 0x68
AS_CHUNKS, AS_TOTAL_MS, AS_STAT_BYTES = 0x6C, 0x70, 0x74

LVP_MAGIC = 0x3150564C  # "LVP1" little-endian
LVP_VERSION = 1
LVP_FLAGS = 7  # bit 0: read-only LVP; bit 1: whitelisted asset list & atomic write; bit 2: whitelisted LVP delete
MAX_FILE_NUM = 9999
MAX_PROBE_COUNT = 64

# Idempotency & capability markers appended at the end of the emitted tail block (4-byte aligned).
MARKER_ASCII = b'NFLOWLVP1'
MARKER_BYTES = MARKER_ASCII + b'\x00\x00\x00'  # 12 bytes, word aligned
ASSET_MARKER_ASCII = b'NFLOWASSET1'
ASSET_MARKER_BYTES = ASSET_MARKER_ASCII + b'\x00'  # 12 bytes, word aligned
DELETE_MARKER_ASCII = b'NFLOWLVPDEL1'
DELETE_MARKER_BYTES = DELETE_MARKER_ASCII  # 12 bytes, word aligned

# Whitelisted asset paths (all atomic .TMP in same folder -> delete -> rename)
LUT_PATHS = tuple(f'A:\\Z30\\LUT\\LUT{i:02d}.YF4' for i in range(1, 17))
LUT_LEGACY_PATHS = tuple(f'A:\\Z30\\LUT\\LUT{i}.YF4' for i in range(1, 10))
NP3_PATHS = tuple(f'A:\\Z30\\NP3\\B{i:02d}.YF4' for i in range(1, 17))
NP3_LEGACY_B = tuple(f'A:\\Z30\\NP3\\B{i}.YF4' for i in range(1, 10))
NP3_LEGACY_C = tuple(f'A:\\Z30\\NP3\\C{i}.YF4' for i in range(1, 10))
SHUTTER_PATHS = ('A:\\SHUTTER.WAV',) + tuple(f'A:\\SHUTTER\\{i}.WAV' for i in range(1, 5))
TMP_LUT_PATH = 'A:\\Z30\\LUT\\WL-LUT.TMP'
TMP_NP3_PATH = 'A:\\Z30\\NP3\\WL-NP3.TMP'
TMP_SND_ROOT_PATH = 'A:\\WL-SND.TMP'
TMP_SND_DIR_PATH = 'A:\\SHUTTER\\WL-SND.TMP'

# Relocation kinds (matching Wonder Lantern WLCP Format 2)
RELOC_ABS32 = 0
RELOC_MOVT = 1

# 30-byte path template: "A:\\DCIM\\XXXXXXXX\\LVP_0000.JPG\0"
DCIM_PREFIX_W0, DCIM_PREFIX_W1 = struct.unpack('<II', b'A:\\DCIM\\')
LVP_MID_W0 = struct.unpack('<I', b'\\LVP')[0]

MAX_CHUNK_ALIGN = 0x80000  # 512 KiB: aligns 0x1FFFF8 -> 0x180000 (11 exact chunks for 16.5 MiB .YF4)

SIZES = dict(
    idle=8,
    prev_handler=4,
    asset_state=ASSET_STATE_BYTES,
    asset_hdr_buf=128,
    init=160,
    ext_handler=256,
    validate_path=240,
    op_caps=192,
    op_read=448,
    op_probe=384,
    op_delete=256,
    crc_update=768,
    asset_resolve=256,
    asset_close_tmp=128,
    op_asset_list=768,
    op_asset_begin=384,
    op_asset_chunk_pre=176,
    op_asset_chunk_data=512,
    op_asset_commit=320,
    op_asset_abort=128,
    op_asset_stats=192,
)


def _constant(reg: str, value: int) -> str:
    return f'movw {reg}, #{value & 0xFFFF}; movt {reg}, #{(value >> 16) & 0xFFFF};'


def _invoke(address: int, thumb: bool = True) -> str:
    target = (address | 1) if thumb else (address & ~1)
    return _constant('r12', target) + ' blx r12;'


def _clean_asm(source: str) -> str:
    return '\n'.join(
        line.split('//', 1)[0].strip()
        for line in source.splitlines()
        if line.split('//', 1)[0].strip()
    )


def _assemble_thumb(source: str, address: int, capacity: int) -> bytes:
    """Assemble Thumb-2 code via Keystone without requiring wonder-lantern-z30."""
    from keystone import KS_ARCH_ARM, KS_MODE_THUMB, KS_MODE_V8, Ks

    raw, _ = Ks(KS_ARCH_ARM, KS_MODE_THUMB | KS_MODE_V8).asm(source, addr=address, as_bytes=True)
    if raw is None:
        raise ValueError(f'Keystone failed to assemble block at {address:#x}')
    data = bytes(raw)
    if len(data) > capacity:
        raise ValueError(f'Assembled function at {address:#x} ({len(data)} B) exceeds {capacity}-byte slot')
    return data


def _movt_imm(h1: int, h2: int) -> int:
    return ((h1 & 15) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 255)


def _set_movt_imm(h1: int, h2: int, imm: int) -> tuple[int, int]:
    h1 = (h1 & ~0x040F) | ((imm >> 12) & 15) | (((imm >> 11) & 1) << 10)
    h2 = (h2 & ~0x70FF) | (((imm >> 8) & 7) << 12) | (imm & 255)
    return h1, h2


def _relocate(data: bytes, relocs: list[tuple[int, int]], delta: int) -> bytes:
    if delta % 0x10000:
        raise ValueError('Relocation delta must be a multiple of 64 KiB')
    out = bytearray(data)
    for offset, kind in relocs:
        if kind == RELOC_ABS32:
            word, = struct.unpack_from('<I', out, offset)
            struct.pack_into('<I', out, offset, (word + delta) & 0xFFFFFFFF)
        elif kind == RELOC_MOVT:
            h1, h2 = struct.unpack_from('<HH', out, offset)
            struct.pack_into('<HH', out, offset, *_set_movt_imm(h1, h2, (_movt_imm(h1, h2) + (delta >> 16)) & 0xFFFF))
        else:
            raise ValueError(f'Unknown relocation kind: {kind}')
    return bytes(out)


def _find_relocs(a: bytes, b: bytes, delta: int) -> list[tuple[int, int]]:
    if len(a) != len(b):
        raise ValueError('lvp_ptp size differs between link bases')
    relocs: list[tuple[int, int]] = []
    i = 0
    while i < len(a):
        if a[i] == b[i]:
            i += 1
            continue
        for k in (i & ~1, (i & ~1) - 2):
            if k < 0 or k + 4 > len(a) or a[k:i] != b[k:i]:
                continue
            if _relocate(a[k:k + 4], [(0, RELOC_ABS32)], delta) == b[k:k + 4]:
                relocs.append((k, RELOC_ABS32))
                break
            h1, _ = struct.unpack_from('<HH', a, k)
            if (h1 & 0xFBF0) == 0xF2C0 and _relocate(a[k:k + 4], [(0, RELOC_MOVT)], delta) == b[k:k + 4]:
                relocs.append((k, RELOC_MOVT))
                break
        else:
            raise ValueError(f'lvp_ptp+{i:#x}: address dependence is neither ABS32 nor MOVT')
        i = k + 4
    return relocs


def _build_crc32_tables4() -> bytes:
    """Build 4x256 little-endian IEEE 802.3 CRC-32 slicing-by-4 lookup tables (4 KiB)."""
    t0 = []
    for i in range(256):
        val = i
        for _ in range(8):
            val = ((val >> 1) ^ 0xEDB88320) if (val & 1) else (val >> 1)
        t0.append(val & 0xFFFFFFFF)
    tables = [t0]
    for _ in range(3):
        prev = tables[-1]
        tables.append([((v >> 8) ^ t0[v & 0xFF]) & 0xFFFFFFFF for v in prev])
    return struct.pack('<1024I', *(x for tbl in tables for x in tbl))


def _slice4_word(wreg: str) -> str:
    return (
        f'eor r0, r0, {wreg}; '
        'uxtb r10, r0; add.w r11, lr, r10, lsl #2; ldr.w r12, [r11, #0xC00]; '
        'ubfx r10, r0, #8, #8; add.w r11, lr, r10, lsl #2; ldr.w r10, [r11, #0x800]; eor r12, r12, r10; '
        'ubfx r10, r0, #16, #8; add.w r11, lr, r10, lsl #2; ldr.w r10, [r11, #0x400]; eor r12, r12, r10; '
        'lsrs r10, r0, #24; ldr.w r10, [lr, r10, lsl #2]; eor r0, r12, r10;'
    )


def _emit(alloc, put, asm_fn) -> tuple[int, dict]:
    """Emit all lvp_ptp code, records, and NFLOWLVP1 marker through generic alloc/put callbacks."""
    c = _constant
    n = _invoke

    f = {name: alloc(bytes(size)) for name, size in SIZES.items()}

    def alloc_cstr(text: str) -> int:
        return alloc(text.encode('ascii') + b'\x00')

    lut_tbl = alloc(struct.pack('<16I', *(alloc_cstr(p) for p in LUT_PATHS)))
    lut_leg_tbl = alloc(struct.pack('<9I', *(alloc_cstr(p) for p in LUT_LEGACY_PATHS)))
    np3_tbl = alloc(struct.pack('<16I', *(alloc_cstr(p) for p in NP3_PATHS)))
    np3_leg_b_tbl = alloc(struct.pack('<9I', *(alloc_cstr(p) for p in NP3_LEGACY_B)))
    np3_leg_c_tbl = alloc(struct.pack('<9I', *(alloc_cstr(p) for p in NP3_LEGACY_C)))
    snd_tbl = alloc(struct.pack('<5I', *(alloc_cstr(p) for p in SHUTTER_PATHS)))
    tmp_lut_addr = alloc_cstr(TMP_LUT_PATH)
    tmp_np3_addr = alloc_cstr(TMP_NP3_PATH)
    tmp_snd_root_addr = alloc_cstr(TMP_SND_ROOT_PATH)
    tmp_snd_dir_addr = alloc_cstr(TMP_SND_DIR_PATH)
    crc_tbl = alloc(_build_crc32_tables4())

    # 7-word stock PTP operation records (same layout as debug_ptp.py):
    #   (opcode, kind=1 [no-data/data-in] or kind=0 [data-out], 0, data_out_getter, pre_cb|1, data_cb|1, idle|1)
    rec_caps = alloc(struct.pack('<7I', OP_LVP_CAPS, 1, 0, 0, f['op_caps'] | 1, f['idle'] | 1, f['idle'] | 1))
    rec_read = alloc(struct.pack('<7I', OP_LVP_READ, 1, 0, 0, f['op_read'] | 1, f['idle'] | 1, f['idle'] | 1))
    rec_probe = alloc(struct.pack('<7I', OP_LVP_PROBE, 1, 0, 0, f['op_probe'] | 1, f['idle'] | 1, f['idle'] | 1))
    rec_alist = alloc(struct.pack('<7I', OP_ASSET_LIST, 1, 0, 0, f['op_asset_list'] | 1, f['idle'] | 1, f['idle'] | 1))
    rec_abegin = alloc(struct.pack('<7I', OP_ASSET_BEGIN, 1, 0, 0, f['op_asset_begin'] | 1, f['idle'] | 1, f['idle'] | 1))
    rec_achunk = alloc(struct.pack('<7I', OP_ASSET_CHUNK, 0, 0, DATA_OUT_GETTER,
                                   f['op_asset_chunk_pre'] | 1, f['op_asset_chunk_data'] | 1, f['idle'] | 1))
    rec_acommit = alloc(struct.pack('<7I', OP_ASSET_COMMIT, 1, 0, 0, f['op_asset_commit'] | 1, f['idle'] | 1, f['idle'] | 1))
    rec_aabort = alloc(struct.pack('<7I', OP_ASSET_ABORT, 1, 0, 0, f['op_asset_abort'] | 1, f['idle'] | 1, f['idle'] | 1))
    rec_astats = alloc(struct.pack('<7I', OP_ASSET_STATS, 1, 0, 0, f['op_asset_stats'] | 1, f['idle'] | 1, f['idle'] | 1))
    rec_delete = alloc(struct.pack('<7I', OP_LVP_DELETE, 1, 0, 0, f['op_delete'] | 1, f['idle'] | 1, f['idle'] | 1))
    delete_marker_addr = alloc(DELETE_MARKER_BYTES)
    asset_marker_addr = alloc(ASSET_MARKER_BYTES)
    marker_addr = alloc(MARKER_BYTES)

    call = lambda name: n(f[name])
    codes: dict[str, str] = {}

    codes['idle'] = 'movs r0,#0; bx lr;'

    # lvp_ptp_init(r0=info, r1=tail_base, r2=tail_size) -> 1 on success, 0 on error.
    # Handles lazy allocation of DEBUG_STATE_CELL (104 B zeroed) and chains prev_ext_handler.
    codes['init'] = f'''
        push {{r4,r5,r6,lr}};
        cmp r0,#0; beq li_fail;
        ldr r1,[r0,#{INFO_ABI_OFFSET}]; cmp r1,#{INFO_MIN_ABI}; blo li_fail;
        ldr r1,[r0,#{INFO_SIZE_OFFSET}]; cmp r1,#{INFO_MIN_SIZE}; blo li_fail;
        ldr r4,[r0,#{INFO_DEBUG_CELL_OFFSET}]; cmp r4,#0; beq li_fail;
        mov r6,r0;
        ldr r5,[r4];
        cmp r5,#0; bne li_have_state;
        ldr r12,[r6,#{INFO_POOL_ALLOC_OFFSET}]; cmp.w r12,#0; beq li_fail;
        movs r0,#{DEBUG_STATE_BYTES}; movs r1,#0; blx r12;
        cmp r0,#0; beq li_fail;
        mov r5,r0;
        movs r1,#{DEBUG_STATE_BYTES}; {n(MEMSET_ZERO)}
        dmb sy;
        str r5,[r4];
    li_have_state:
        ldr r0,[r5,#{S_EXT_HANDLER}];
        {c('r1', f['ext_handler'] | 1)}
        cmp r0,r1; beq li_ok;
        {c('r2', f['prev_handler'])}
        str r0,[r2];
        dmb sy;
        str r1,[r5,#{S_EXT_HANDLER}];
        dmb sy;
    li_ok:
        movs r0,#1; pop {{r4,r5,r6,pc}};
    li_fail:
        movs r0,#0; pop {{r4,r5,r6,pc}};
    '''

    # lvp_ptp_ext_handler(r0=opcode) -> record* or chained prev_ext_handler(opcode) or 0.
    codes['ext_handler'] = f'''
        movw r1,#{OP_LVP_CAPS};     cmp r0,r1; bne eh1; {c('r0', rec_caps)}    bx lr;
    eh1: movw r1,#{OP_LVP_READ};    cmp r0,r1; bne eh2; {c('r0', rec_read)}    bx lr;
    eh2: movw r1,#{OP_LVP_PROBE};   cmp r0,r1; bne eh3; {c('r0', rec_probe)}   bx lr;
    eh3: movw r1,#{OP_ASSET_LIST};  cmp r0,r1; bne eh4; {c('r0', rec_alist)}   bx lr;
    eh4: movw r1,#{OP_ASSET_BEGIN}; cmp r0,r1; bne eh5; {c('r0', rec_abegin)}  bx lr;
    eh5: movw r1,#{OP_ASSET_CHUNK}; cmp r0,r1; bne eh6; {c('r0', rec_achunk)}  bx lr;
    eh6: movw r1,#{OP_ASSET_COMMIT};cmp r0,r1; bne eh7; {c('r0', rec_acommit)} bx lr;
    eh7: movw r1,#{OP_ASSET_ABORT}; cmp r0,r1; bne eh8; {c('r0', rec_aabort)} bx lr;
    eh8: movw r1,#{OP_ASSET_STATS}; cmp r0,r1; bne eh9; {c('r0', rec_astats)} bx lr;
    eh9: movw r1,#{OP_LVP_DELETE};  cmp r0,r1; bne eh_prev; {c('r0', rec_delete)} bx lr;
    eh_prev:
        {c('r1', f['prev_handler'])}
        ldr r1,[r1];
        cmp r1,#0; beq eh_none;
        bx r1;
    eh_none:
        movs r0,#0; bx lr;
    '''

    # validate_path(r0=folder_le0, r1=folder_le1, r2=num, r3=out_buf_32b) -> 1 valid, 0 invalid.
    # Validates folder ^[0-9]{3}[A-Z0-9_]{5}$ and num <= 9999, then writes
    # "A:\\DCIM\\<8 chars>\\LVP_<4 digits>.JPG\\0" (30 bytes) into out_buf (4-byte aligned).
    codes['validate_path'] = f'''
        push {{r4,r5,r6,lr}};
        movw r4,#{MAX_FILE_NUM}; cmp r2,r4; bhi vp_bad;
        {c('r4', DCIM_PREFIX_W0)} str r4,[r3,#0];
        {c('r4', DCIM_PREFIX_W1)} str r4,[r3,#4];
        str r0,[r3,#8];
        str r1,[r3,#12];
        movs r5,#0;
    vp_loop:
        adds r6,r5,#8;
        ldrb r4,[r3,r6];
        cmp r5,#3; bhs vp_tail_char;
        subs r6,r4,#48; cmp r6,#9; bhi vp_bad;
        b vp_next;
    vp_tail_char:
        subs r6,r4,#48; cmp r6,#9; bls vp_next;
        subs r6,r4,#65; cmp r6,#25; bls vp_next;
        cmp r4,#95; bne vp_bad;
    vp_next:
        adds r5,#1; cmp r5,#8; blo vp_loop;
        {c('r4', LVP_MID_W0)} str r4,[r3,#16];
        movs r4,#95; strb r4,[r3,#20];
        movs r4,#0;
    vp_d1000:
        movw r5,#1000; cmp r2,r5; blo vp_s1000;
        subs r2,r2,r5; adds r4,#1; b vp_d1000;
    vp_s1000:
        adds r4,#48; strb r4,[r3,#21];
        movs r4,#0;
    vp_d100:
        cmp r2,#100; blo vp_s100;
        subs r2,#100; adds r4,#1; b vp_d100;
    vp_s100:
        adds r4,#48; strb r4,[r3,#22];
        movs r4,#0;
    vp_d10:
        cmp r2,#10; blo vp_s10;
        subs r2,#10; adds r4,#1; b vp_d10;
    vp_s10:
        adds r4,#48; strb r4,[r3,#23];
        adds r2,#48; strb r2,[r3,#24];
        movs r4,#46; strb r4,[r3,#25];
        movs r4,#74; strb r4,[r3,#26];
        movs r4,#80; strb r4,[r3,#27];
        movs r4,#71; strb r4,[r3,#28];
        movs r4,#0;  strb r4,[r3,#29];
        movs r0,#1; pop {{r4,r5,r6,pc}};
    vp_bad:
        movs r0,#0; pop {{r4,r5,r6,pc}};
    '''

    # 0x9FA0 LvpCaps() -> 16 B LE: {magic="LVP1", version=1, flags=3, max_chunk}
    # Round DATA_CAPACITY() down to a 512 KiB boundary when >= 512 KiB so FAT32/exFAT/SD
    # writes never land at -8-byte misaligned offsets (stock 0x1FFFF8 -> 0x180000).
    codes['op_caps'] = f'''
        push {{r4,r5,r6,lr}}; sub sp,#8; mov r4,r1;
        ldr r0,[r4]; cmp r0,#12; blo cp_bad;
        {n(DATA_CAPACITY)} mov r6,r0; cmp r6,#16; blo cp_err;
        {c('r0', MAX_CHUNK_ALIGN)} cmp r6,r0; blo cp_cap_ok;
        lsrs r6,r6,#19; lsls r6,r6,#19;
    cp_cap_ok:
        {n(DATA_BUFFER)} movs r5,r0; beq cp_err;
        {c('r0', LVP_MAGIC)} str r0,[r5,#0];
        movs r0,#{LVP_VERSION}; str r0,[r5,#4];
        movs r0,#{LVP_FLAGS};   str r0,[r5,#8];
        str r6,[r5,#12];
        mov r0,r5; movs r1,#16; {n(CACHE_CLEAN)}
        mov r0,r4; mov r1,r5; movs r2,#16; mvn r3,#0; {n(SEND_DATA)}
        movw r1,#{OK}; cmp r0,#0; bne cp_resp;
        movw r1,#{INCOMPLETE}; b cp_resp;
    cp_err:
        movw r1,#{GENERAL_ERROR}; b cp_resp;
    cp_bad:
        movw r1,#{INVALID_PARAMETER};
    cp_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#8; pop {{r4,r5,r6,pc}};
    '''

    # 0x9FA1 ReadLvp(folder_le0, folder_le1, num, offset, max_len)
    # Stack (52 B + 36 B pushed = 88 B, 8-byte aligned):
    #   sp+0     RESPOND 5th arg (0)
    #   sp+4     FS_SEEK / FS_READ out word
    #   sp+8..39 path buffer (32 B, 8-byte aligned)
    #   sp+40    file_size
    #   sp+44    to_read
    codes['op_read'] = f'''
        push {{r4-r11,lr}}; sub sp,#52; mov r4,r1;
        ldr r0,[r4]; cmp r0,#12; blo rd_bad;
        subs r0,#12; lsrs r0,r0,#2; cmp r0,#5; blo rd_bad;
        ldr r0,[r4,#12]; ldr r1,[r4,#16]; ldr r2,[r4,#20];
        ldr r6,[r4,#24]; ldr r7,[r4,#28];
        cmp r7,#0; beq rd_bad;
        add r3,sp,#8; {call('validate_path')}
        cmp r0,#1; bne rd_bad;
        {n(DATA_CAPACITY)} movs r9,r0; beq rd_err;
        cmp r7,r9; it hi; movhi r7,r9;
        {n(DATA_BUFFER)} movs r5,r0; beq rd_err;
        add r0,sp,#8; movs r1,#0; movs r2,#{FS_OPEN_MODE}; {n(FS_OPEN)}
        mov r8,r0; cmp r8,#0; blt rd_err;
        movs r0,#0; str r0,[sp,#40];
        mov r0,r8; movs r1,#0; movs r2,#2; add r3,sp,#40; {n(FS_SEEK)}
        ldr r0,[sp,#40]; cmp r0,#0; beq rd_zero;
        cmp r6,r0; bhs rd_zero;
        subs r0,r0,r6;
        cmp r7,r0; it hi; movhi r7,r0;
        str r7,[sp,#44];
        mvn r0,#0; str r0,[sp,#4];
        mov r0,r8; mov r1,r6; movs r2,#0; add r3,sp,#4; {n(FS_SEEK)}
        ldr r0,[sp,#4]; cmp r0,r6; bne rd_zero;
        mov r0,r5; ldr r1,[sp,#44]; {n(CACHE_CI)}
        movs r0,#0; str r0,[sp,#4];
        mov r0,r8; mov r1,r5; ldr r2,[sp,#44]; add r3,sp,#4; {n(FS_READ)}
        cmp r0,#0; bne rd_close_err;
        ldr r10,[sp,#4];
        ldr r1,[sp,#44]; cmp r10,r1; bhi rd_close_err;
        mov r0,r8; {n(FS_CLOSE)}
        cmp r10,#0; beq rd_send;
        mov r0,r5; mov r1,r10; {n(CACHE_CI)}
        mov r0,r5; mov r1,r10; {n(CACHE_CLEAN)}
    rd_send:
        mov r0,r4; mov r1,r5; mov r2,r10; mvn r3,#0; {n(SEND_DATA)}
        movw r1,#{OK}; cmp r0,#0; bne rd_resp;
        movw r1,#{INCOMPLETE}; b rd_resp;
    rd_zero:
        mov r0,r8; {n(FS_CLOSE)}
        movs r10,#0; b rd_send;
    rd_close_err:
        mov r0,r8; {n(FS_CLOSE)}
    rd_err:
        movw r1,#{GENERAL_ERROR}; b rd_resp;
    rd_bad:
        movw r1,#{INVALID_PARAMETER};
    rd_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#52; pop {{r4-r11,pc}};
    '''

    # 0x9FA2 ProbeLvp(folder_le0, folder_le1, start_num, count)
    # Stack (52 B + 36 B pushed = 88 B, 8-byte aligned):
    #   sp+0     RESPOND 5th arg (0)
    #   sp+4     FS_SEEK file_size out word
    #   sp+8..39 path buffer (32 B, 8-byte aligned)
    #   sp+40    buf base
    #   sp+44    cap
    #   sp+48    found_count
    codes['op_probe'] = f'''
        push {{r4-r11,lr}}; sub sp,#52; mov r4,r1;
        ldr r0,[r4]; cmp r0,#12; blo pr_bad;
        subs r0,#12; lsrs r0,r0,#2; cmp r0,#4; blo pr_bad;
        ldr r5,[r4,#12]; ldr r6,[r4,#16]; ldr r7,[r4,#20]; ldr r8,[r4,#24];
        movw r0,#{MAX_FILE_NUM}; cmp r7,r0; bhi pr_bad;
        cmp r8,#1; blo pr_bad;
        cmp r8,#{MAX_PROBE_COUNT}; bhi pr_bad;
        mov r0,r5; mov r1,r6; mov r2,r7; add r3,sp,#8; {call('validate_path')}
        cmp r0,#1; bne pr_bad;
        {n(DATA_CAPACITY)} cmp r0,#4; blo pr_err; str r0,[sp,#44];
        {n(DATA_BUFFER)} cmp r0,#0; beq pr_err; str r0,[sp,#40];
        adds r9,r0,#4;
        movs r11,#4;
        movs r0,#0; str r0,[sp,#48];
    pr_loop:
        cmp r8,#0; beq pr_finish;
        movw r0,#{MAX_FILE_NUM}; cmp r7,r0; bhi pr_finish;
        adds r0,r11,#8; bcs pr_finish;
        ldr r1,[sp,#44]; cmp r0,r1; bhi pr_finish;
        mov r0,r5; mov r1,r6; mov r2,r7; add r3,sp,#8; {call('validate_path')}
        cmp r0,#1; bne pr_finish;
        add r0,sp,#8; movs r1,#0; movs r2,#{FS_OPEN_MODE}; {n(FS_OPEN)}
        mov r10,r0; cmp r10,#0; blt pr_next;
        movs r0,#0; str r0,[sp,#4];
        mov r0,r10; movs r1,#0; movs r2,#2; add r3,sp,#4; {n(FS_SEEK)}
        mov r0,r10; {n(FS_CLOSE)}
        str r7,[r9,#0];
        ldr r0,[sp,#4]; str r0,[r9,#4];
        adds r9,#8;
        adds r11,#8;
        ldr r0,[sp,#48]; adds r0,#1; str r0,[sp,#48];
    pr_next:
        adds r7,#1;
        subs r8,#1;
        b pr_loop;
    pr_finish:
        ldr r5,[sp,#40];
        ldr r0,[sp,#48]; str r0,[r5,#0];
        mov r0,r5; mov r1,r11; {n(CACHE_CLEAN)}
        mov r0,r4; mov r1,r5; mov r2,r11; mvn r3,#0; {n(SEND_DATA)}
        movw r1,#{OK}; cmp r0,#0; bne pr_resp;
        movw r1,#{INCOMPLETE}; b pr_resp;
    pr_err:
        movw r1,#{GENERAL_ERROR}; b pr_resp;
    pr_bad:
        movw r1,#{INVALID_PARAMETER};
    pr_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#52; pop {{r4-r11,pc}};
    '''

    # 0x9FA9 DeleteLvp(folder_le0, folder_le1, num) -> no data phase.
    # Strictly whitelisted A:\DCIM\<[0-9]{3}[A-Z0-9_]{5}>\LVP_<[0-9]{4}>.JPG, no WL.DEV gate.
    # Verifies existence first (else 0x2009), closes handle, calls FILE_DELETE, then confirms
    # removal with read-only FS_OPEN (if still present, closes handle and returns 0x2002).
    # Stack (48 B + 16 B pushed = 64 B, 8-byte aligned):
    #   sp+0     RESPOND 5th arg (0)
    #   sp+8..39 path buffer (32 B, 8-byte aligned)
    codes['op_delete'] = f'''
        push {{r4,r5,r6,lr}}; sub sp,#48; mov r4,r1;
        ldr r0,[r4]; cmp r0,#12; blo dl_bad;
        subs r0,#12; lsrs r0,r0,#2; cmp r0,#3; blo dl_bad;
        ldr r0,[r4,#12]; ldr r1,[r4,#16]; ldr r2,[r4,#20];
        add r3,sp,#8; {call('validate_path')}
        cmp r0,#1; bne dl_bad;
        add r0,sp,#8; movs r1,#0; movs r2,#{FS_OPEN_MODE}; {n(FS_OPEN)}
        mov r5,r0; cmp r5,#0; blt dl_not_found;
        mov r0,r5; {n(FS_CLOSE)}
        add r0,sp,#8; {n(FILE_DELETE)}
        add r0,sp,#8; movs r1,#0; movs r2,#{FS_OPEN_MODE}; {n(FS_OPEN)}
        mov r5,r0; cmp r5,#0; blt dl_ok;
        mov r0,r5; {n(FS_CLOSE)}
        movw r1,#{GENERAL_ERROR}; b dl_resp;
    dl_ok:
        movw r1,#{OK}; b dl_resp;
    dl_not_found:
        movw r1,#{INVALID_OBJECT_HANDLE}; b dl_resp;
    dl_bad:
        movw r1,#{INVALID_PARAMETER};
    dl_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#48; pop {{r4,r5,r6,pc}};
    '''

    # --- Whitelisted asset helpers & opcodes (0x9FA3..0x9FA7) ---

    # crc_update(r0=crc, r1=buf, r2=len) -> new_crc (IEEE 802.3, ldmia 32 B burst + slicing-by-4 4 KiB table)
    codes['crc_update'] = f'''
        cmp r2, #0;
        beq cu_done;
        push {{r4-r11,lr}};
        sub sp, #12;
        {c('lr', crc_tbl)}
    cu_head:
        tst r1, #3;
        beq cu_aligned;
        cmp r2, #0;
        beq cu_ret;
        ldrb r3, [r1], #1;
        eors r3, r0;
        uxtb r3, r3;
        ldr.w r12, [lr, r3, lsl #2];
        eor r0, r12, r0, lsr #8;
        subs r2, #1;
        b cu_head;
    cu_aligned:
        adds r3, r1, r2;
        str r3, [sp, #0];
        cmp r2, #32;
        blo cu_word_setup;
        subs r12, r3, #32;
        str r12, [sp, #4];
    cu_loop32:
        ldmia r1!, {{r2-r9}};
        {_slice4_word('r2')}
        {_slice4_word('r3')}
        {_slice4_word('r4')}
        {_slice4_word('r5')}
        {_slice4_word('r6')}
        {_slice4_word('r7')}
        {_slice4_word('r8')}
        {_slice4_word('r9')}
        ldr r12, [sp, #4];
        cmp r1, r12;
        bls cu_loop32;
    cu_word_setup:
        ldr r3, [sp, #0];
        subs r2, r3, r1;
        cmp r2, #4;
        blo cu_tail;
        subs r12, r3, #4;
        str r12, [sp, #8];
    cu_loop4:
        ldr r2, [r1], #4;
        {_slice4_word('r2')}
        ldr r12, [sp, #8];
        cmp r1, r12;
        bls cu_loop4;
        ldr r3, [sp, #0];
        subs r2, r3, r1;
    cu_tail:
        cmp r2, #0;
        beq cu_ret;
    cu_tail_loop:
        ldrb r3, [r1], #1;
        eors r3, r0;
        uxtb r3, r3;
        ldr.w r12, [lr, r3, lsl #2];
        eor r0, r12, r0, lsr #8;
        subs r2, #1;
        bne cu_tail_loop;
    cu_ret:
        add sp, #12;
        pop {{r4-r11,pc}};
    cu_done:
        bx lr;
    '''

    # asset_resolve(r0=kind, r1=slot, r2=out_4words[dst, tmp, min_sz, max_sz]) -> 1 valid, 0 invalid
    codes['asset_resolve'] = f'''
        cmp r0,#{ASSET_LUT}; beq ar_lut;
        cmp r0,#{ASSET_NP3}; beq ar_np3;
        cmp r0,#{ASSET_SHUTTER}; beq ar_snd;
        movs r0,#0; bx lr;
    ar_lut:
        cmp r1,#1; blo ar_bad; cmp r1,#16; bhi ar_bad;
        subs r1,#1; {c('r3', lut_tbl)} ldr r3,[r3,r1,lsl #2]; str r3,[r2,#0];
        {c('r3', tmp_lut_addr)} str r3,[r2,#4];
        movs r3,#1; str r3,[r2,#8];
        {c('r3', ASSET_LUT_MAX)} str r3,[r2,#12];
        movs r0,#1; bx lr;
    ar_np3:
        cmp r1,#1; blo ar_bad; cmp r1,#16; bhi ar_bad;
        subs r1,#1; {c('r3', np3_tbl)} ldr r3,[r3,r1,lsl #2]; str r3,[r2,#0];
        {c('r3', tmp_np3_addr)} str r3,[r2,#4];
        movs r3,#1; str r3,[r2,#8];
        {c('r3', ASSET_NP3_MAX)} str r3,[r2,#12];
        movs r0,#1; bx lr;
    ar_snd:
        cmp r1,#4; bhi ar_bad;
        {c('r3', snd_tbl)} ldr r3,[r3,r1,lsl #2]; str r3,[r2,#0];
        cmp r1,#0; bne ar_snd_dir;
        {c('r3', tmp_snd_root_addr)} b ar_snd_tmp;
    ar_snd_dir:
        {c('r3', tmp_snd_dir_addr)}
    ar_snd_tmp:
        str r3,[r2,#4];
        movs r3,#{ASSET_WAV_MIN}; str r3,[r2,#8];
        {c('r3', ASSET_WAV_MAX)} str r3,[r2,#12];
        movs r0,#1; bx lr;
    ar_bad:
        movs r0,#0; bx lr;
    '''

    # asset_close_tmp(r0=delete_tmp) -> void
    codes['asset_close_tmp'] = f'''
        push {{r4,r5,lr}}; sub sp,#16; mov r5,r0;
        {c('r4', f['asset_state'])}
        ldr r0,[r4,#{AS_OPEN}]; cmp r0,#0; beq ac_maybe_del;
        add r0,r4,#{AS_FOBJ}; {n(OBJ_CLOSE)}
        movs r0,#0; str r0,[r4,#{AS_OPEN}];
        mvn r0,#0; str r0,[r4,#{AS_FD}];
    ac_maybe_del:
        cmp r5,#0; beq ac_done;
        ldr r0,[r4,#{AS_KIND}]; ldr r1,[r4,#{AS_SLOT}]; mov r2,sp; {call('asset_resolve')}
        cmp r0,#1; bne ac_done;
        ldr r0,[sp,#4]; {n(FILE_DELETE)}
    ac_done:
        movs r0,#0; str r0,[r4,#{AS_STATE}];
        add sp,#16; pop {{r4,r5,pc}};
    '''

    # 0x9FA3 AssetList(kind) -> {u32 kind, u32 count, {u32 slot, u32 present, u32 size, char name[32]} * count}
    # Stack (52 B + 36 B pushed = 88 B, 8-byte aligned):
    #   sp+0     RESPOND 5th arg
    #   sp+4     FS_SEEK/FS_READ out word
    #   sp+8..23 asset_resolve 4 words
    #   sp+24    slot index (0..count-1)
    #   sp+28    slot number (1..16 or 0..4)
    #   sp+32    count (16 or 5)
    #   sp+36    out base ptr (DATA_BUFFER)
    #   sp+40    total_bytes (8 + count * 44)
    codes['op_asset_list'] = f'''
        push {{r4-r11,lr}}; sub sp,#52; mov r4,r1;
        ldr r0,[r4]; cmp r0,#12; blo al_bad;
        subs r0,#12; lsrs r0,r0,#2; cmp r0,#1; blo al_bad;
        ldr r5,[r4,#12];
        cmp r5,#{ASSET_LUT}; beq al_16;
        cmp r5,#{ASSET_NP3}; beq al_16;
        cmp r5,#{ASSET_SHUTTER}; beq al_5;
        b al_bad;
    al_16:
        movs r6,#16; b al_cap;
    al_5:
        movs r6,#5;
    al_cap:
        str r6,[sp,#32];
        movs r0,#{ASSET_REC_BYTES}; mul r7,r6,r0; adds r7,#8;
        str r7,[sp,#40];
        {n(DATA_CAPACITY)} cmp r0,r7; blo al_err;
        {n(DATA_BUFFER)} movs r8,r0; beq al_err;
        str r8,[sp,#36];
        mov r0,r8; mov r1,r7; {n(MEMSET_ZERO)}
        str r5,[r8,#0]; str r6,[r8,#4];
        movs r0,#0; str r0,[sp,#24];
    al_loop:
        ldr r0,[sp,#24]; ldr r1,[sp,#32]; cmp r0,r1; bhs al_send;
        mov r9,r0;
        cmp r5,#{ASSET_SHUTTER}; beq al_snum_snd;
        adds r9,#1;
    al_snum_snd:
        str r9,[sp,#28];
        movs r1,#{ASSET_REC_BYTES}; mul r0,r0,r1; adds r0,#8;
        ldr r8,[sp,#36]; add r10,r8,r0;
        str r9,[r10,#0];
        mov r0,r5; mov r1,r9; add r2,sp,#8; {call('asset_resolve')}
        cmp r0,#1; bne al_next;
        ldr r0,[sp,#8]; movs r1,#0; movs r2,#{FS_OPEN_MODE}; {n(FS_OPEN)}
        mov r11,r0; cmp r11,#0; bge al_opened;
        cmp r9,#1; blo al_next; cmp r9,#9; bhi al_next;
        subs r2,r9,#1;
        cmp r5,#{ASSET_LUT}; beq al_leg_lut;
        cmp r5,#{ASSET_NP3}; beq al_leg_np3;
        b al_next;
    al_leg_lut:
        {c('r0', lut_leg_tbl)} ldr r0,[r0,r2,lsl #2]; movs r1,#0; movs r2,#{FS_OPEN_MODE}; {n(FS_OPEN)}
        mov r11,r0; cmp r11,#0; bge al_opened; b al_next;
    al_leg_np3:
        {c('r0', np3_leg_b_tbl)} ldr r0,[r0,r2,lsl #2]; movs r1,#0; movs r2,#{FS_OPEN_MODE}; {n(FS_OPEN)}
        mov r11,r0; cmp r11,#0; bge al_opened;
        ldr r2,[sp,#28]; subs r2,#1;
        {c('r0', np3_leg_c_tbl)} ldr r0,[r0,r2,lsl #2]; movs r1,#0; movs r2,#{FS_OPEN_MODE}; {n(FS_OPEN)}
        mov r11,r0; cmp r11,#0; blt al_next;
    al_opened:
        movs r0,#0; str r0,[sp,#4];
        mov r0,r11; movs r1,#0; movs r2,#2; add r3,sp,#4; {n(FS_SEEK)}
        movs r0,#1; str r0,[r10,#4];
        ldr r6,[sp,#4]; str r6,[r10,#8];
        cmp r5,#{ASSET_SHUTTER}; beq al_close;
        cmp r6,#80; blo al_close;
        movs r0,#0; str r0,[sp,#4];
        mov r0,r11; movs r1,#0; movs r2,#0; add r3,sp,#4; {n(FS_SEEK)}
        {c('r7', f['asset_hdr_buf'])}
        mov r0,r7; movs r1,#80; {n(CACHE_CI)}
        movs r0,#0; str r0,[sp,#4];
        mov r0,r11; mov r1,r7; movs r2,#80; add r3,sp,#4; {n(FS_READ)}
        cmp r0,#0; bne al_close;
        ldr r0,[sp,#4]; cmp r0,#80; bne al_close;
        mov r0,r7; movs r1,#80; {n(CACHE_CI)}
        ldr r0,[r7,#0]; {c('r1', YF4_MAGIC)} cmp r0,r1; bne al_close;
        add r0,r7,#48; add r1,r10,#12; movs r2,#0;
    al_nm:
        ldrb r3,[r0,r2]; cmp r3,#32; blo al_nm_end; cmp r3,#126; bhi al_nm_end;
        strb r3,[r1,r2]; adds r2,#1; cmp r2,#31; blo al_nm;
    al_nm_end:
        movs r3,#0; strb r3,[r1,r2];
    al_close:
        mov r0,r11; {n(FS_CLOSE)}
    al_next:
        ldr r0,[sp,#24]; adds r0,#1; str r0,[sp,#24];
        b al_loop;
    al_send:
        ldr r8,[sp,#36]; ldr r7,[sp,#40];
        mov r0,r8; mov r1,r7; {n(CACHE_CLEAN)}
        mov r0,r4; mov r1,r8; mov r2,r7; mvn r3,#0; {n(SEND_DATA)}
        movw r1,#{OK}; cmp r0,#0; bne al_resp;
        movw r1,#{INCOMPLETE}; b al_resp;
    al_err:
        movw r1,#{GENERAL_ERROR}; b al_resp;
    al_bad:
        movw r1,#{INVALID_PARAMETER};
    al_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#52; pop {{r4-r11,pc}};
    '''

    # 0x9FA4 AssetBeginWrite(kind, slot, total_size, expected_crc32)
    # Stack (24 B + 28 B pushed = 52 B -> use 28 B for 8-byte alignment: 56 B)
    codes['op_asset_begin'] = f'''
        push {{r4-r9,lr}}; sub sp,#28; mov r4,r1;
        ldr r0,[r4]; cmp r0,#12; blo ab_bad;
        subs r0,#12; lsrs r0,r0,#2; cmp r0,#4; blo ab_bad;
        ldr r6,[r4,#12]; ldr r7,[r4,#16]; ldr r8,[r4,#20]; ldr r9,[r4,#24];
        mov r0,r6; mov r1,r7; add r2,sp,#8; {call('asset_resolve')}
        cmp r0,#1; bne ab_bad;
        ldr r0,[sp,#16]; cmp r8,r0; blo ab_bad;
        ldr r0,[sp,#20]; cmp r8,r0; bhi ab_bad;
        movs r0,#1; {call('asset_close_tmp')}
        {c('r5', f['asset_state'])}
        str r6,[r5,#{AS_KIND}]; str r7,[r5,#{AS_SLOT}];
        str r8,[r5,#{AS_TOTAL}]; str r9,[r5,#{AS_EXP_CRC}];
        movs r0,#0; str r0,[r5,#{AS_WRITTEN}];
        str r0,[r5,#{AS_CACHE_MS}]; str r0,[r5,#{AS_WRITE_MS}]; str r0,[r5,#{AS_CRC_MS}];
        str r0,[r5,#{AS_CHUNKS}]; str r0,[r5,#{AS_TOTAL_MS}]; str r0,[r5,#{AS_STAT_BYTES}];
        mvn r0,#0; str r0,[r5,#{AS_CRC}];
        add r0,r5,#{AS_FOBJ}; movs r1,#48; {n(MEMSET_ZERO)}
        mvn r0,#0; str r0,[r5,#{AS_FD}];
        add r0,r5,#{AS_FOBJ}; ldr r1,[sp,#12]; {n(SET_PATH)}
        add r0,r5,#{AS_FOBJ}; {c('r1', FS_CREATE)} movs r2,#0; {n(OBJ_OPEN)}
        {c('r1', FS_SUCCESS)} cmp r0,r1; bne ab_open_fail;
        movs r0,#1; str r0,[r5,#{AS_OPEN}]; str r0,[r5,#{AS_STATE}];
        movw r1,#{OK}; b ab_resp;
    ab_open_fail:
        ldr r0,[r5,#{AS_FD}]; cmp r0,#0; blt ab_err; {n(FS_CLOSE)}
    ab_err:
        movw r1,#{GENERAL_ERROR}; b ab_resp;
    ab_bad:
        movw r1,#{INVALID_PARAMETER};
    ab_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#28; pop {{r4-r9,pc}};
    '''

    # 0x9FA5 AssetWriteChunk(offset) pre_cb
    codes['op_asset_chunk_pre'] = f'''
        push {{r4,r5,lr}}; sub sp,#8; mov r4,r1;
        {c('r5', f['asset_state'])}
        ldr r0,[r5,#{AS_STATE}]; cmp r0,#1; bne acp_err;
        ldr r0,[r4]; cmp r0,#12; blo acp_bad;
        subs r0,#12; lsrs r0,r0,#2; cmp r0,#1; blo acp_bad;
        ldr r0,[r4,#12]; ldr r1,[r5,#{AS_WRITTEN}]; cmp r0,r1; bne acp_bad;
        movs r0,#1; add sp,#8; pop {{r4,r5,pc}};
    acp_bad:
        movw r1,#{INVALID_PARAMETER}; b acp_resp;
    acp_err:
        movw r1,#{GENERAL_ERROR};
    acp_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#8; pop {{r4,r5,pc}};
    '''

    # 0x9FA5 AssetWriteChunk(offset) data_cb (with MS_CLOCK timing for cache_clean / FD_WRITE / crc_update)
    codes['op_asset_chunk_data'] = f'''
        push {{r4-r10,lr}}; sub sp,#8; mov r4,r1;
        {c('r5', f['asset_state'])}
        ldr r0,[r5,#{AS_STATE}]; cmp r0,#1; bne acd_err;
        {n(DATA_HEADER)} cmp r0,#0; beq acd_err;
        ldr r6,[r0]; cmp r6,#12; blo acd_bad; subs r6,#12; beq acd_ok;
        ldr r0,[r5,#{AS_WRITTEN}]; adds r1,r0,r6; bcs acd_bad;
        ldr r2,[r5,#{AS_TOTAL}]; cmp r1,r2; bhi acd_bad;
        {n(DATA_BUFFER)} movs r7,r0; beq acd_close_err;
        {c('r9', MS_CLOCK)}
        ldr r8,[r9]; str r8,[sp,#4];
        mov r0,r7; mov r1,r6; {n(CACHE_CLEAN)}
        ldr r1,[r9]; subs r2,r1,r8; ldr r3,[r5,#{AS_CACHE_MS}]; adds r3,r3,r2; str r3,[r5,#{AS_CACHE_MS}];
        mov r8,r1;
        movs r0,#0; str r0,[r5,#{AS_COUNT}];
        ldr r0,[r5,#{AS_FD}]; mov r1,r7; mov r2,r6; add r3,r5,#{AS_COUNT}; {n(FD_WRITE)}
        mov r10,r0;
        ldr r1,[r9]; subs r2,r1,r8; ldr r3,[r5,#{AS_WRITE_MS}]; adds r3,r3,r2; str r3,[r5,#{AS_WRITE_MS}];
        mov r8,r1;
        cmp r10,#0; bne acd_close_err;
        ldr r0,[r5,#{AS_COUNT}]; cmp r0,r6; bne acd_close_err;
        ldr r0,[r5,#{AS_CRC}]; mov r1,r7; mov r2,r6; {call('crc_update')} str r0,[r5,#{AS_CRC}];
        ldr r1,[r9]; subs r2,r1,r8; ldr r3,[r5,#{AS_CRC_MS}]; adds r3,r3,r2; str r3,[r5,#{AS_CRC_MS}];
        ldr r2,[sp,#4]; subs r2,r1,r2; ldr r3,[r5,#{AS_TOTAL_MS}]; adds r3,r3,r2; str r3,[r5,#{AS_TOTAL_MS}];
        ldr r0,[r5,#{AS_CHUNKS}]; adds r0,#1; str r0,[r5,#{AS_CHUNKS}];
        ldr r0,[r5,#{AS_STAT_BYTES}]; adds r0,r0,r6; str r0,[r5,#{AS_STAT_BYTES}];
        ldr r0,[r5,#{AS_WRITTEN}]; adds r0,r0,r6; str r0,[r5,#{AS_WRITTEN}];
    acd_ok:
        movw r1,#{OK}; b acd_resp;
    acd_bad:
        movw r1,#{INVALID_PARAMETER}; b acd_resp;
    acd_close_err:
        movs r0,#1; {call('asset_close_tmp')}
    acd_err:
        movw r1,#{GENERAL_ERROR};
    acd_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#8; pop {{r4-r10,pc}};
    '''

    # 0x9FA6 AssetCommitWrite()
    codes['op_asset_commit'] = f'''
        push {{r4-r7,lr}}; sub sp,#24; mov r4,r1;
        {c('r5', f['asset_state'])}
        ldr r0,[r5,#{AS_STATE}]; cmp r0,#1; bne acm_err;
        ldr r0,[r5,#{AS_WRITTEN}]; ldr r1,[r5,#{AS_TOTAL}]; cmp r0,r1; bne acm_abort;
        ldr r0,[r5,#{AS_CRC}]; mvns r0,r0; ldr r1,[r5,#{AS_EXP_CRC}]; cmp r0,r1; bne acm_abort;
        movs r0,#0; {call('asset_close_tmp')}
        ldr r0,[r5,#{AS_KIND}]; ldr r1,[r5,#{AS_SLOT}]; add r2,sp,#8; {call('asset_resolve')}
        cmp r0,#1; bne acm_err;
        ldr r0,[sp,#8]; {n(FILE_DELETE)}
        ldr r0,[sp,#12]; ldr r1,[sp,#8]; {n(FILE_RENAME)}
        {c('r1', FS_SUCCESS)} cmp r0,r1; bne acm_err;
        movw r1,#{OK}; b acm_resp;
    acm_abort:
        movs r0,#1; {call('asset_close_tmp')}
    acm_err:
        movw r1,#{GENERAL_ERROR};
    acm_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#24; pop {{r4-r7,pc}};
    '''

    # 0x9FA7 AssetAbortWrite()
    codes['op_asset_abort'] = f'''
        push {{r4,lr}}; sub sp,#8; mov r4,r1;
        movs r0,#1; {call('asset_close_tmp')}
        movw r1,#{OK};
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#8; pop {{r4,pc}};
    '''

    # 0x9FA8 AssetWriteStats() -> 28 B LE: {magic="AST1", chunks, bytes, cache_ms, write_ms, crc_ms, total_ms}
    codes['op_asset_stats'] = f'''
        push {{r4,r5,r6,lr}}; sub sp,#8; mov r4,r1;
        ldr r0,[r4]; cmp r0,#12; blo ast_bad;
        {n(DATA_CAPACITY)} cmp r0,#{ASSET_STATS_BYTES}; blo ast_err;
        {n(DATA_BUFFER)} movs r5,r0; beq ast_err;
        {c('r6', f['asset_state'])}
        {c('r0', ASSET_STATS_MAGIC)} str r0,[r5,#0];
        ldr r0,[r6,#{AS_CHUNKS}]; str r0,[r5,#4];
        ldr r0,[r6,#{AS_STAT_BYTES}]; str r0,[r5,#8];
        ldr r0,[r6,#{AS_CACHE_MS}]; str r0,[r5,#12];
        ldr r0,[r6,#{AS_WRITE_MS}]; str r0,[r5,#16];
        ldr r0,[r6,#{AS_CRC_MS}]; str r0,[r5,#20];
        ldr r0,[r6,#{AS_TOTAL_MS}]; str r0,[r5,#24];
        mov r0,r5; movs r1,#{ASSET_STATS_BYTES}; {n(CACHE_CLEAN)}
        mov r0,r4; mov r1,r5; movs r2,#{ASSET_STATS_BYTES}; mvn r3,#0; {n(SEND_DATA)}
        movw r1,#{OK}; cmp r0,#0; bne ast_resp;
        movw r1,#{INCOMPLETE}; b ast_resp;
    ast_err:
        movw r1,#{GENERAL_ERROR}; b ast_resp;
    ast_bad:
        movw r1,#{INVALID_PARAMETER};
    ast_resp:
        movs r0,#0; str r0,[sp]; mov r2,r0; mov r3,r0; mov r0,r4; {n(RESPOND)}
        movs r0,#0; add sp,#8; pop {{r4,r5,r6,pc}};
    '''

    for name, src in codes.items():
        put(f[name], asm_fn(_clean_asm(src), f[name], SIZES[name]))

    info = dict(
        version=LVP_VERSION,
        magic=hex(LVP_MAGIC),
        flags=LVP_FLAGS,
        marker=MARKER_ASCII.decode('ascii'),
        asset_marker=ASSET_MARKER_ASCII.decode('ascii'),
        delete_marker=DELETE_MARKER_ASCII.decode('ascii'),
        marker_addr=hex(marker_addr),
        asset_marker_addr=hex(asset_marker_addr),
        delete_marker_addr=hex(delete_marker_addr),
        state_cell=hex(DEBUG_STATE_CELL),
        ext_handler_offset=hex(S_EXT_HANDLER),
        dev_gate=None,
        read_only=False,
        lvp_read_only=False,
        lvp_delete_supported=True,
        path_whitelist='A:\\DCIM\\<^[0-9]{3}[A-Z0-9_]{5}$>\\LVP_<^[0-9]{4}$>.JPG',
        asset_whitelist=dict(
            lut='A:\\Z30\\LUT\\LUT01..16.YF4',
            np3='A:\\Z30\\NP3\\B01..16.YF4',
            shutter='A:\\SHUTTER.WAV, A:\\SHUTTER\\1..4.WAV',
        ),
        max_probe_count=MAX_PROBE_COUNT,
        fs_open_mode=hex(FS_OPEN_MODE),
        opcodes=dict(
            caps=hex(OP_LVP_CAPS),
            read=hex(OP_LVP_READ),
            probe=hex(OP_LVP_PROBE),
            asset_list=hex(OP_ASSET_LIST),
            asset_begin=hex(OP_ASSET_BEGIN),
            asset_chunk=hex(OP_ASSET_CHUNK),
            asset_commit=hex(OP_ASSET_COMMIT),
            asset_abort=hex(OP_ASSET_ABORT),
            asset_stats=hex(OP_ASSET_STATS),
            lvp_delete=hex(OP_LVP_DELETE),
        ),
        records=dict(
            caps=hex(rec_caps),
            read=hex(rec_read),
            probe=hex(rec_probe),
            asset_list=hex(rec_alist),
            asset_begin=hex(rec_abegin),
            asset_chunk=hex(rec_achunk),
            asset_commit=hex(rec_acommit),
            asset_abort=hex(rec_aabort),
            asset_stats=hex(rec_astats),
            lvp_delete=hex(rec_delete),
        ),
        functions={k: hex(v | (0 if k in ('prev_handler', 'asset_state', 'asset_hdr_buf') else 1)) for k, v in f.items()},
        slots_bytes=sum(SIZES.values()) + 10 * 28 + 4096 + len(MARKER_BYTES) + len(ASSET_MARKER_BYTES) + len(DELETE_MARKER_BYTES),
        crc32_mode='slicing-by-4-ldm32',
        max_chunk_align=hex(MAX_CHUNK_ALIGN),
        natives=dict(
            memset_zero=hex(MEMSET_ZERO),
            cache_clean=hex(CACHE_CLEAN),
            cache_ci=hex(CACHE_CI),
            fs_open=hex(FS_OPEN),
            fs_read=hex(FS_READ),
            fs_seek=hex(FS_SEEK),
            fs_close=hex(FS_CLOSE),
            set_path=hex(SET_PATH),
            obj_open=hex(OBJ_OPEN),
            obj_close=hex(OBJ_CLOSE),
            fd_write=hex(FD_WRITE),
            file_delete=hex(FILE_DELETE),
            file_rename=hex(FILE_RENAME),
            data_buffer=hex(DATA_BUFFER),
            data_capacity=hex(DATA_CAPACITY),
            data_header=hex(DATA_HEADER),
            data_out_getter=hex(DATA_OUT_GETTER),
            send_data=hex(SEND_DATA),
            respond=hex(RESPOND),
        ),
    )
    return f['init'], info


def add(plan) -> dict:
    """Attach the read-only LVP PTP extension to an upstream Card Plan (zero ROM edits)."""
    if not getattr(plan, 'card', False):
        raise ValueError('lvp_ptp requires a card build (plan.card=True)')
    from z30_extensions.assembly import assemble

    init_addr, info = _emit(plan.alloc, plan.put, assemble)
    # Append so lvp_ptp_init runs after core_init (if Core API is enabled) and chains it.
    plan.on_load(init_addr | 1)
    plan.features['lvp_ptp'] = info
    return info


def build_standalone(
    link_base: int,
    deltas: tuple[int, int] = (0x11230000, 0x22460000),
) -> dict:
    """Emit a self-contained relocatable tail block at `link_base` with 3-base verification.

    Requires only Python + Keystone (zero dependency on wonder-lantern-z30 source).
    Returns dict(link_base, tail, relocs, init_offset, marker, info).
    """
    if link_base % 4:
        raise ValueError(f'link_base must be 4-byte aligned: {link_base:#x}')
    d1, d2 = deltas
    if d1 % 0x10000 or d2 % 0x10000:
        raise ValueError('Relocation deltas must be multiples of 64 KiB')

    def _link_once(base: int) -> tuple[bytes, int, dict]:
        buf = bytearray()

        def alloc(data: bytes) -> int:
            padded = bytes(data) + bytes((-len(data)) % 4)
            addr = base + len(buf)
            buf.extend(padded)
            return addr

        def put(addr: int, data: bytes) -> None:
            off = addr - base
            if off < 0 or off + len(data) > len(buf):
                raise ValueError('Write outside standalone tail buffer')
            buf[off:off + len(data)] = data

        init_addr, info = _emit(alloc, put, _assemble_thumb)
        return bytes(buf), init_addr - base, info

    tail0, init_off0, info0 = _link_once(link_base)
    tail1, init_off1, _ = _link_once((link_base + d1) & 0xFFFFFFFF)
    tail2, init_off2, _ = _link_once((link_base + d2) & 0xFFFFFFFF)
    if init_off0 != init_off1 or init_off0 != init_off2:
        raise ValueError('lvp_ptp init offset differs across link bases')

    relocs = _find_relocs(tail0, tail1, d1)
    if _relocate(tail0, relocs, d2) != tail2:
        raise ValueError('lvp_ptp relocations do not reproduce the third link')
    if MARKER_ASCII not in tail0:
        raise ValueError('lvp_ptp marker missing from emitted tail')

    return dict(
        link_base=link_base,
        tail=tail0,
        relocs=relocs,
        init_offset=init_off0,
        marker=MARKER_ASCII.decode('ascii'),
        info=info0,
    )
