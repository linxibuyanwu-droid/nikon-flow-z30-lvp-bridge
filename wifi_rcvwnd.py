# SPDX-License-Identifier: MIT
"""Experimental runtime Wi-Fi TCP receive-window patch (32 KiB -> 65,280 B) for Nikon Z30 C 1.20.

Hooks the Main CPU Wi-Fi image copy/boot function right after DMA copy
ROM 0x11C9E69C -> DRAM 0xC1000000 (0x204A00 B) and BEFORE the 64-byte boot
vector copy to 0x04008000 and Wi-Fi co-processor reset deassertion (0x101FFA14).

Because the Wi-Fi co-processor is still held in reset when the trampoline runs:
  - Zero EG209020.BIN flashing required (lives entirely in WL.PATCH)
  - Zero I-cache tear or concurrent execution race
  - 100% rollbackable by removing WL.PATCH / placing Z30/WL.SKIP
  - Strictly guards exact stock Thumb-1 halfwords via 2-byte aligned ldrh/strh
    before writing (safe even if SCTLR.A = 1; no-op on mismatch)

Verified against stock Z_30_0120.bin disassembly:
  - 0x10396886 (10 B): bl 0x101e2772; ldr r1,[pc,#444]; movs r2,#64; ldr r0,[pc,#448]
  - 0x101E2772: synchronous DMA copy (releases channel at 0x101E294E before returning)
  - 0xC1096156 (ROM 0x11D347F2): TCP_CB_INIT rcv_wnd = 1<<15 (32,768) -> 0xFF<<8 (65,280)
  - 0xC1098BAC/BB2 (ROM 0x11D37248): TCP_RECV_END clamp = 1<<15 (32,768) -> 0xFF<<8 (65,280)
  - Keeps PTPIP_ACCEPT opt=0x1001 at 65,536 (delta=0) to avoid the 16-bit ldrh
    wrap / transient zero-window bug seen when blindly raising opt=0x1001 to 131,072.
"""
from __future__ import annotations

import struct

# --- Verified Z30 C 1.20 Main CPU addresses ---
# Hook the 12-byte call-free setup window 0x1039687A..0x10396886 (satisfies
# card.py live-patch return-into-patch check) and retarget loop branch 0x103968BA
# from 0x10396880 -> 0x1039687A.
HOOK_SITE = 0x1039687A
HOOK_LEN = 12
HOOK_EXPECTED = bytes.fromhex('724d4ff48034714972482a68')
HOOK_RESUME = 0x10396890

LOOP_BRANCH_SITE = 0x103968BA
LOOP_BRANCH_OLD = bytes.fromhex('e1e7')  # b.n 0x10396880
LOOP_BRANCH_NEW = bytes.fromhex('dee7')  # b.n 0x1039687a

WIFI_DESC_ADDR = 0x11EA309C  # *(u32*)0x10396A44; [WIFI_DESC_ADDR] == 0x00204A00
WIFI_LOOP_R4 = 0x10000

DMA_COPY = 0x101E2772
CACHE_CLEAN = 0x10204B0C
CACHE_CI = 0x10204B7C

WIFI_ROM_SRC = 0x11C9E69C
WIFI_DRAM_DST = 0xC1000000
WIFI_VEC_DST = 0x04008000
WIFI_VEC_LEN = 64

# --- Verified Wi-Fi core (RAM 0xC1000000) Thumb-1 sites ---
S1_ADDR = 0xC1096156
S1_LINE = 0xC1096140
S1_OLD_H0, S1_OLD_H1 = 0x2001, 0x03C0  # movs r0, #1; lsls r0, r0, #15 (32,768)
S1_NEW_H0, S1_NEW_H1 = 0x20FF, 0x0200  # movs r0, #0xFF; lsls r0, r0, #8 (65,280)

S2_ADDR = 0xC1098BAC
S2_LINE = 0xC1098BA0
S2_SECOND_OFF = 6                      # 0xC1098BB2
S2_OLD_H0, S2_OLD_H1 = 0x2201, 0x03D2  # movs r2, #1; ...; lsls r2, r2, #15 (32,768)
S2_NEW_H0, S2_NEW_H1 = 0x22FF, 0x0212  # movs r2, #0xFF; ...; lsls r2, r2, #8 (65,280)

STATUS_MAGIC = 0x35365752  # "RW65" LE
NEW_RCV_WND = 0xFF00       # 65,280 B
TRAMPOLINE_CAP = 384
MARKER_ASCII = b'NFLOWRW65\x00\x00\x00'  # 12 bytes, 4-byte aligned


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
    from keystone import KS_ARCH_ARM, KS_MODE_THUMB, KS_MODE_V8, Ks

    raw, _ = Ks(KS_ARCH_ARM, KS_MODE_THUMB | KS_MODE_V8).asm(source, addr=address, as_bytes=True)
    if raw is None:
        raise ValueError(f'Keystone failed to assemble wifi_rcvwnd at {address:#x}')
    data = bytes(raw)
    if len(data) > capacity:
        raise ValueError(f'wifi_rcvwnd trampoline ({len(data)} B) exceeds {capacity}-byte slot')
    return data


def _emit(alloc, put, asm_fn) -> tuple[int, int, dict]:
    # Status block (16 B): {u32 magic="RW65", u32 hits, u32 s1_status, u32 s2_status}
    # status codes: 1 = patched, 2 = already patched, 0xE = stock mismatch (skipped)
    status_addr = alloc(bytes(16))
    tramp_addr = alloc(bytes(TRAMPOLINE_CAP))
    marker_addr = alloc(MARKER_ASCII)

    src = f'''
        push {{r4, lr}};
        {_constant('r4', status_addr)}

        // Execute displaced setup + original DMA copy(0xC1000000, 0x11C9E69C, [0x10396A44])
        {_constant('r0', WIFI_DRAM_DST)}
        {_constant('r1', WIFI_ROM_SRC)}
        {_constant('r5', WIFI_DESC_ADDR)}
        ldr r2, [r5, #0];
        {_invoke(DMA_COPY)}

        // Record magic & hit counter
        {_constant('r0', STATUS_MAGIC)} str r0, [r4, #0];
        ldr r0, [r4, #4]; adds r0, r0, #1; str r0, [r4, #4];

        // --- Site 1: TCP_CB_INIT rcv_wnd (0xC1096156) ---
        {_constant('r0', S1_LINE)} movs r1, #64; {_invoke(CACHE_CI)}
        {_constant('r0', S1_ADDR)}
        ldrh r1, [r0, #0]; ldrh r2, [r0, #2];
        movw r3, #{S1_OLD_H0}; cmp r1, r3; bne rw_s1_chk;
        movw r3, #{S1_OLD_H1}; cmp r2, r3; bne rw_s1_chk;
        movw r3, #{S1_NEW_H0}; strh r3, [r0, #0];
        movw r3, #{S1_NEW_H1}; strh r3, [r0, #2];
        {_constant('r0', S1_LINE)} movs r1, #64; {_invoke(CACHE_CLEAN)}
        movs r3, #1; b rw_s1_done;
    rw_s1_chk:
        movw r3, #{S1_NEW_H0}; cmp r1, r3; bne rw_s1_bad;
        movw r3, #{S1_NEW_H1}; cmp r2, r3; bne rw_s1_bad;
        movs r3, #2; b rw_s1_done;
    rw_s1_bad:
        movs r3, #14;
    rw_s1_done:
        str r3, [r4, #8];

        // --- Site 2: TCP_RECV_END clamp (0xC1098BAC / 0xC1098BB2) ---
        {_constant('r0', S2_LINE)} movs r1, #64; {_invoke(CACHE_CI)}
        {_constant('r0', S2_ADDR)}
        ldrh r1, [r0, #0]; ldrh r2, [r0, #{S2_SECOND_OFF}];
        movw r3, #{S2_OLD_H0}; cmp r1, r3; bne rw_s2_chk;
        movw r3, #{S2_OLD_H1}; cmp r2, r3; bne rw_s2_chk;
        movw r3, #{S2_NEW_H0}; strh r3, [r0, #0];
        movw r3, #{S2_NEW_H1}; strh r3, [r0, #{S2_SECOND_OFF}];
        {_constant('r0', S2_LINE)} movs r1, #64; {_invoke(CACHE_CLEAN)}
        movs r3, #1; b rw_s2_done;
    rw_s2_chk:
        movw r3, #{S2_NEW_H0}; cmp r1, r3; bne rw_s2_bad;
        movw r3, #{S2_NEW_H1}; cmp r2, r3; bne rw_s2_bad;
        movs r3, #2; b rw_s2_done;
    rw_s2_bad:
        movs r3, #14;
    rw_s2_done:
        str r3, [r4, #12];

        dsb sy; isb;
        pop {{r4, lr}};

        // Restore displaced registers (r4=0x10000, r5=0x10396A44) and
        // setup for 0x10396890 (r0=0x04008000, r1=0x11C9E69C, r2=64)
        {_constant('r4', WIFI_LOOP_R4)}
        {_constant('r5', WIFI_DESC_ADDR)}
        {_constant('r0', WIFI_VEC_DST)}
        {_constant('r1', WIFI_ROM_SRC)}
        movs r2, #{WIFI_VEC_LEN};
        {_constant('r12', HOOK_RESUME | 1)}
        bx r12;
    '''
    code = asm_fn(_clean_asm(src), tramp_addr, TRAMPOLINE_CAP)
    put(tramp_addr, code)

    info = dict(
        marker='NFLOWRW65',
        marker_addr=hex(marker_addr),
        status_addr=hex(status_addr),
        trampoline_addr=hex(tramp_addr | 1),
        trampoline_bytes=len(code),
        hook_site=hex(HOOK_SITE),
        hook_len=HOOK_LEN,
        hook_resume=hex(HOOK_RESUME | 1),
        target_rcv_wnd=NEW_RCV_WND,
        sites=[
            dict(name='TCP_CB_INIT rcv_wnd', ram=hex(S1_ADDR), old=[hex(S1_OLD_H0), hex(S1_OLD_H1)],
                 new=[hex(S1_NEW_H0), hex(S1_NEW_H1)]),
            dict(name='TCP_RECV_END clamp', ram=hex(S2_ADDR), second_off=S2_SECOND_OFF,
                 old=[hex(S2_OLD_H0), hex(S2_OLD_H1)], new=[hex(S2_NEW_H0), hex(S2_NEW_H1)]),
        ],
    )
    return tramp_addr, status_addr, info


def add(plan) -> dict:
    """Attach runtime Wi-Fi TCP rcv_wnd 65,280 B hook to an upstream Card Plan."""
    if not getattr(plan, 'card', False):
        raise ValueError('wifi_rcvwnd requires a card build (plan.card=True)')
    from z30_extensions.assembly import assemble, jump
    from z30_extensions.platform.z30_120 import BASE

    hook_off = HOOK_SITE - BASE
    loop_off = LOOP_BRANCH_SITE - BASE
    for edit in plan.edits:
        if edit.offset < hook_off + HOOK_LEN and hook_off < edit.offset + len(edit.expected):
            raise RuntimeError(
                f'Incompatible edit {edit.name!r} overlaps wifi_rcvwnd hook site {HOOK_SITE:#x}'
            )
        if edit.offset < loop_off + 2 and loop_off < edit.offset + len(edit.expected):
            raise RuntimeError(
                f'Incompatible edit {edit.name!r} overlaps wifi_rcvwnd loop branch {LOOP_BRANCH_SITE:#x}'
            )

    tramp_addr, _status_addr, info = _emit(plan.alloc, plan.put, assemble)
    patch_bytes = jump(HOOK_SITE, tramp_addr, length=HOOK_LEN)
    plan.edit(HOOK_SITE, patch_bytes, 'wifi_rcvwnd65k: hook Wi-Fi copy to raise TCP rcv_wnd 32K->65280B', HOOK_EXPECTED)
    plan.edit(LOOP_BRANCH_SITE, LOOP_BRANCH_NEW, 'wifi_rcvwnd65k: retarget Wi-Fi reload loop to hook', LOOP_BRANCH_OLD)
    plan.features['wifi_rcvwnd'] = info
    return info
