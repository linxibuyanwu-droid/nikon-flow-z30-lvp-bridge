# SPDX-License-Identifier: MIT
"""Unicorn verification for wifi_rcvwnd65k runtime Wi-Fi TCP rcv_wnd hook."""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
REPO = Path(r'E:\Antigravity_Workspace\projects\wonder-lantern-z30')
SOURCE = Path(r'F:\Users\April\Downloads\Z_30_0120.bin')
EXP_ROOT = HERE / 'output' / 'experimental-rx'

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / 'src'))

import wifi_rcvwnd as rw
from z30_extensions import card
from z30_extensions.assembly import assemble, jump
from z30_extensions.container import extract_eg
from z30_extensions.platform.z30_120 import BASE

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

WIFI_SRC = 0x11C9E69C
WIFI_DST = 0xC1000000
WIFI_SIZE = 0x204A00
TAIL_BASE = 0x200F0000
STACK_BASE = 0x60000000
STACK_TOP = 0x60008000


def _load_stock():
    stock = extract_eg(SOURCE.read_bytes())
    wifi = bytes(stock[WIFI_SRC - BASE : WIFI_SRC - BASE + WIFI_SIZE])
    return stock, wifi


def _build_trampoline_image(base: int = TAIL_BASE):
    buf = bytearray()

    def alloc(data: bytes) -> int:
        padded = bytes(data) + bytes((-len(data)) % 4)
        addr = base + len(buf)
        buf.extend(padded)
        return addr

    def put(addr: int, data: bytes) -> None:
        off = addr - base
        buf[off : off + len(data)] = data

    tramp_addr, status_addr, info = rw._emit(alloc, put, rw._assemble_thumb)
    return bytes(buf), tramp_addr, status_addr, info


def _run_hook(stock: bytes, wifi_rom: bytes, *, pre_corrupt: bytes | None = None,
              already_patched: bool = False, runs: int = 1):
    tail, tramp_addr, status_addr, _info = _build_trampoline_image()
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)

    # Map stock hook window [0x10396000..0x10397000) and replace 0x1039687A..0x10396886 + loop branch
    u.mem_map(0x10396000, 0x1000)
    u.mem_write(0x10396000, stock[0x10396000 - BASE : 0x10397000 - BASE])
    patch_bytes = jump(rw.HOOK_SITE, tramp_addr, length=rw.HOOK_LEN)
    u.mem_write(rw.HOOK_SITE, patch_bytes)
    u.mem_write(rw.LOOP_BRANCH_SITE, rw.LOOP_BRANCH_NEW)

    # Map stubbed Main CPU helper pages (DMA_COPY, CACHE_CI, CACHE_CLEAN) & ROM size descriptor page
    for page in (0x101E2000, 0x10204000):
        u.mem_map(page, 0x1000)
        u.mem_write(page, b'\x70\x47' * 2048)
    u.mem_map(0x11EA3000, 0x1000)
    u.mem_write(0x11EA3000, stock[0x11EA3000 - BASE : 0x11EA4000 - BASE])

    # Map Wi-Fi DRAM destination & trampoline tail & stack
    u.mem_map(WIFI_DST, (WIFI_SIZE + 0xFFF) & ~0xFFF)
    u.mem_map(TAIL_BASE, 0x10000)
    u.mem_write(TAIL_BASE, tail)
    u.mem_map(STACK_BASE, 0x10000)

    wifi_payload = bytearray(wifi_rom)
    if already_patched:
        wifi_payload[rw.S1_ADDR - WIFI_DST : rw.S1_ADDR - WIFI_DST + 4] = struct.pack('<HH', rw.S1_NEW_H0, rw.S1_NEW_H1)
        wifi_payload[rw.S2_ADDR - WIFI_DST : rw.S2_ADDR - WIFI_DST + 2] = struct.pack('<H', rw.S2_NEW_H0)
        wifi_payload[rw.S2_ADDR + rw.S2_SECOND_OFF - WIFI_DST : rw.S2_ADDR + rw.S2_SECOND_OFF - WIFI_DST + 2] = struct.pack('<H', rw.S2_NEW_H1)
    if pre_corrupt is not None:
        wifi_payload[rw.S1_ADDR - WIFI_DST : rw.S1_ADDR - WIFI_DST + len(pre_corrupt)] = pre_corrupt

    events = []

    def hook_fn(em, address, _sz, _ud):
        if address == rw.DMA_COPY:
            dst, src, length = em.reg_read(UC_ARM_REG_R0), em.reg_read(UC_ARM_REG_R1), em.reg_read(UC_ARM_REG_R2)
            assert (dst, src, length) == (WIFI_DST, WIFI_SRC, WIFI_SIZE)
            em.mem_write(dst, bytes(wifi_payload))
            events.append(('dma', dst, src, length))
            em.reg_write(UC_ARM_REG_R0, 0)
            em.reg_write(UC_ARM_REG_PC, em.reg_read(UC_ARM_REG_LR))
        elif address == rw.CACHE_CI:
            events.append(('ci', em.reg_read(UC_ARM_REG_R0), em.reg_read(UC_ARM_REG_R1)))
            em.reg_write(UC_ARM_REG_PC, em.reg_read(UC_ARM_REG_LR))
        elif address == rw.CACHE_CLEAN:
            events.append(('clean', em.reg_read(UC_ARM_REG_R0), em.reg_read(UC_ARM_REG_R1)))
            em.reg_write(UC_ARM_REG_PC, em.reg_read(UC_ARM_REG_LR))
        elif address == rw.HOOK_RESUME:
            em.emu_stop()

    for addr in (rw.DMA_COPY, rw.CACHE_CI, rw.CACHE_CLEAN, rw.HOOK_RESUME):
        u.hook_add(UC_HOOK_CODE, hook_fn, begin=addr, end=addr)

    for i in range(runs):
        u.reg_write(UC_ARM_REG_SP, STACK_TOP)
        u.reg_write(UC_ARM_REG_R0, 0xDEAD0001)
        u.reg_write(UC_ARM_REG_R1, 0xDEAD0002)
        u.reg_write(UC_ARM_REG_R2, 0xDEAD0003)
        u.reg_write(UC_ARM_REG_R4, 0xDEAD0004)
        u.reg_write(UC_ARM_REG_R5, 0xDEAD0005)
        u.reg_write(UC_ARM_REG_R6, 0x12345678)
        entry = rw.HOOK_SITE if i == 0 else rw.LOOP_BRANCH_SITE
        u.emu_start(entry | 1, rw.HOOK_RESUME + 2, count=500)
        assert u.reg_read(UC_ARM_REG_PC) == rw.HOOK_RESUME
        assert u.reg_read(UC_ARM_REG_R0) == rw.WIFI_VEC_DST
        assert u.reg_read(UC_ARM_REG_R1) == rw.WIFI_ROM_SRC
        assert u.reg_read(UC_ARM_REG_R2) == rw.WIFI_VEC_LEN
        assert u.reg_read(UC_ARM_REG_R4) == rw.WIFI_LOOP_R4
        assert u.reg_read(UC_ARM_REG_R5) == rw.WIFI_DESC_ADDR
        assert u.reg_read(UC_ARM_REG_R6) == 0x12345678
        assert u.reg_read(UC_ARM_REG_SP) == STACK_TOP

    status = struct.unpack('<4I', u.mem_read(status_addr, 16))
    wifi_out = bytes(u.mem_read(WIFI_DST, WIFI_SIZE))
    return wifi_out, status, events


def _sim_tcp(wifi_img: bytes, opt_1001: int, post_recv_space: int) -> dict:
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.mem_map(WIFI_DST, (WIFI_SIZE + 0xFFF) & ~0xFFF)
    u.mem_write(WIFI_DST, wifi_img)
    u.mem_map(0x50000000, 0x10000)
    u.mem_map(0x60000000, 0x10000)
    sock, tcpcb, pkt, stack, optval = 0x50000000, 0x50000180, 0x50001000, 0x60008000, 0x50002000

    # TCP_CB_INIT rcv_wnd
    u.reg_write(UC_ARM_REG_R5, tcpcb)
    u.reg_write(UC_ARM_REG_R7, 0)
    u.emu_start(0xC1096156 | 1, 0xC109615E, count=20)
    init_wnd = struct.unpack_from('<I', u.mem_read(tcpcb + 16, 4))[0]

    # Socket defaults (0xC109608E..98)
    u.mem_write(sock + 0x30, struct.pack('<I', 65536))
    u.mem_write(sock + 0x34, struct.pack('<I', 65536))

    # setsockopt(0x1001, opt_1001)
    u.mem_write(stack, struct.pack('<I', tcpcb))
    u.mem_write(optval, struct.pack('<I', opt_1001))
    u.reg_write(UC_ARM_REG_SP, stack)
    u.reg_write(UC_ARM_REG_R4, sock)
    u.reg_write(UC_ARM_REG_R6, optval)
    u.emu_start(0xC1097274 | 1, 0xC1097292, count=50)
    wnd_opt = struct.unpack_from('<I', u.mem_read(tcpcb + 16, 4))[0]

    # Wire header emission (0xC109560C)
    u.reg_write(UC_ARM_REG_R6, tcpcb)
    u.reg_write(UC_ARM_REG_R7, pkt)
    u.emu_start(0xC109560C | 1, 0xC109561A, count=20)
    b = bytes(u.mem_read(pkt + 21, 2))
    wire_opt = (b[0] << 8) | b[1]

    # TCP_RECV_END clamp (0xC1098BAA..0xC1098BC0)
    u.mem_write(sock + 0x30, struct.pack('<I', post_recv_space))
    u.mem_write(stack + 108, struct.pack('<I', sock))
    u.reg_write(UC_ARM_REG_SP, stack)
    u.emu_start(0xC1098BAA | 1, 0xC1098BC0, count=30)
    wnd_recv = struct.unpack_from('<I', u.mem_read(tcpcb + 16, 4))[0]

    u.reg_write(UC_ARM_REG_R6, tcpcb)
    u.reg_write(UC_ARM_REG_R7, pkt)
    u.emu_start(0xC109560C | 1, 0xC109561A, count=20)
    b2 = bytes(u.mem_read(pkt + 21, 2))
    wire_recv = (b2[0] << 8) | b2[1]

    return dict(init=init_wnd, wnd_opt=wnd_opt, wire_opt=wire_opt, wnd_recv=wnd_recv, wire_recv=wire_recv)


class TestWifiRcvWndHook(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock, cls.wifi_rom = _load_stock()

    def test_01_trampoline_patches_and_cleans_cache(self):
        wifi_out, status, events = _run_hook(self.stock, self.wifi_rom)
        self.assertEqual(status, (rw.STATUS_MAGIC, 1, 1, 1))
        self.assertEqual(events[0][0], 'dma')
        self.assertIn(('ci', rw.S1_LINE, 64), events)
        self.assertIn(('clean', rw.S1_LINE, 64), events)
        self.assertIn(('ci', rw.S2_LINE, 64), events)
        self.assertIn(('clean', rw.S2_LINE, 64), events)
        self.assertEqual(struct.unpack_from('<HH', wifi_out, rw.S1_ADDR - WIFI_DST), (rw.S1_NEW_H0, rw.S1_NEW_H1))
        self.assertEqual(struct.unpack_from('<H', wifi_out, rw.S2_ADDR - WIFI_DST)[0], rw.S2_NEW_H0)
        self.assertEqual(struct.unpack_from('<H', wifi_out, rw.S2_ADDR + rw.S2_SECOND_OFF - WIFI_DST)[0], rw.S2_NEW_H1)
        # Exactly 6 bytes differ in the entire 2 MiB Wi-Fi image!
        diffs = [WIFI_DST + i for i, (a, b) in enumerate(zip(self.wifi_rom, wifi_out)) if a != b]
        self.assertEqual(
            diffs,
            [0xC1096156, 0xC1096158, 0xC1096159, 0xC1098BAC, 0xC1098BB2, 0xC1098BB3],
        )

    def test_02_trampoline_idempotent_on_reload(self):
        wifi_out, status, _events = _run_hook(self.stock, self.wifi_rom, already_patched=True, runs=2)
        self.assertEqual(status, (rw.STATUS_MAGIC, 2, 2, 2))
        self.assertEqual(struct.unpack_from('<HH', wifi_out, rw.S1_ADDR - WIFI_DST), (rw.S1_NEW_H0, rw.S1_NEW_H1))

    def test_03_trampoline_skips_on_stock_mismatch(self):
        wifi_out, status, events = _run_hook(self.stock, self.wifi_rom, pre_corrupt=b'\xde\xad\xbe\xef')
        self.assertEqual(status, (rw.STATUS_MAGIC, 1, 14, 1))
        self.assertEqual(wifi_out[rw.S1_ADDR - WIFI_DST : rw.S1_ADDR - WIFI_DST + 4], b'\xde\xad\xbe\xef')
        self.assertNotIn(('clean', rw.S1_LINE, 64), events)
        self.assertIn(('clean', rw.S2_LINE, 64), events)

    def test_04_tcp_stack_stock_vs_author_vs_patched(self):
        stock_res = _sim_tcp(self.wifi_rom, 65536, 65536)
        self.assertEqual((stock_res['init'], stock_res['wire_opt'], stock_res['wire_recv']), (32768, 32768, 32768))

        stock_98k = _sim_tcp(self.wifi_rom, 98303, 98303)
        self.assertEqual((stock_98k['wire_opt'], stock_98k['wire_recv']), (65535, 32768))

        author = bytearray(self.wifi_rom)
        author[0xC1019922 - WIFI_DST : 0xC1019924 - WIFI_DST] = bytes.fromhex('4903')
        author_res = _sim_tcp(bytes(author), 131072, 131072)
        self.assertEqual((author_res['wnd_opt'], author_res['wire_opt'], author_res['wire_recv']), (0x18000, 32768, 32768))

        wifi_patched, status, _ = _run_hook(self.stock, self.wifi_rom)
        self.assertEqual(status, (rw.STATUS_MAGIC, 1, 1, 1))
        patched_res = _sim_tcp(wifi_patched, 65536, 65536)
        self.assertEqual(patched_res, dict(init=65280, wnd_opt=0xFF00, wire_opt=65280, wnd_recv=0xFF00, wire_recv=65280))

        backpressure = _sim_tcp(wifi_patched, 65536, 20000)
        self.assertEqual((backpressure['wnd_recv'], backpressure['wire_recv']), (20000, 20000))

    def test_05_built_candidates_parse_and_contain_markers(self):
        for variant in ('wifi-rcvwnd65k', 'wifi-rcvwnd65k-netpri'):
            p = EXP_ROOT / variant / 'Z30' / 'WL.PATCH'
            self.assertTrue(p.is_file(), f'missing candidate {p}')
            parsed = card.parse(p.read_bytes())
            self.assertEqual(parsed.resident_id, 0x6926A9DF)
            self.assertIn(b'NFLOWLVP1', parsed.tail)
            self.assertIn(b'NFLOWASSET1', parsed.tail)
            self.assertIn(b'NFLOWRW65', parsed.tail)
            hook_edits = [e for e in parsed.edits if e.address == rw.HOOK_SITE]
            self.assertEqual(len(hook_edits), 1)
            self.assertEqual(hook_edits[0].expected, rw.HOOK_EXPECTED)
            loop_edits = [e for e in parsed.edits if e.address == rw.LOOP_BRANCH_SITE]
            self.assertEqual(len(loop_edits), 1)
            self.assertEqual(loop_edits[0].expected, rw.LOOP_BRANCH_OLD)
            self.assertEqual(loop_edits[0].replacement, rw.LOOP_BRANCH_NEW)


if __name__ == '__main__':
    unittest.main(verbosity=2)
