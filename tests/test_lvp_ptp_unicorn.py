# SPDX-License-Identifier: MIT
"""Offline Unicorn 2.1.4 verification suite (9 scenarios) for lvp_ptp.py.

Executes the real Thumb machine code emitted by lvp_ptp.py, including end-to-end
loading through the real resident EG209020.BIN card loader and debug_ptp lookup
hook at 0x102F8C74.
"""
from __future__ import annotations

import os
import struct
import sys
import unittest
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

DEFAULT_REPO = Path(os.environ.get('WL_Z30_REPO', r'E:\Antigravity_Workspace\projects\wonder-lantern-z30'))
DEFAULT_SOURCE = Path(os.environ.get('WL_Z30_SOURCE', r'F:\Users\April\Downloads\Z_30_0120.bin'))
DEFAULT_EG_DIR = Path(os.environ.get(
    'WL_Z30_EG_DIR',
    r'F:\Users\April\Desktop\APP\WonderLanternZ30\WonderLanternZ30-windows-x64 (3)\WonderLanternZ30\output\card',
))

if str(DEFAULT_REPO / 'src') not in sys.path:
    sys.path.insert(0, str(DEFAULT_REPO / 'src'))

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

import apply_and_build as aab
import lvp_ptp
from z30_extensions import card
from z30_extensions.container import extract_eg
from z30_extensions.features.card import debug_ptp, loader as cl
from z30_extensions.plan import Plan
from z30_extensions.platform.z30_120 import BASE, CAPACITY, SCATTER

POOL = 0xD0000000
POOL_SIZE = 0x800000
DATA_BUF = 0xD1000000
DATA_BUF_SIZE = 0x200000
DATA_HDR_BUF = 0xD11FF000
REQ_BUF = 0xD1200000
PREV_STUB = 0xD1210000
SENTINEL_REC = 0xD1210100
INFO_BUF = 0xD1210200
STOP_ADDR = 0xD1210F00
STACK_BASE = 0xE0000000
STACK_TOP = 0xE0010000

STOCK_DATA_CAP = 0x1FFFF8
ALIGNED_STOCK_CAP = 0x180000


def folder_words(folder: bytes) -> tuple[int, int]:
    assert len(folder) == 8, f'folder must be 8 bytes, got {len(folder)}'
    return struct.unpack('<II', folder)


class LvpCamera:
    """Minimal Z30 resident + native FS/PTP harness running real Thumb code in Unicorn."""

    def __init__(
        self,
        resident_image: bytes,
        loader_fns: dict[str, int],
        sd_files: dict[str, bytes] | None = None,
        *,
        data_cap: int = STOCK_DATA_CAP,
        pool_fail: bool = False,
        send_ok: int = 1,
        seek_garbage_ret: int = 0x12345,
        seek_set_override: int | None = None,
        read_fail_status: int = 0,
        read_got_override: int | None = None,
        short_read_cap: int | None = None,
        ui_phase: int = 1,
    ):
        self.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(0x10000000, CAPACITY + 0x40000)
        uc.mem_write(BASE, resident_image[:-2])
        uc.mem_map(0xCC400000, 0x700000)
        uc.mem_write(0xCC400000 + 0x20000, resident_image[:card.DRAM_END - BASE])

        src, dst, length, _ = SCATTER
        uc.mem_map(card.RAM_LO, card.RAM_HI - card.RAM_LO)
        uc.mem_write(dst, resident_image[src - BASE:src - BASE + length])
        uc.mem_map(POOL, POOL_SIZE)
        uc.mem_map(DATA_BUF, DATA_BUF_SIZE + 0x20000)
        uc.mem_map(STACK_BASE, STACK_TOP - STACK_BASE)

        # Standalone tail test area (for direct link tests at LINK_BASE / CHECK_BASES)
        self.mapped_tails: set[int] = set()

        # SMP preflight cells for the real resident card loader
        uc.mem_write(cl.UI_SERVICE_PHASE, bytes([ui_phase]))
        uc.mem_write(cl.SMP_REGISTRY, struct.pack('<2I', 1, 1))
        uc.mem_write(cl.SMP_REGISTRY + 20, struct.pack('<I', 3))
        uc.mem_write(cl.CPU_COUNT, struct.pack('<I', 2))
        uc.mem_write(cl.IPI_SLOT, struct.pack('<I', cl.IPI_HANDLER))

        self.sd_files = dict(sd_files or {})
        self.data_cap = data_cap
        self.pool_fail = pool_fail
        self.send_ok = send_ok
        self.seek_garbage_ret = seek_garbage_ret
        self.seek_set_override = seek_set_override
        self.read_fail_status = read_fail_status
        self.read_got_override = read_got_override
        self.short_read_cap = short_read_cap

        self.open_fds: dict[int, list] = {}
        self.next_fd = 10
        self.fs_open_calls: list[tuple[str, int, int]] = []
        self.fs_open_ok_count = 0
        self.fs_close_calls: list[int] = []
        self.fs_seek_calls: list[tuple[int, int, int]] = []
        self.fs_read_calls: list[tuple[int, int, int]] = []
        self.cache_clean_calls: list[tuple[int, int]] = []
        self.cache_ci_calls: list[tuple[int, int]] = []
        self.sent_data: list[bytes] = []
        self.responses: list[int] = []
        self.file_delete_calls: list[str] = []
        self.file_rename_calls: list[tuple[str, str]] = []
        self.fd_write_fail_status = 0
        self.fd_write_short_cap: int | None = None
        self.file_rename_fail = False
        self.file_delete_fail = False
        self.file_delete_silent_keep = False
        self.file_delete_return_zero = False
        self.obj_open_fail_paths: set[str] = set()
        self.allocations: list[tuple[int, int]] = []
        self.freed: list[int] = []
        self.prev_calls: list[int] = []
        self.prev_return = 0
        self.peer_ctx = None
        self.ipi_locked = False
        self.peer_park = loader_fns['peer_park']

        # Card loader object-based file table (for loading WL.PATCH via real resident loader)
        self.loader_open_objs: dict[int, list] = {}
        self.loader_next_fd = 3

        self.services = {
            # Resident loader services
            cl.MEMSET: self._bzero,
            cl.SET_PATH: self._set_path,
            cl.OPEN: self._obj_open,
            cl.READ: self._obj_read,
            cl.CLOSE: self._obj_close,
            cl.FD_WRITE: self._obj_fd_write,
            cl.POOL_ALLOC: self._pool_alloc,
            cl.POOL_FREE: self._pool_free,
            cl.ACCEL_READ: lambda: 1,
            cl.CACHE_CI: self._cache_ci,
            cl.IPI_LOCK: self._ipi_lock,
            cl.IPI_CALL: self._ipi_call,
            cl.IPI_WAIT_DONE: self._ipi_wait_done,
            cl.IPI_UNLOCK: self._ipi_unlock,
            # Raw FS + PTP + Cache services used by lvp_ptp.py
            lvp_ptp.FS_OPEN: self._fs_open,
            lvp_ptp.FS_READ: self._fs_read,
            lvp_ptp.FS_SEEK: self._fs_seek,
            lvp_ptp.FS_CLOSE: self._fs_close,
            lvp_ptp.FILE_DELETE: self._file_delete,
            lvp_ptp.FILE_RENAME: self._file_rename,
            lvp_ptp.CACHE_CLEAN: self._cache_clean,
            lvp_ptp.DATA_BUFFER: lambda: DATA_BUF,
            lvp_ptp.DATA_CAPACITY: lambda: self.data_cap,
            lvp_ptp.DATA_HEADER: lambda: DATA_HDR_BUF,
            lvp_ptp.SEND_DATA: self._send_data,
            lvp_ptp.RESPOND: self._respond,
            # Mock previous extension handler
            PREV_STUB: self._prev_ext,
        }
        for addr in self.services:
            uc.hook_add(UC_HOOK_CODE, self._dispatch_service, begin=addr, end=addr)

        # Ensure mapped regions at STOP_ADDR / PREV_STUB have harmless NOPs
        uc.mem_write(PREV_STUB, b'\x00\xbf' * 4)
        uc.mem_write(STOP_ADDR, b'\x00\xbf' * 4)

    def map_tail(self, base: int, data: bytes) -> None:
        aligned = base & ~0xFFF
        size = ((len(data) + 0xFFFF) & ~0xFFFF) or 0x10000
        if aligned not in self.mapped_tails:
            self.uc.mem_map(aligned, size)
            self.mapped_tails.add(aligned)
        self.uc.mem_write(base, data)

    def r(self, reg: int) -> int:
        return self.uc.reg_read(reg)

    def _cstr(self, addr: int, limit: int = 80) -> str:
        out = bytearray()
        for i in range(limit):
            b = self.uc.mem_read(addr + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return bytes(out).decode('latin1')

    def _dispatch_service(self, uc: Uc, address: int, size: int, user) -> None:
        res = self.services[address]()
        uc.reg_write(UC_ARM_REG_R0, (res or 0) & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    # --- memory/cache ---
    def _bzero(self) -> int:
        self.uc.mem_write(self.r(UC_ARM_REG_R0), bytes(self.r(UC_ARM_REG_R1)))
        return 0

    def _pool_alloc(self) -> int:
        if self.pool_fail:
            return 0
        size = self.r(UC_ARM_REG_R0)
        addr = POOL + 0x1230 + sum(((sz + 0xFF) & ~0xFF) + 0x100 for _, sz in self.allocations)
        self.allocations.append((addr, size))
        # Dirty newly allocated block with 0xAA to prove MEMSET zeroes it!
        self.uc.mem_write(addr, b'\xAA' * size)
        return addr

    def _pool_free(self) -> int:
        self.freed.append(self.r(UC_ARM_REG_R0))
        return 0

    def _cache_clean(self) -> int:
        self.cache_clean_calls.append((self.r(UC_ARM_REG_R0), self.r(UC_ARM_REG_R1)))
        return 0

    def _cache_ci(self) -> int:
        self.cache_ci_calls.append((self.r(UC_ARM_REG_R0), self.r(UC_ARM_REG_R1)))
        return 0

    # --- SMP stubs for resident card loader ---
    def _ipi_lock(self) -> int:
        assert not self.ipi_locked
        self.ipi_locked = True
        return 0

    def _ipi_call(self) -> int:
        ctx = self.r(UC_ARM_REG_R1)
        self.peer_ctx = ctx
        self.uc.mem_write(ctx, struct.pack('<I', 1))
        return 0

    def _ipi_wait_done(self) -> int:
        assert self.peer_ctx is not None
        self.peer_ctx = None
        return 0

    def _ipi_unlock(self) -> int:
        self.ipi_locked = False
        return 0

    # --- object-based FS for resident card loader ---
    def _set_path(self) -> int:
        self.uc.mem_write(self.r(UC_ARM_REG_R0) + 32, struct.pack('<I', self.r(UC_ARM_REG_R1)))
        return cl.SUCCESS

    def _obj_open(self) -> int:
        obj, flags = self.r(UC_ARM_REG_R0), self.r(UC_ARM_REG_R1)
        path_ptr, = struct.unpack('<I', self.uc.mem_read(obj + 32, 4))
        path = self._cstr(path_ptr, 64)
        if flags == cl.CREATE:
            if path in self.obj_open_fail_paths:
                return 0x0437FFFF
            self.sd_files[path] = b''
        elif path not in self.sd_files:
            return 0x0437FFFF
        fd = self.loader_next_fd
        self.loader_next_fd += 1
        self.loader_open_objs[fd] = [path, 0]
        self.uc.mem_write(obj + 8, struct.pack('<i', fd))
        return cl.SUCCESS

    def _obj_read(self) -> int:
        obj, buf, size, out = (self.r(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3))
        fd, = struct.unpack('<i', self.uc.mem_read(obj + 8, 4))
        path, pos = self.loader_open_objs[fd]
        chunk = self.sd_files[path][pos:pos + min(size, 4096)]
        self.loader_open_objs[fd][1] += len(chunk)
        self.uc.mem_write(buf, chunk)
        self.uc.mem_write(out, struct.pack('<I', len(chunk)))
        return cl.SUCCESS

    def _obj_close(self) -> int:
        fd, = struct.unpack('<i', self.uc.mem_read(self.r(UC_ARM_REG_R0) + 8, 4))
        self.loader_open_objs.pop(fd)
        return cl.SUCCESS

    def _obj_fd_write(self) -> int:
        fd, buf, size, out = (self.r(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3))
        if self.fd_write_fail_status != 0:
            return self.fd_write_fail_status
        write_n = size if self.fd_write_short_cap is None else min(size, self.fd_write_short_cap)
        path = self.loader_open_objs[fd][0]
        self.sd_files[path] += bytes(self.uc.mem_read(buf, write_n))
        self.uc.mem_write(out, struct.pack('<I', write_n))
        return 0

    def _file_delete(self) -> int:
        path = self._cstr(self.r(UC_ARM_REG_R0), 64)
        self.file_delete_calls.append(path)
        if self.file_delete_fail:
            return 0x0437FFFF
        if self.file_delete_silent_keep:
            return cl.SUCCESS
        if path in self.sd_files:
            del self.sd_files[path]
            return 0 if self.file_delete_return_zero else cl.SUCCESS
        return 0x0437FFFF

    def _file_rename(self) -> int:
        src = self._cstr(self.r(UC_ARM_REG_R0), 64)
        dst = self._cstr(self.r(UC_ARM_REG_R1), 64)
        self.file_rename_calls.append((src, dst))
        if self.file_rename_fail or src not in self.sd_files:
            return 0x0437FFFF
        self.sd_files[dst] = self.sd_files.pop(src)
        return cl.SUCCESS

    # --- raw FS used by lvp_ptp ---
    def _fs_open(self) -> int:
        path = self._cstr(self.r(UC_ARM_REG_R0), 64)
        flags, mode = self.r(UC_ARM_REG_R1), self.r(UC_ARM_REG_R2)
        self.fs_open_calls.append((path, flags, mode))
        if flags != 0:
            raise AssertionError(f'Read-only violation! FS_OPEN called with flags={flags:#x}')
        if path not in self.sd_files:
            return 0xFFFFFFFF  # -1
        fd = self.next_fd
        self.next_fd += 1
        self.open_fds[fd] = [path, 0]
        self.fs_open_ok_count += 1
        return fd

    def _fs_seek(self) -> int:
        fd, off, whence, out_ptr = (self.r(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3))
        self.fs_seek_calls.append((fd, off, whence))
        assert fd in self.open_fds, f'FS_SEEK on closed/unknown fd {fd}'
        path, cur = self.open_fds[fd]
        size = len(self.sd_files[path])
        if whence == 2:
            new_pos = size
        elif whence == 0:
            if self.seek_set_override is not None:
                self.uc.mem_write(out_ptr, struct.pack('<I', self.seek_set_override))
                return self.seek_garbage_ret
            new_pos = min(off, size)
        else:
            raise AssertionError(f'Unexpected whence {whence}')
        self.open_fds[fd][1] = new_pos
        self.uc.mem_write(out_ptr, struct.pack('<I', new_pos))
        # Deliberately return non-zero garbage (real Z30 firmware contract!)
        return self.seek_garbage_ret

    def _fs_read(self) -> int:
        fd, buf, req_len, out_ptr = (self.r(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3))
        self.fs_read_calls.append((fd, req_len, buf))
        assert fd in self.open_fds, f'FS_READ on closed/unknown fd {fd}'
        if self.read_fail_status != 0:
            return self.read_fail_status
        path, pos = self.open_fds[fd]
        take = req_len if self.short_read_cap is None else min(req_len, self.short_read_cap)
        chunk = self.sd_files[path][pos:pos + take]
        self.open_fds[fd][1] += len(chunk)
        self.uc.mem_write(buf, chunk)
        got = len(chunk) if self.read_got_override is None else self.read_got_override
        self.uc.mem_write(out_ptr, struct.pack('<I', got))
        return 0

    def _fs_close(self) -> int:
        fd = self.r(UC_ARM_REG_R0)
        self.fs_close_calls.append(fd)
        assert fd in self.open_fds, f'Double or invalid FS_CLOSE on fd {fd}'
        self.open_fds.pop(fd)
        return 0

    # --- PTP transport ---
    def _send_data(self) -> int:
        buf, length = self.r(UC_ARM_REG_R1), self.r(UC_ARM_REG_R2)
        self.sent_data.append(bytes(self.uc.mem_read(buf, length)))
        return self.send_ok

    def _respond(self) -> int:
        self.responses.append(self.r(UC_ARM_REG_R1))
        return 0

    def _prev_ext(self) -> int:
        op = self.r(UC_ARM_REG_R0)
        self.prev_calls.append(op)
        return self.prev_return

    # --- execution helpers ---
    def call_thumb(self, addr: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, count: int = 5_000_000) -> int:
        self.uc.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        self.uc.reg_write(UC_ARM_REG_R1, r1 & 0xFFFFFFFF)
        self.uc.reg_write(UC_ARM_REG_R2, r2 & 0xFFFFFFFF)
        self.uc.reg_write(UC_ARM_REG_R3, r3 & 0xFFFFFFFF)
        self.uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
        self.uc.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
        self.uc.emu_start(addr | 1, STOP_ADDR, count=count)
        assert self.uc.reg_read(UC_ARM_REG_PC) == STOP_ADDR, hex(self.uc.reg_read(UC_ARM_REG_PC))
        return self.uc.reg_read(UC_ARM_REG_R0)

    def make_req(self, opcode: int, params: list[int]) -> int:
        pkt = struct.pack('<IHHI', 12 + 4 * len(params), 1, opcode, 1)
        pkt += b''.join(struct.pack('<I', p & 0xFFFFFFFF) for p in params)
        self.uc.mem_write(REQ_BUF, pkt)
        return REQ_BUF

    def lookup(self, opcode: int) -> int:
        # Execute patched debug_ptp LOOKUP via DRAM alias (0xCC400000-based copy)
        return self.call_thumb(debug_ptp.LOOKUP + cl.ALIAS, r0=opcode)

    def ptp_exec(self, opcode: int, params: list[int]) -> tuple[int, bytes]:
        rec_addr = self.lookup(opcode)
        assert rec_addr != 0, f'opcode {opcode:#x} returned NULL record'
        rec = struct.unpack('<7I', self.uc.mem_read(rec_addr, 28))
        assert rec[0] == opcode and rec[1] == 1, rec
        self.sent_data.clear()
        self.responses.clear()
        req = self.make_req(opcode, params)
        rc = self.call_thumb(rec[4], r0=0, r1=req)
        assert rc == 0, f'pre_cb returned {rc}, expected 0'
        assert len(self.responses) == 1, self.responses
        data = self.sent_data[-1] if self.sent_data else b''
        return self.responses[0], data

    def ptp_exec_out(self, opcode: int, params: list[int], payload: bytes) -> int:
        rec_addr = self.lookup(opcode)
        assert rec_addr != 0, f'opcode {opcode:#x} returned NULL record'
        rec = struct.unpack('<7I', self.uc.mem_read(rec_addr, 28))
        assert rec[0] == opcode and rec[1] == 0 and rec[3] == lvp_ptp.DATA_OUT_GETTER, rec
        self.responses.clear()
        req = self.make_req(opcode, params)
        pre_rc = self.call_thumb(rec[4], r0=0, r1=req)
        if pre_rc == 0:
            assert len(self.responses) == 1, self.responses
            return self.responses[0]
        assert pre_rc == 1, f'unexpected pre_cb rc={pre_rc}'
        assert len(self.responses) == 0, self.responses
        self.uc.mem_write(DATA_HDR_BUF, struct.pack('<II', 12 + len(payload), 10))
        if payload:
            self.uc.mem_write(DATA_BUF, payload)
        data_rc = self.call_thumb(rec[5], r0=0, r1=req, count=50_000_000)
        assert data_rc == 0, f'data_cb returned {data_rc}'
        assert len(self.responses) == 1, self.responses
        return self.responses[0]

    def reset_counters(self) -> None:
        self.fs_open_calls.clear()
        self.fs_open_ok_count = 0
        self.fs_close_calls.clear()
        self.fs_seek_calls.clear()
        self.fs_read_calls.clear()
        self.cache_clean_calls.clear()
        self.cache_ci_calls.clear()
        self.prev_calls.clear()

    def tick_boot(self) -> bool:
        self.uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
        stops = {cl.IMU_SUCCESS: True, cl.FAILURE: False}
        result: dict[str, bool] = {}

        def on_stop(uc: Uc, addr: int, size: int, user):
            if addr in stops:
                result['ok'] = stops[addr]
                uc.emu_stop()

        hook = self.uc.hook_add(UC_HOOK_CODE, on_stop)
        try:
            self.uc.emu_start((cl.IMU_SITE + cl.ALIAS) | 1, 0, count=80_000_000)
        finally:
            self.uc.hook_del(hook)
        return result.get('ok', False)


@unittest.skipUnless(DEFAULT_SOURCE.exists() and DEFAULT_EG_DIR.exists(), 'needs Z_30_0120.bin and EG209020 files')
class LvpPtpUnicornTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = extract_eg(DEFAULT_SOURCE.read_bytes())
        cls.resident = card.load_resident(DEFAULT_EG_DIR / 'EG209020.BIN', DEFAULT_EG_DIR / 'EG209020.json')
        cls.loader_fns = {k: int(v, 16) for k, v in cls.resident.report['features']['card_loader']['functions'].items()}
        cls.loader_info_addr = int(cls.resident.report['features']['card_loader']['info'], 16)

        # Build standalone lvp_ptp patch once (for fast per-test boot via real resident loader!)
        plans = []
        cls.infos = {}
        for base in (card.LINK_BASE,) + card.CHECK_BASES:
            p = Plan(cls.stock, tail_base=base, card=True, resident=cls.resident.symbols)
            cls.infos[base] = lvp_ptp.add(p)
            plans.append(p)
        cls.standalone_plans = plans
        cls.standalone_patch, cls.standalone_summary = card.link_plans(*plans, cls.resident, name='lvp_ptp')
        cls.standalone_blob = card.pack(cls.standalone_patch)

    def _boot_standalone(self, sd_files=None, **cam_kwargs) -> LvpCamera:
        files = {'A:\\Z30\\WL.PATCH': self.standalone_blob}
        if sd_files:
            files.update(sd_files)
        cam = LvpCamera(self.resident.image, self.loader_fns, files, **cam_kwargs)
        for _ in range(cl.START):
            self.assertTrue(cam.tick_boot())
        log_text = files.get('A:\\Z30\\WL.LOG', b'').decode('ascii', 'replace')
        # Retrieve updated WL.LOG from cam.sd_files
        log_text = cam.sd_files['A:\\Z30\\WL.LOG'].decode('ascii', 'replace')
        self.assertIn('WL.PATCH S=01 ', log_text, f'Unexpected WL.LOG: {log_text!r}')
        return cam

    def _make_standalone_cam_at_base(self, base: int, sd_files=None, **cam_kwargs) -> tuple[LvpCamera, dict]:
        idx = (card.LINK_BASE, *card.CHECK_BASES).index(base)
        plan = self.standalone_plans[idx]
        info = self.infos[base]
        cam = LvpCamera(self.resident.image, self.loader_fns, sd_files, **cam_kwargs)
        cam.map_tail(base, bytes(plan.tail))
        return cam, info

    def test_01_lazy_alloc_zero_and_idempotent(self):
        cam, info = self._make_standalone_cam_at_base(card.LINK_BASE)
        self.assertEqual(struct.unpack('<I', cam.uc.mem_read(lvp_ptp.DEBUG_STATE_CELL, 4))[0], 0)
        init_addr = int(info['functions']['init'], 16)
        rc = cam.call_thumb(init_addr, r0=self.loader_info_addr, r1=card.LINK_BASE, r2=len(self.standalone_patch.tail))
        self.assertEqual(rc, 1)

        state_ptr, = struct.unpack('<I', cam.uc.mem_read(lvp_ptp.DEBUG_STATE_CELL, 4))
        self.assertNotEqual(state_ptr, 0)
        state = bytes(cam.uc.mem_read(state_ptr, lvp_ptp.DEBUG_STATE_BYTES))
        # Everything except +0x60..+0x63 must be zeroed (proving MEMSET ran on 0xAA-dirtied pool block)
        self.assertEqual(state[:0x60], bytes(0x60))
        self.assertEqual(state[0x64:], bytes(lvp_ptp.DEBUG_STATE_BYTES - 0x64))
        ext_ptr, = struct.unpack_from('<I', state, 0x60)
        expected_ext = int(info['functions']['ext_handler'], 16)
        self.assertEqual(ext_ptr, expected_ext)

        # Idempotency: calling init a second time must NOT overwrite prev_handler with itself
        prev_slot = int(info['functions']['prev_handler'], 16)
        self.assertEqual(struct.unpack('<I', cam.uc.mem_read(prev_slot, 4))[0], 0)
        self.assertEqual(cam.call_thumb(init_addr, r0=self.loader_info_addr), 1)
        self.assertEqual(struct.unpack('<I', cam.uc.mem_read(prev_slot, 4))[0], 0)
        self.assertEqual(cam.lookup(0x9FE0), 0)

        # OOM path returns 0 cleanly when pool_alloc fails
        cam_oom, info_oom = self._make_standalone_cam_at_base(card.LINK_BASE, pool_fail=True)
        self.assertEqual(cam_oom.call_thumb(int(info_oom['functions']['init'], 16), r0=self.loader_info_addr), 0)
        self.assertEqual(struct.unpack('<I', cam_oom.uc.mem_read(lvp_ptp.DEBUG_STATE_CELL, 4))[0], 0)

    def test_02_chain_prev_ext_handler_and_resident_coexist(self):
        cam, info = self._make_standalone_cam_at_base(card.LINK_BASE)
        # Pre-populate DEBUG_STATE_CELL with a mock existing state block and prev_ext_handler
        state_addr = POOL + 0x400
        cam.uc.mem_write(state_addr, bytes(lvp_ptp.DEBUG_STATE_BYTES))
        cam.uc.mem_write(state_addr + lvp_ptp.S_EXT_HANDLER, struct.pack('<I', PREV_STUB | 1))
        cam.uc.mem_write(lvp_ptp.DEBUG_STATE_CELL, struct.pack('<I', state_addr))

        init_addr = int(info['functions']['init'], 16)
        self.assertEqual(cam.call_thumb(init_addr, r0=self.loader_info_addr), 1)
        self.assertEqual(len(cam.allocations), 0)  # must NOT reallocate existing state

        prev_slot = int(info['functions']['prev_handler'], 16)
        self.assertEqual(struct.unpack('<I', cam.uc.mem_read(prev_slot, 4))[0], PREV_STUB | 1)

        # Unknown opcode 0x9FE0 -> forwarded to prev_ext_handler returning SENTINEL_REC
        cam.prev_return = SENTINEL_REC
        self.assertEqual(cam.lookup(0x9FE0), SENTINEL_REC)
        self.assertEqual(cam.prev_calls, [0x9FE0])

        # Unknown standard opcode 0x1008 -> forwarded to prev returning 0, then stock lookup returns 0/stock
        cam.prev_calls.clear()
        cam.prev_return = 0
        # Calling ext_handler directly verifies it returns 0 when prev returns 0
        self.assertEqual(cam.call_thumb(int(info['functions']['ext_handler'], 16), r0=0x1008), 0)
        self.assertEqual(cam.prev_calls, [0x1008])

        # Resident debug_ptp opcode 0x9FF6 still resolves straight to resident record (not chained)
        cam.prev_calls.clear()
        rec_9ff6 = cam.lookup(0x9FF6)
        self.assertEqual(struct.unpack('<I', cam.uc.mem_read(rec_9ff6, 4))[0], 0x9FF6)
        self.assertEqual(cam.prev_calls, [])

        # Our 0x9FA0..0x9FA2 are intercepted directly (never hit prev)
        for op in (0x9FA0, 0x9FA1, 0x9FA2):
            rec = cam.lookup(op)
            self.assertEqual(struct.unpack('<I', cam.uc.mem_read(rec, 4))[0], op)
        self.assertEqual(cam.prev_calls, [])

    def test_03_lvp_caps(self):
        cam = self._boot_standalone()
        resp, data = cam.ptp_exec(lvp_ptp.OP_LVP_CAPS, [])
        self.assertEqual(resp, lvp_ptp.OK)
        self.assertEqual(len(data), 16)
        magic, version, flags, max_chunk = struct.unpack('<4I', data)
        self.assertEqual(magic, lvp_ptp.LVP_MAGIC)
        self.assertEqual(data[:4], b'LVP1')
        self.assertEqual(version, 1)
        self.assertEqual(flags, lvp_ptp.LVP_FLAGS)
        self.assertEqual(flags, 7)
        self.assertEqual(max_chunk, ALIGNED_STOCK_CAP)
        self.assertEqual(max_chunk % 0x80000, 0)
        self.assertEqual(17306112 % 512, 0)
        self.assertEqual(17306112 % max_chunk, 4608)
        self.assertEqual(cam.cache_clean_calls, [(DATA_BUF, 16)])

        # SEND_DATA failure reports 0x2007 INCOMPLETE
        cam.send_ok = 0
        resp, _ = cam.ptp_exec(lvp_ptp.OP_LVP_CAPS, [])
        self.assertEqual(resp, lvp_ptp.INCOMPLETE)

    def test_04_probe_lvp_valid_and_rollover(self):
        sample_1518 = bytes((i * 37) & 0xFF for i in range(16384))
        sample_1519 = bytes((i * 13) & 0xFF for i in range(5000))
        sample_9999 = b'END!' * 64
        cam = self._boot_standalone({
            'A:\\DCIM\\100NZ_30\\LVP_1518.JPG': sample_1518,
            'A:\\DCIM\\100NZ_30\\LVP_1519.JPG': sample_1519,
            'A:\\DCIM\\100NZ_30\\LVP_9999.JPG': sample_9999,
        })
        f0, f1 = folder_words(b'100NZ_30')
        resp, data = cam.ptp_exec(lvp_ptp.OP_LVP_PROBE, [f0, f1, 1517, 5])
        self.assertEqual(resp, lvp_ptp.OK)
        count, = struct.unpack_from('<I', data, 0)
        self.assertEqual(count, 2)
        self.assertEqual(len(data), 4 + count * 8)
        self.assertEqual(struct.unpack_from('<2I', data, 4), (1518, 16384))
        self.assertEqual(struct.unpack_from('<2I', data, 12), (1519, 5000))
        self.assertEqual(len(cam.fs_open_calls), 5)
        self.assertEqual(cam.fs_open_ok_count, 2)
        self.assertEqual(len(cam.fs_close_calls), 2)
        self.assertEqual(cam.open_fds, {})
        self.assertTrue(all(mode == lvp_ptp.FS_OPEN_MODE for _, _, mode in cam.fs_open_calls))

        # Rollover boundary: start_num=9998, count=10 stops at 9999 cleanly
        cam.reset_counters()
        resp, data = cam.ptp_exec(lvp_ptp.OP_LVP_PROBE, [f0, f1, 9998, 10])
        self.assertEqual(resp, lvp_ptp.OK)
        count, = struct.unpack_from('<I', data, 0)
        self.assertEqual(count, 1)
        self.assertEqual(struct.unpack_from('<2I', data, 4), (9999, len(sample_9999)))
        self.assertEqual([p for p, _, _ in cam.fs_open_calls], [
            'A:\\DCIM\\100NZ_30\\LVP_9998.JPG',
            'A:\\DCIM\\100NZ_30\\LVP_9999.JPG',
        ])
        self.assertEqual(cam.open_fds, {})

    def test_05_probe_lvp_rejects_bad_params_zero_open(self):
        cam = self._boot_standalone({'A:\\DCIM\\100NZ_30\\LVP_0001.JPG': b'X' * 100})
        f0, f1 = folder_words(b'100NZ_30')
        bad_cases = [
            [],
            [f0, f1, 1],                  # < 4 params
            [f0, f1, 1, 0],               # count == 0
            [f0, f1, 1, 65],              # count > 64
            [f0, f1, 10000, 1],           # start_num > 9999
            [*folder_words(b'..0NZ_30'), 1, 1],
            [*folder_words(b'100nz_30'), 1, 1],  # lowercase
            [*folder_words(b'100/Z_30'), 1, 1],  # slash
            [*folder_words(b'100\\Z_30'), 1, 1], # backslash
            [*folder_words(b'A00NZ_30'), 1, 1],  # leading non-digit
            [*folder_words(b'100\x00Z_30'), 1, 1],
            [*folder_words(b'100.Z_30'), 1, 1],
            [*folder_words(b'100 Z_30'), 1, 1],
        ]
        for params in bad_cases:
            cam.reset_counters()
            resp, data = cam.ptp_exec(lvp_ptp.OP_LVP_PROBE, params)
            self.assertEqual(resp, lvp_ptp.INVALID_PARAMETER, f'params={params!r}')
            self.assertEqual(data, b'')
            self.assertEqual(cam.fs_open_calls, [], f'FS_OPEN should not run for {params!r}')

    def test_06_read_lvp_chunked_clamp_and_eof(self):
        sample = os.urandom(16384)
        cam = self._boot_standalone(
            {'A:\\DCIM\\100NZ_30\\LVP_1518.JPG': sample},
            data_cap=4096,  # force clamping of max_len > DATA_CAPACITY
        )
        f0, f1 = folder_words(b'100NZ_30')
        assembled = bytearray()
        offset = 0
        while True:
            cam.reset_counters()
            resp, chunk = cam.ptp_exec(lvp_ptp.OP_LVP_READ, [f0, f1, 1518, offset, 100000])
            self.assertEqual(resp, lvp_ptp.OK)
            if not chunk:
                # offset == len(sample): zero bytes, NO CACHE_CLEAN required, paired close
                self.assertEqual(cam.cache_clean_calls, [])
                self.assertEqual(cam.fs_open_ok_count, 1)
                self.assertEqual(len(cam.fs_close_calls), 1)
                break
            self.assertLessEqual(len(chunk), 4096)  # clamped to DATA_CAPACITY
            self.assertEqual(cam.cache_ci_calls[0], (DATA_BUF, len(chunk)))
            self.assertEqual(cam.cache_clean_calls, [(DATA_BUF, len(chunk))])
            self.assertEqual(cam.fs_open_ok_count, 1)
            self.assertEqual(len(cam.fs_close_calls), 1)
            self.assertEqual(cam.open_fds, {})
            assembled.extend(chunk)
            offset += len(chunk)

        self.assertEqual(bytes(assembled), sample)
        self.assertEqual(offset, len(sample))

        # Offset past EOF also returns 0 bytes + 0x2001 OK
        cam.reset_counters()
        resp, chunk = cam.ptp_exec(lvp_ptp.OP_LVP_READ, [f0, f1, 1518, len(sample) + 500, 128])
        self.assertEqual(resp, lvp_ptp.OK)
        self.assertEqual(chunk, b'')
        self.assertEqual(cam.fs_open_ok_count, 1)
        self.assertEqual(len(cam.fs_close_calls), 1)

        # SEND_DATA failure returns 0x2007 INCOMPLETE
        cam.send_ok = 0
        resp, _ = cam.ptp_exec(lvp_ptp.OP_LVP_READ, [f0, f1, 1518, 0, 16])
        self.assertEqual(resp, lvp_ptp.INCOMPLETE)
        self.assertEqual(cam.open_fds, {})

    def test_07_read_lvp_whitelist_errors_and_paired_close(self):
        cam = self._boot_standalone({'A:\\DCIM\\100NZ_30\\LVP_1518.JPG': b'ABCDEFGH' * 64})
        f0, f1 = folder_words(b'100NZ_30')

        bad_cases = [
            [],
            [f0, f1, 1518, 0],                    # < 5 params
            [f0, f1, 1518, 0, 0],                 # max_len == 0
            [f0, f1, 10000, 0, 16],               # num > 9999
            [*folder_words(b'100.._30'), 1518, 0, 16],
            [*folder_words(b'100nz_30'), 1518, 0, 16],
            [*folder_words(b'100/Z_30'), 1518, 0, 16],
            [*folder_words(b'100\\Z_30'), 1518, 0, 16],
            [*folder_words(b'100\xFFZ_30'), 1518, 0, 16],
        ]
        for params in bad_cases:
            cam.reset_counters()
            resp, data = cam.ptp_exec(lvp_ptp.OP_LVP_READ, params)
            self.assertEqual(resp, lvp_ptp.INVALID_PARAMETER, f'params={params!r}')
            self.assertEqual(data, b'')
            self.assertEqual(cam.fs_open_calls, [])

        # Missing file -> 0x2002 GENERAL_ERROR, no close called for failed open
        cam.reset_counters()
        resp, data = cam.ptp_exec(lvp_ptp.OP_LVP_READ, [f0, f1, 9999, 0, 16])
        self.assertEqual(resp, lvp_ptp.GENERAL_ERROR)
        self.assertEqual(data, b'')
        self.assertEqual(cam.fs_open_ok_count, 0)
        self.assertEqual(cam.fs_close_calls, [])

        # FS_SEEK(SET) mismatch -> 0 bytes + 0x2001 OK, paired FS_CLOSE
        cam.reset_counters()
        cam.seek_set_override = 77
        resp, data = cam.ptp_exec(lvp_ptp.OP_LVP_READ, [f0, f1, 1518, 16, 32])
        self.assertEqual(resp, lvp_ptp.OK)
        self.assertEqual(data, b'')
        self.assertEqual(cam.fs_open_ok_count, 1)
        self.assertEqual(len(cam.fs_close_calls), 1)
        cam.seek_set_override = None

        # FS_READ returns error -> 0x2002 GENERAL_ERROR, paired FS_CLOSE
        cam.reset_counters()
        cam.read_fail_status = 5
        resp, data = cam.ptp_exec(lvp_ptp.OP_LVP_READ, [f0, f1, 1518, 0, 32])
        self.assertEqual(resp, lvp_ptp.GENERAL_ERROR)
        self.assertEqual(data, b'')
        self.assertEqual(cam.fs_open_ok_count, 1)
        self.assertEqual(len(cam.fs_close_calls), 1)
        cam.read_fail_status = 0

        # Defensive: FS_READ reports got > to_read -> 0x2002 GENERAL_ERROR, paired FS_CLOSE
        cam.reset_counters()
        cam.read_got_override = 999
        resp, data = cam.ptp_exec(lvp_ptp.OP_LVP_READ, [f0, f1, 1518, 0, 32])
        self.assertEqual(resp, lvp_ptp.GENERAL_ERROR)
        self.assertEqual(data, b'')
        self.assertEqual(cam.fs_open_ok_count, 1)
        self.assertEqual(len(cam.fs_close_calls), 1)
        cam.read_got_override = None
        self.assertEqual(cam.open_fds, {})

    def test_08_three_base_relocation_and_execution(self):
        # card.link_plans already verified LINK_BASE -> CHECK_BASES[0] -> CHECK_BASES[1].
        # Verify relocation round-trip AND execute real code at both CHECK_BASES!
        sample = b'RELOC_TEST_PAYLOAD_' * 300
        for base in (card.LINK_BASE, *card.CHECK_BASES):
            delta = base - card.LINK_BASE
            expected_tail = card.relocate(self.standalone_patch.tail, self.standalone_patch.relocs, delta)
            idx = (card.LINK_BASE, *card.CHECK_BASES).index(base)
            self.assertEqual(expected_tail, bytes(self.standalone_plans[idx].tail))

            cam, info = self._make_standalone_cam_at_base(
                base,
                {'A:\\DCIM\\101NZ_30\\LVP_0042.JPG': sample},
            )
            self.assertEqual(cam.call_thumb(int(info['functions']['init'], 16), r0=self.loader_info_addr), 1)
            resp, caps = cam.ptp_exec(lvp_ptp.OP_LVP_CAPS, [])
            self.assertEqual(resp, lvp_ptp.OK)
            self.assertEqual(caps[:4], b'LVP1')
            f0, f1 = folder_words(b'101NZ_30')
            resp, probe = cam.ptp_exec(lvp_ptp.OP_LVP_PROBE, [f0, f1, 40, 5])
            self.assertEqual(resp, lvp_ptp.OK)
            self.assertEqual(struct.unpack('<3I', probe), (1, 42, len(sample)))
            resp, read_bytes = cam.ptp_exec(lvp_ptp.OP_LVP_READ, [f0, f1, 42, 0, len(sample)])
            self.assertEqual(resp, lvp_ptp.OK)
            self.assertEqual(read_bytes, sample)
            self.assertEqual(cam.open_fds, {})

    def test_09_inject_wl_patch_lossless_roundtrip_and_unicorn(self):
        import subprocess
        import tempfile
        import inject_wl_patch as inj

        mods = aab.import_upstream(DEFAULT_REPO)
        resident, stock, checks = aab.run_preflight(
            mods, DEFAULT_SOURCE, DEFAULT_EG_DIR, ['full'], menu_tab=True, ready_banner=True,
        )
        self.assertTrue(checks)

        # 1. Build baseline author full WL.PATCH (WITHOUT lvp_ptp), verify live-photo enabled
        base_patch, base_report = card.build_card(stock, 'full', resident, menu_tab=True, ready_banner=True)
        self.assertIn('live-photo', base_report['enabled_features'])
        # Attach synthetic META + non-required extra section to prove verbatim preservation
        base_patch.meta = card.ModMeta(mod_id='test-meta', version=0x0102, name='BaselineMeta', author='Tester')
        extra_payload = b'EXT0DATA'
        base_patch.extra.append((6, 0, extra_payload))
        base_blob = card.pack(base_patch)
        self.assertNotIn(lvp_ptp.MARKER_ASCII, base_patch.tail)

        # 2. Inject using ONLY the binary WL.PATCH bytes (no source tree used for injection!)
        injected_blob, inj_report = inj.inject_bytes(
            base_blob,
            expected_resident_id=resident.identity,
            verify_card_parse=card.parse,
        )
        self.assertTrue(inj_report['card_parse_verified'])
        self.assertEqual(inj_report['marker'], 'NFLOWLVP1')
        self.assertEqual(inj_report['added_edits'], 0)
        self.assertLessEqual(inj_report['output_body_bytes'], inj.MAX_BODY)

        # 3. Verify upstream card.parse() round-trip and exact preservation of every original section
        old_p = card.parse(base_blob)
        new_p = card.parse(injected_blob)
        self.assertEqual(new_p.resident_id, old_p.resident_id)
        self.assertEqual(new_p.link_base, old_p.link_base)
        self.assertEqual(new_p.tail[:len(old_p.tail)], old_p.tail)
        self.assertIn(lvp_ptp.MARKER_ASCII, new_p.tail[len(old_p.tail):])
        self.assertEqual(new_p.relocs[:len(old_p.relocs)], old_p.relocs)
        self.assertEqual(new_p.edits, old_p.edits)
        self.assertEqual(new_p.init[:-1], old_p.init)
        self.assertEqual(len(new_p.init), len(old_p.init) + 1)
        self.assertEqual(new_p.meta, old_p.meta)
        self.assertEqual(new_p.extra, old_p.extra)
        self.assertFalse(any(e.address <= debug_ptp.LOOKUP < e.address + len(e.expected) for e in new_p.edits))

        # 4. Verify 3-base relocation consistency on the injected WL.PATCH
        aligned = (len(old_p.tail) + 15) & ~15
        lvp_base = old_p.link_base + aligned
        lvp_tail_rel = new_p.tail[aligned:]
        lvp_relocs_rel = [(off - aligned, kind) for off, kind in new_p.relocs if off >= aligned]
        for delta in (0x11230000, 0x22460000):
            rebuilt = lvp_ptp.build_standalone(lvp_base + delta)['tail']
            self.assertEqual(card.relocate(lvp_tail_rel, lvp_relocs_rel, delta), rebuilt)

        # 5. Verify duplicate injection is rejected with AlreadyInjectedError (NFLOWLVP1)
        with self.assertRaises(inj.AlreadyInjectedError):
            inj.inject_bytes(injected_blob, expected_resident_id=resident.identity)

        # 6. Verify wrong resident_id is rejected
        with self.assertRaises(ValueError):
            inj.inject_bytes(base_blob, expected_resident_id=0xDEADBEEF)

        # 7. Verify zero-upstream-dependency standalone CLI invocation (exit 0 then exit 2)
        with tempfile.TemporaryDirectory(prefix='wl_lvp_cli_') as td:
            td_path = Path(td)
            in_file = td_path / 'WL.PATCH'
            out_dir = td_path / 'out'
            in_file.write_bytes(base_blob)
            env = {k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}
            r1 = subprocess.run(
                [sys.executable, '-I', str(PROJECT_DIR / 'inject_wl_patch.py'), str(in_file), '--out-dir', str(out_dir)],
                cwd=td, env=env, capture_output=True, text=True, encoding='utf-8', errors='replace', check=False,
            )
            self.assertEqual(r1.returncode, 0, (r1.stderr or '') + (r1.stdout or ''))
            cli_out = (out_dir / 'Z30' / 'WL.PATCH').read_bytes()
            self.assertEqual(cli_out, injected_blob)
            r2 = subprocess.run(
                [sys.executable, '-I', str(PROJECT_DIR / 'inject_wl_patch.py'), str(out_dir / 'Z30' / 'WL.PATCH'), '--check-only'],
                cwd=td, env=env, capture_output=True, text=True, encoding='utf-8', errors='replace', check=False,
            )
            self.assertEqual(r2.returncode, 2, (r2.stderr or '') + (r2.stdout or ''))
            self.assertIn('NFLOWLVP1', r2.stderr or '')

        # 8. Execute the injected patch's new_init[-1] and 0x9FA0/0x9FA2/0x9FA1 in Unicorn
        run_base = card.CHECK_BASES[0]  # 0x31230000
        relocated_tail = card.relocate(new_p.tail, new_p.relocs, run_base - new_p.link_base)
        sample = bytes((i * 53 + 11) & 0xFF for i in range(8192))
        cam = LvpCamera(
            resident.image,
            {k: int(v, 16) for k, v in resident.report['features']['card_loader']['functions'].items()},
            {'A:\\DCIM\\100NZ_30\\LVP_0777.JPG': sample},
        )
        cam.map_tail(run_base, relocated_tail)
        # Pre-seed an existing handler to verify injected init[-1] chains it!
        state_addr = POOL + 0x500
        cam.uc.mem_write(state_addr, bytes(lvp_ptp.DEBUG_STATE_BYTES))
        cam.uc.mem_write(state_addr + lvp_ptp.S_EXT_HANDLER, struct.pack('<I', PREV_STUB | 1))
        cam.uc.mem_write(lvp_ptp.DEBUG_STATE_CELL, struct.pack('<I', state_addr))
        cam.prev_return = SENTINEL_REC

        init_rc = cam.call_thumb(run_base + new_p.init[-1], r0=self.loader_info_addr, r1=run_base, r2=len(relocated_tail))
        self.assertEqual(init_rc, 1)
        # Chaining works for unknown opcode 0x9FFA
        self.assertEqual(cam.lookup(0x9FFA), SENTINEL_REC)
        self.assertEqual(cam.prev_calls, [0x9FFA])
        # 0x9FA0 Caps
        resp, caps = cam.ptp_exec(lvp_ptp.OP_LVP_CAPS, [])
        self.assertEqual(resp, lvp_ptp.OK)
        self.assertEqual(caps, struct.pack('<4I', lvp_ptp.LVP_MAGIC, 1, lvp_ptp.LVP_FLAGS, ALIGNED_STOCK_CAP))
        self.assertIn(lvp_ptp.ASSET_MARKER_ASCII, new_p.tail[len(old_p.tail):])
        # 0x9FA2 Probe
        f0, f1 = folder_words(b'100NZ_30')
        resp, probe = cam.ptp_exec(lvp_ptp.OP_LVP_PROBE, [f0, f1, 775, 5])
        self.assertEqual(resp, lvp_ptp.OK)
        self.assertEqual(struct.unpack('<3I', probe), (1, 777, len(sample)))
        # 0x9FA1 Read
        resp, got = cam.ptp_exec(lvp_ptp.OP_LVP_READ, [f0, f1, 777, 0, len(sample)])
        self.assertEqual(resp, lvp_ptp.OK)
        self.assertEqual(got, sample)
        self.assertEqual(cam.open_fds, {})

        # 9. Reverse-restore check on injected WL.PATCH (stripped of synthetic META/extra? No, check_card handles edits)
        from z30_extensions import restore_check
        rr = restore_check.check_card(resident.image, [('WL.PATCH', new_p)], resident.identity)
        self.assertTrue(all(r.ok for r in rr), [r.problems for r in rr])

        print(
            f'\n[test_09] inject_wl_patch OK: edits={len(new_p.edits)} (unchanged), '
            f'init={len(old_p.init)}->{len(new_p.init)}, '
            f'tail={len(old_p.tail)}->{len(new_p.tail)} (+{inj_report["added_tail_bytes"]} B, pad={inj_report["tail_pad_bytes"]} B), '
            f'relocs={len(old_p.relocs)}->{len(new_p.relocs)}, standalone -I CLI OK'
        )

    def test_10_auto_sd_confirm_backup_and_safety(self):
        import tempfile
        from unittest.mock import patch as mock_patch
        import inject_wl_patch as inj

        # Build a clean baseline WL.PATCH (no lvp_ptp) and an already-injected copy.
        base_patch, _ = card.build_card(self.stock, 'full', self.resident, menu_tab=True, ready_banner=True)
        base_blob = card.pack(base_patch)
        injected_blob, _ = inj.inject_bytes(
            base_blob, expected_resident_id=self.resident.identity, verify_card_parse=card.parse,
        )

        with tempfile.TemporaryDirectory(prefix='wl_autosd_') as td:
            root = Path(td)

            def make_drive(name: str, letter: str, dtype: int, label: str, *,
                           patch_bytes: bytes | None = None, pat_bytes: bytes | None = None) -> dict:
                d = root / name
                z30 = d / 'Z30'
                z30.mkdir(parents=True, exist_ok=True)
                if patch_bytes is not None:
                    (z30 / 'WL.PATCH').write_bytes(patch_bytes)
                if pat_bytes is not None:
                    (z30 / 'WL.PAT').write_bytes(pat_bytes)
                return dict(letter=letter, root=d, drive_type=dtype, label=label)

            # (a) Strictly skip fixed drives (type 3) and system drive C: (even if marked removable!)
            fixed_d = make_drive('fixed_d', 'D', 3, 'FIXED_HDD', patch_bytes=base_blob)
            sys_c = make_drive('sys_c', 'C', inj.DRIVE_REMOVABLE, 'SYSTEM', patch_bytes=base_blob)
            empty_rem = make_drive('empty_e', 'E', inj.DRIVE_REMOVABLE, 'EMPTY_SD')
            cands = inj.find_sd_patch_candidates([fixed_d, sys_c, empty_rem])
            self.assertEqual(cands, [])

            # No removable card found -> EXIT_NO_CARD (3)
            rc, rep = inj.run_auto_sd(
                expected_resident_id=self.resident.identity,
                drives=[fixed_d, sys_c, empty_rem],
                verify_card_parse=card.parse,
            )
            self.assertEqual(rc, inj.EXIT_NO_CARD)
            self.assertIsNone(rep)

            # (b) Single card + dry-run -> zero writes (no .bak, no .tmp, original untouched)
            card_f = make_drive('sd_f', 'F', inj.DRIVE_REMOVABLE, 'NIKON_Z30', patch_bytes=base_blob)
            p_f = card_f['root'] / 'Z30' / 'WL.PATCH'
            rc, rep = inj.run_auto_sd(
                expected_resident_id=self.resident.identity,
                drives=[fixed_d, sys_c, card_f],
                verify_card_parse=card.parse,
                dry_run=True,
                input_fn=lambda _: (_ for _ in ()).throw(AssertionError('dry-run must not prompt')),
            )
            self.assertEqual(rc, inj.EXIT_OK)
            self.assertIsNotNone(rep)
            self.assertEqual(p_f.read_bytes(), base_blob)
            self.assertEqual(sorted(x.name for x in p_f.parent.iterdir()), ['WL.PATCH'])

            # (c) Single card + user enters 'n' -> zero writes
            rc, rep = inj.run_auto_sd(
                expected_resident_id=self.resident.identity,
                drives=[fixed_d, card_f],
                verify_card_parse=card.parse,
                input_fn=lambda _p: 'n',
            )
            self.assertEqual(rc, inj.EXIT_CANCELLED)
            self.assertIsNone(rep)
            self.assertEqual(p_f.read_bytes(), base_blob)
            self.assertEqual(sorted(x.name for x in p_f.parent.iterdir()), ['WL.PATCH'])

            # (d) Single card + user enters 'y' -> .bak created, atomic replace, card.parse OK, no .tmp left
            rc, rep = inj.run_auto_sd(
                expected_resident_id=self.resident.identity,
                drives=[fixed_d, card_f],
                verify_card_parse=card.parse,
                input_fn=lambda _p: 'Y',
            )
            self.assertEqual(rc, inj.EXIT_OK)
            self.assertEqual(p_f.read_bytes(), injected_blob)
            bak_f = p_f.parent / 'WL.PATCH.bak'
            self.assertTrue(bak_f.is_file())
            self.assertEqual(bak_f.read_bytes(), base_blob)
            self.assertEqual(sorted(x.name for x in p_f.parent.iterdir()), ['WL.PATCH', 'WL.PATCH.bak'])
            parsed_after = card.parse(p_f.read_bytes())
            self.assertIn(lvp_ptp.MARKER_ASCII, parsed_after.tail)

            # (e) Already-injected card -> skip with EXIT_ALREADY_INJECTED (2), zero writes
            bak_sentinel = b'ORIGINAL_BAK_SENTINEL'
            bak_f.write_bytes(bak_sentinel)
            rc, rep = inj.run_auto_sd(
                expected_resident_id=self.resident.identity,
                drives=[card_f],
                verify_card_parse=card.parse,
                assume_yes=True,
            )
            self.assertEqual(rc, inj.EXIT_ALREADY_INJECTED)
            self.assertIsNone(rep)
            self.assertEqual(p_f.read_bytes(), injected_blob)
            self.assertEqual(bak_f.read_bytes(), bak_sentinel)

            # (f) Multi-card selection + sibling FAT32 WL.PAT sync backup & atomic update
            card_g = make_drive('sd_g', 'G', inj.DRIVE_REMOVABLE, 'CARD_ONE', patch_bytes=base_blob)
            card_h = make_drive(
                'sd_h', 'H', inj.DRIVE_REMOVABLE, 'CARD_TWO',
                patch_bytes=base_blob, pat_bytes=base_blob,
            )
            answers = iter(['9', '2', 'y'])  # invalid choice first, then pick #2 (H:), confirm y
            rc, rep = inj.run_auto_sd(
                expected_resident_id=self.resident.identity,
                drives=[fixed_d, card_g, card_h],
                verify_card_parse=card.parse,
                input_fn=lambda _p: next(answers),
            )
            self.assertEqual(rc, inj.EXIT_OK)
            # Card #1 (G:) must remain completely untouched
            self.assertEqual((card_g['root'] / 'Z30' / 'WL.PATCH').read_bytes(), base_blob)
            self.assertFalse((card_g['root'] / 'Z30' / 'WL.PATCH.bak').exists())
            # Card #2 (H:) must have both WL.PATCH and sibling WL.PAT backed up & updated identically
            z30_h = card_h['root'] / 'Z30'
            self.assertEqual((z30_h / 'WL.PATCH').read_bytes(), injected_blob)
            self.assertEqual((z30_h / 'WL.PAT').read_bytes(), injected_blob)
            self.assertEqual((z30_h / 'WL.PATCH.bak').read_bytes(), base_blob)
            self.assertEqual((z30_h / 'WL.PAT.bak').read_bytes(), base_blob)
            self.assertEqual(
                sorted(x.name for x in z30_h.iterdir()),
                ['WL.PAT', 'WL.PAT.bak', 'WL.PATCH', 'WL.PATCH.bak'],
            )
            # Verify --yes and --in-place on card_g (and dry-run / cancel before yes)
            p_g = card_g['root'] / 'Z30' / 'WL.PATCH'
            rc, _ = inj.safe_inject_in_place(
                p_g, expected_resident_id=self.resident.identity,
                verify_card_parse=card.parse, dry_run=True,
            )
            self.assertEqual(rc, inj.EXIT_OK)
            self.assertEqual(p_g.read_bytes(), base_blob)
            rc, _ = inj.safe_inject_in_place(
                p_g, expected_resident_id=self.resident.identity,
                verify_card_parse=card.parse, input_fn=lambda _p: 'n',
            )
            self.assertEqual(rc, inj.EXIT_CANCELLED)
            self.assertEqual(p_g.read_bytes(), base_blob)
            with mock_patch.object(inj, 'list_windows_drives', return_value=[fixed_d, sys_c, card_g]):
                rc = inj.main([
                    '--auto-sd', '--yes',
                    '--verify-repo', str(DEFAULT_REPO),
                ])
            self.assertEqual(rc, inj.EXIT_OK)
            self.assertEqual(p_g.read_bytes(), injected_blob)
            self.assertEqual((p_g.parent / 'WL.PATCH.bak').read_bytes(), base_blob)

            # Confirm fixed drive D: and fake C: were never touched
            self.assertEqual((fixed_d['root'] / 'Z30' / 'WL.PATCH').read_bytes(), base_blob)
            self.assertFalse((fixed_d['root'] / 'Z30' / 'WL.PATCH.bak').exists())
            self.assertEqual((sys_c['root'] / 'Z30' / 'WL.PATCH').read_bytes(), base_blob)
            self.assertFalse((sys_c['root'] / 'Z30' / 'WL.PATCH.bak').exists())

            print('\n[test_10] auto-sd / confirm / .bak / multi-card / WL.PAT / dry-run / --yes ALL OK')

    def test_11_asset_list_and_whitelisted_atomic_write_unicorn(self):
        import binascii

        def make_yf4_header(name: str, version: int, mp_flags: int, size: int) -> bytes:
            buf = bytearray(size)
            struct.pack_into('<II', buf, 0, lvp_ptp.YF4_MAGIC, version)
            enc = name.encode('ascii')[:31]
            buf[48:48 + len(enc)] = enc
            struct.pack_into('<II', buf, 0x60, 0x3130504D, mp_flags)  # 'MP01'
            return bytes(buf)

        def make_wav(samples: int = 800) -> bytes:
            data = b'\x01\x00' * samples
            return struct.pack(
                '<4sI4s4sIHHIIHH4sI',
                b'RIFF', 36 + len(data), b'WAVE', b'fmt ', 16, 1, 1,
                8000, 16000, 2, 16, b'data', len(data),
            ) + data

        def parse_asset_list(raw: bytes, expected_kind: int, expected_count: int) -> list[tuple[int, int, int, str]]:
            self.assertEqual(len(raw), 8 + expected_count * 44)
            kind, count = struct.unpack_from('<II', raw, 0)
            self.assertEqual((kind, count), (expected_kind, expected_count))
            rows = []
            for i in range(count):
                off = 8 + i * 44
                slot, present, size = struct.unpack_from('<III', raw, off)
                name = raw[off + 12:off + 44].split(b'\0', 1)[0].decode('ascii')
                rows.append((slot, present, size, name))
            return rows

        lut_old = make_yf4_header('Old Fuji CN', 5, 0x9, 1024)
        lut_legacy = make_yf4_header('LegacySlot5', 5, 0x9, 2048)
        np3_b01 = make_yf4_header('Cinematic Night-Red', 1, 0xD, 1024)
        np3_leg_b = make_yf4_header('OldB3', 1, 0xD, 1024)
        np3_leg_c = make_yf4_header('OldC7', 1, 0xD, 1024)
        wav0 = make_wav(400)
        wav4 = make_wav(600)

        cam = self._boot_standalone({
            'A:\\Z30\\LUT\\LUT02.YF4': lut_old,
            'A:\\Z30\\LUT\\LUT5.YF4': lut_legacy,
            'A:\\Z30\\NP3\\B01.YF4': np3_b01,
            'A:\\Z30\\NP3\\B3.YF4': np3_leg_b,
            'A:\\Z30\\NP3\\C7.YF4': np3_leg_c,
            'A:\\SHUTTER.WAV': wav0,
            'A:\\SHUTTER\\4.WAV': wav4,
        })
        cam.uc.mem_write(DATA_BUF, b'\x00' * 1024)

        # 1. Unknown opcode still chains cleanly; 0x9FA3..0x9FA7 all resolve
        for op in (0x9FA3, 0x9FA4, 0x9FA5, 0x9FA6, 0x9FA7):
            self.assertNotEqual(cam.lookup(op), 0)
        self.assertEqual(cam.lookup(0x9FFA), 0)

        # 2. AssetList bad kind rejected with zero opens
        cam.reset_counters()
        resp, _ = cam.ptp_exec(lvp_ptp.OP_ASSET_LIST, [0])
        self.assertEqual(resp, lvp_ptp.INVALID_PARAMETER)
        resp, _ = cam.ptp_exec(lvp_ptp.OP_ASSET_LIST, [4])
        self.assertEqual(resp, lvp_ptp.INVALID_PARAMETER)
        self.assertEqual(cam.fs_open_calls, [])

        # 3. AssetList(LUT=1), AssetList(NP3=2), AssetList(SHUTTER=3) + paired close
        resp, raw_lut = cam.ptp_exec(lvp_ptp.OP_ASSET_LIST, [1])
        self.assertEqual(resp, lvp_ptp.OK)
        rows_lut = parse_asset_list(raw_lut, 1, 16)
        self.assertEqual(rows_lut[0], (1, 0, 0, ''))
        self.assertEqual(rows_lut[1], (2, 1, len(lut_old), 'Old Fuji CN'))
        self.assertEqual(rows_lut[4], (5, 1, len(lut_legacy), 'LegacySlot5'))
        self.assertEqual(cam.open_fds, {})

        resp, raw_np3 = cam.ptp_exec(lvp_ptp.OP_ASSET_LIST, [2])
        self.assertEqual(resp, lvp_ptp.OK)
        rows_np3 = parse_asset_list(raw_np3, 2, 16)
        self.assertEqual(rows_np3[0], (1, 1, 1024, 'Cinematic Night-Red'))
        self.assertEqual(rows_np3[2], (3, 1, 1024, 'OldB3'))
        self.assertEqual(rows_np3[6], (7, 1, 1024, 'OldC7'))
        self.assertEqual(cam.open_fds, {})

        resp, raw_snd = cam.ptp_exec(lvp_ptp.OP_ASSET_LIST, [3])
        self.assertEqual(resp, lvp_ptp.OK)
        rows_snd = parse_asset_list(raw_snd, 3, 5)
        self.assertEqual(rows_snd[0], (0, 1, len(wav0), ''))
        self.assertEqual(rows_snd[1], (1, 0, 0, ''))
        self.assertEqual(rows_snd[4], (4, 1, len(wav4), ''))
        self.assertEqual(cam.open_fds, {})

        # 4. Multi-chunk atomic write to LUT slot 2 (overwrite existing)
        new_lut = make_yf4_header('Kodak Gold 200', 5, 0x9, 300 * 1024)
        lut_crc = binascii.crc32(new_lut) & 0xFFFFFFFF
        cam.reset_counters()
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [1, 2, len(new_lut), lut_crc])[0], lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [0], new_lut[:256 * 1024]), lvp_ptp.OK)
        # Out-of-order offset rejected without corrupting state
        self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [0], b'BAD'), lvp_ptp.INVALID_PARAMETER)
        # Oversized chunk rejected
        self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [256 * 1024], b'X' * (60 * 1024)), lvp_ptp.INVALID_PARAMETER)
        self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [256 * 1024], new_lut[256 * 1024:]), lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_COMMIT, [])[0], lvp_ptp.OK)
        self.assertEqual(cam.sd_files['A:\\Z30\\LUT\\LUT02.YF4'], new_lut)
        self.assertNotIn('A:\\Z30\\LUT\\WL-LUT.TMP', cam.sd_files)
        self.assertTrue(len(cam.cache_clean_calls) >= 2)
        self.assertEqual(cam.loader_open_objs, {})

        # Verify AssetList reflects new LUT name immediately
        resp, raw_lut2 = cam.ptp_exec(lvp_ptp.OP_ASSET_LIST, [1])
        self.assertEqual(parse_asset_list(raw_lut2, 1, 16)[1], (2, 1, len(new_lut), 'Kodak Gold 200'))

        # 5. Write NP3 to EMPTY slot 16 (delete returns not-found, rename still succeeds)
        new_np3 = make_yf4_header('Cafe Cat', 1, 0xD, 1024)
        np3_crc = binascii.crc32(new_np3) & 0xFFFFFFFF
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [2, 16, len(new_np3), np3_crc])[0], lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [0], new_np3), lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_COMMIT, [])[0], lvp_ptp.OK)
        self.assertEqual(cam.sd_files['A:\\Z30\\NP3\\B16.YF4'], new_np3)
        resp, raw_np3_2 = cam.ptp_exec(lvp_ptp.OP_ASSET_LIST, [2])
        self.assertEqual(parse_asset_list(raw_np3_2, 2, 16)[15], (16, 1, 1024, 'Cafe Cat'))

        # 6. Write SHUTTER slot 0 (root) and slot 3 (subdir)
        new_wav = make_wav(1000)
        wav_crc = binascii.crc32(new_wav) & 0xFFFFFFFF
        for slot, target in ((0, 'A:\\SHUTTER.WAV'), (3, 'A:\\SHUTTER\\3.WAV')):
            self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [3, slot, len(new_wav), wav_crc])[0], lvp_ptp.OK)
            self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [0], new_wav), lvp_ptp.OK)
            self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_COMMIT, [])[0], lvp_ptp.OK)
            self.assertEqual(cam.sd_files[target], new_wav)
        self.assertNotIn('A:\\WL-SND.TMP', cam.sd_files)
        self.assertNotIn('A:\\SHUTTER\\WL-SND.TMP', cam.sd_files)

        # 7. Whitelist / parameter bounds enforcement
        bad_begins = [
            (0, 1, 1024, 0),
            (4, 1, 1024, 0),
            (1, 0, 1024, 0),
            (1, 17, 1024, 0),
            (2, 0, 1024, 0),
            (2, 17, 1024, 0),
            (3, 5, 1000, 0),
            (1, 1, 0, 0),
            (1, 1, lvp_ptp.ASSET_LUT_MAX + 1, 0),
            (2, 1, lvp_ptp.ASSET_NP3_MAX + 1, 0),
            (3, 0, 45, 0),
            (3, 0, lvp_ptp.ASSET_WAV_MAX + 1, 0),
        ]
        for args in bad_begins:
            self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, list(args))[0], lvp_ptp.INVALID_PARAMETER, args)

        # 8. CRC-32 mismatch aborts cleanly and preserves original file
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [2, 1, 1024, np3_crc ^ 1])[0], lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [0], new_np3), lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_COMMIT, [])[0], lvp_ptp.GENERAL_ERROR)
        self.assertEqual(cam.sd_files['A:\\Z30\\NP3\\B01.YF4'], np3_b01)
        self.assertNotIn('A:\\Z30\\NP3\\WL-NP3.TMP', cam.sd_files)

        # 9. FD_WRITE failure and short write close+delete tmp and preserve dst
        cam.fd_write_fail_status = 9
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [2, 1, 1024, np3_crc])[0], lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [0], new_np3), lvp_ptp.GENERAL_ERROR)
        self.assertEqual(cam.loader_open_objs, {})
        self.assertNotIn('A:\\Z30\\NP3\\WL-NP3.TMP', cam.sd_files)
        cam.fd_write_fail_status = 0

        cam.fd_write_short_cap = 512
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [2, 1, 1024, np3_crc])[0], lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [0], new_np3), lvp_ptp.GENERAL_ERROR)
        self.assertEqual(cam.loader_open_objs, {})
        self.assertNotIn('A:\\Z30\\NP3\\WL-NP3.TMP', cam.sd_files)
        cam.fd_write_short_cap = None

        # 10. AbortWrite + missing dir open failure + rename failure
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [2, 1, 1024, np3_crc])[0], lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_ABORT, [])[0], lvp_ptp.OK)
        self.assertEqual(cam.loader_open_objs, {})
        self.assertNotIn('A:\\Z30\\NP3\\WL-NP3.TMP', cam.sd_files)

        cam.obj_open_fail_paths.add('A:\\Z30\\NP3\\WL-NP3.TMP')
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [2, 1, 1024, np3_crc])[0], lvp_ptp.GENERAL_ERROR)
        cam.obj_open_fail_paths.clear()

        cam.file_rename_fail = True
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [2, 1, 1024, np3_crc])[0], lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [0], new_np3), lvp_ptp.OK)
        self.assertEqual(cam.ptp_exec(lvp_ptp.OP_ASSET_COMMIT, [])[0], lvp_ptp.GENERAL_ERROR)
        cam.file_rename_fail = False
        self.assertEqual(cam.loader_open_objs, {})
        self.assertEqual(cam.open_fds, {})

        print('\n[test_11] 0x9FA3..0x9FA7 AssetList + atomic write + all error paths OK')

    def test_12_pick_file_and_interactive_mode(self):
        import tempfile
        from unittest.mock import patch as mock_patch
        import inject_wl_patch as inj
        from z30_extensions import card

        base_patch, _ = card.build_card(self.stock, 'full', self.resident, menu_tab=True, ready_banner=True)
        base_blob = card.pack(base_patch)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_patch = root / 'downloads' / 'WL.PATCH'
            src_patch.parent.mkdir(parents=True)
            src_patch.write_bytes(base_blob)
            out_dir = root / 'proj_output'

            # 1. Picker cancelled -> EXIT_CANCELLED, zero writes
            rc, _ = inj.run_pick_file(
                out_dir=out_dir,
                expected_resident_id=self.resident.identity,
                verify_card_parse=card.parse,
                picker_fn=lambda: None,
            )
            self.assertEqual(rc, inj.EXIT_CANCELLED)
            self.assertFalse(out_dir.exists())

            # 2. Picker selects valid WL.PATCH -> packs to out_dir/Z30/WL.PATCH, source untouched
            rc, rep = inj.run_pick_file(
                out_dir=out_dir,
                expected_resident_id=self.resident.identity,
                verify_card_parse=card.parse,
                picker_fn=lambda: src_patch,
            )
            self.assertEqual(rc, inj.EXIT_OK)
            self.assertIsNotNone(rep)
            out_patch = out_dir / 'Z30' / 'WL.PATCH'
            self.assertTrue(out_patch.is_file())
            self.assertTrue((out_dir / 'inject-report.json').is_file())
            self.assertTrue((out_dir / 'SHA256SUMS.txt').is_file())
            self.assertEqual(src_patch.read_bytes(), base_blob)
            packed = out_patch.read_bytes()
            self.assertIn(lvp_ptp.MARKER_ASCII, packed)
            self.assertIn(lvp_ptp.ASSET_MARKER_ASCII, packed)
            card.parse(packed)

            # 3. Picking already-injected output -> EXIT_ALREADY_INJECTED
            rc, _ = inj.run_pick_file(
                out_dir=out_dir,
                expected_resident_id=self.resident.identity,
                verify_card_parse=card.parse,
                picker_fn=lambda: out_patch,
            )
            self.assertEqual(rc, inj.EXIT_ALREADY_INJECTED)

            # 4. Existing output: confirm 'n' preserves old output; confirm 'y' backs up .bak and replaces
            sentinel = b'OLD-OUTPUT-SENTINEL'
            out_patch.write_bytes(sentinel)
            rc, _ = inj.run_pick_file(
                out_dir=out_dir,
                expected_resident_id=self.resident.identity,
                verify_card_parse=card.parse,
                picker_fn=lambda: src_patch,
                input_fn=lambda _p: 'n',
            )
            self.assertEqual(rc, inj.EXIT_CANCELLED)
            self.assertEqual(out_patch.read_bytes(), sentinel)
            self.assertFalse((out_patch.with_name('WL.PATCH.bak')).exists())

            rc, _ = inj.run_pick_file(
                out_dir=out_dir,
                expected_resident_id=self.resident.identity,
                verify_card_parse=card.parse,
                picker_fn=lambda: src_patch,
                input_fn=lambda _p: 'y',
            )
            self.assertEqual(rc, inj.EXIT_OK)
            self.assertEqual(out_patch.with_name('WL.PATCH.bak').read_bytes(), sentinel)
            self.assertEqual(out_patch.read_bytes(), packed)

            # 5. Interactive menu: Q cancels, 2 picks file, 1 auto-detects SD
            rc, _ = inj.run_interactive_mode(
                out_dir=out_dir,
                expected_resident_id=self.resident.identity,
                input_fn=lambda _p: 'q',
            )
            self.assertEqual(rc, inj.EXIT_CANCELLED)

            out_dir2 = root / 'proj_output_2'
            answers = iter(['2'])
            rc, _ = inj.run_interactive_mode(
                out_dir=out_dir2,
                expected_resident_id=self.resident.identity,
                verify_card_parse=card.parse,
                picker_fn=lambda: src_patch,
                input_fn=lambda _p: next(answers),
            )
            self.assertEqual(rc, inj.EXIT_OK)
            self.assertEqual((out_dir2 / 'Z30' / 'WL.PATCH').read_bytes(), packed)

            card_f_root = root / 'card_f'
            (card_f_root / 'Z30').mkdir(parents=True)
            (card_f_root / 'Z30' / 'WL.PATCH').write_bytes(base_blob)
            card_f = dict(letter='F', root=card_f_root, drive_type=inj.DRIVE_REMOVABLE, label='CAM_SD')
            with mock_patch.object(inj, 'list_windows_drives', return_value=[card_f]):
                answers = iter(['1', 'y'])
                rc, _ = inj.run_interactive_mode(
                    expected_resident_id=self.resident.identity,
                    verify_card_parse=card.parse,
                    input_fn=lambda _p: next(answers),
                )
            self.assertEqual(rc, inj.EXIT_OK)
            self.assertEqual((card_f_root / 'Z30' / 'WL.PATCH').read_bytes(), packed)
            self.assertEqual((card_f_root / 'Z30' / 'WL.PATCH.bak').read_bytes(), base_blob)

            # 6. GUI failure falls back to console path input cleanly
            def boom():
                raise RuntimeError('headless')

            out_dir3 = root / 'proj_output_3'
            rc, _ = inj.run_pick_file(
                out_dir=out_dir3,
                expected_resident_id=self.resident.identity,
                verify_card_parse=card.parse,
                picker_fn=boom,
                input_fn=lambda _p: f'"{src_patch}"',
            )
            self.assertEqual(rc, inj.EXIT_OK)
            self.assertEqual((out_dir3 / 'Z30' / 'WL.PATCH').read_bytes(), packed)

        print('\n[test_12] --pick / --interactive / .bak overwrite / GUI fallback ALL OK')

    def test_13_crc32_slicing4_and_aligned_caps(self):
        import zlib
        from unicorn import UC_HOOK_CODE

        cam, info = self._make_standalone_cam_at_base(card.LINK_BASE)
        init_addr = int(info['functions']['init'], 16)
        self.assertEqual(cam.call_thumb(init_addr, r0=self.loader_info_addr, r1=card.LINK_BASE, r2=len(self.standalone_plans[0].tail)), 1)
        crc_addr = int(info['functions']['crc_update'], 16)
        buf_base = DATA_BUF
        pattern = bytes((i * 131 + (i >> 3) * 17 + 29) & 0xFF for i in range(70000))
        cam.uc.mem_write(buf_base, pattern)

        for align in (0, 1, 2, 3):
            for length in (0, 1, 2, 3, 4, 5, 7, 15, 31, 32, 33, 63, 64, 65, 513, 65537):
                init_crc = 0xFFFFFFFF
                got = cam.call_thumb(crc_addr, r0=init_crc, r1=buf_base + align, r2=length)
                expected = zlib.crc32(pattern[align:align + length], init_crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF
                self.assertEqual(got, expected, f'align={align} len={length}')

        # Measure dynamic instruction count for 64 KiB slicing-by-4 + ldmia32.
        insn_count = [0]
        h = cam.uc.hook_add(UC_HOOK_CODE, lambda _uc, _a, _s, _u: insn_count.__setitem__(0, insn_count[0] + 1))
        try:
            got64 = cam.call_thumb(crc_addr, r0=0xFFFFFFFF, r1=buf_base, r2=65536)
        finally:
            cam.uc.hook_del(h)
        self.assertEqual(got64, zlib.crc32(pattern[:65536]) ^ 0xFFFFFFFF)
        print(f'\n[test_13] 64 KiB CRC slicing-by-4+ldm32: {insn_count[0]} insns ({insn_count[0]/65536:.2f} insns/byte)')

        # Small DATA_CAPACITY (< 512 KiB) stays unchanged; stock 0x1FFFF8 aligns to 0x180000.
        cam_small = self._boot_standalone(data_cap=4096)
        resp, raw_small = cam_small.ptp_exec(lvp_ptp.OP_LVP_CAPS, [])
        self.assertEqual(resp, lvp_ptp.OK)
        self.assertEqual(struct.unpack('<4I', raw_small)[3], 4096)

        # 0x9FA8 AssetWriteStats still works with slicing-by-4 CRC + aligned caps.
        clock = [2000]
        cam.uc.mem_write(lvp_ptp.MS_CLOCK, struct.pack('<I', clock[0]))
        payload = b'ZYF4' + pattern[:2048]
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        rc, _ = cam.ptp_exec(lvp_ptp.OP_ASSET_BEGIN, [lvp_ptp.ASSET_LUT, 1, len(payload), crc])
        self.assertEqual(rc, lvp_ptp.OK)
        rc = cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [0], payload[:1024])
        self.assertEqual(rc, lvp_ptp.OK)
        rc = cam.ptp_exec_out(lvp_ptp.OP_ASSET_CHUNK, [1024], payload[1024:])
        self.assertEqual(rc, lvp_ptp.OK)
        rc, _ = cam.ptp_exec(lvp_ptp.OP_ASSET_COMMIT, [])
        self.assertEqual(rc, lvp_ptp.OK)
        rc, stats = cam.ptp_exec(lvp_ptp.OP_ASSET_STATS, [])
        self.assertEqual(rc, lvp_ptp.OK)
        magic, chunks, nbytes, *_ = struct.unpack('<7I', stats)
        self.assertEqual((magic, chunks, nbytes), (lvp_ptp.ASSET_STATS_MAGIC, 2, len(payload)))
        print('[test_13] slicing-by-4 ldmia32 CRC + aligned 0x180000 caps + 0x9FA8 OK')

    def test_14_delete_lvp_whitelist_and_legacy_upgrade(self):
        files = {
            'A:\\DCIM\\100NZ_30\\DSC_1518.JPG': b'DSC_KEEP',
            'A:\\DCIM\\100NZ_30\\LVP_1518.JPG': b'LVP_DEL_1518',
            'A:\\DCIM\\100NZ_30\\LVP_1519.JPG': b'LVP_KEEP_1519',
            'A:\\DCIM\\112NZ_30\\LVP_0042.JPG': b'LVP_DEL_0042',
        }
        cam = self._boot_standalone(files)
        f0, f1 = folder_words(b'100NZ_30')

        # 1. Invalid parameter / whitelist rejections must cause zero FS_OPEN and zero FILE_DELETE.
        cam.fs_open_calls.clear()
        cam.file_delete_calls.clear()
        bad_cases = [
            [],
            [f0, f1],
            [*folder_words(b'..\\..\\Z3'), 1518],
            [*folder_words(b'100nz_30'), 1518],
            [*folder_words(b'ABCDE_30'), 1518],
            [*folder_words(b'100NZ_30'), 10000],
            [*folder_words(b'100NZ_30'), 0xFFFFFFFF],
            [*folder_words(b'100/Z_30'), 1518],
            [*folder_words(b'100NZ_3\x00'), 1518],
        ]
        for params in bad_cases:
            rc, _ = cam.ptp_exec(lvp_ptp.OP_LVP_DELETE, params)
            self.assertEqual(rc, lvp_ptp.INVALID_PARAMETER, f'params={params}')
        self.assertEqual(cam.fs_open_calls, [])
        self.assertEqual(cam.file_delete_calls, [])

        # 2. Missing file -> 0x2009 INVALID_OBJECT_HANDLE, zero FILE_DELETE, no leaked fd.
        rc, _ = cam.ptp_exec(lvp_ptp.OP_LVP_DELETE, [f0, f1, 1520])
        self.assertEqual(rc, lvp_ptp.INVALID_OBJECT_HANDLE)
        self.assertEqual(cam.file_delete_calls, [])
        self.assertEqual(cam.open_fds, {})

        # 3. FILE_DELETE explicit failure -> 0x2002, file preserved, no leaked fd.
        cam.file_delete_fail = True
        rc, _ = cam.ptp_exec(lvp_ptp.OP_LVP_DELETE, [f0, f1, 1518])
        self.assertEqual(rc, lvp_ptp.GENERAL_ERROR)
        self.assertIn('A:\\DCIM\\100NZ_30\\LVP_1518.JPG', cam.sd_files)
        self.assertEqual(cam.open_fds, {})
        cam.file_delete_fail = False

        # 4. FILE_DELETE silently returns FS_SUCCESS without deleting -> post-delete FS_OPEN catches it.
        cam.file_delete_silent_keep = True
        rc, _ = cam.ptp_exec(lvp_ptp.OP_LVP_DELETE, [f0, f1, 1518])
        self.assertEqual(rc, lvp_ptp.GENERAL_ERROR)
        self.assertIn('A:\\DCIM\\100NZ_30\\LVP_1518.JPG', cam.sd_files)
        self.assertEqual(cam.open_fds, {})
        cam.file_delete_silent_keep = False

        # 5. Valid deletion removes only LVP_1518.JPG; DSC_1518.JPG and LVP_1519.JPG untouched.
        rc, _ = cam.ptp_exec(lvp_ptp.OP_LVP_DELETE, [f0, f1, 1518])
        self.assertEqual(rc, lvp_ptp.OK)
        self.assertNotIn('A:\\DCIM\\100NZ_30\\LVP_1518.JPG', cam.sd_files)
        self.assertIn('A:\\DCIM\\100NZ_30\\DSC_1518.JPG', cam.sd_files)
        self.assertIn('A:\\DCIM\\100NZ_30\\LVP_1519.JPG', cam.sd_files)
        self.assertEqual(cam.open_fds, {})
        # Probe confirms 1518 is gone while 1519 remains.
        rc, probe = cam.ptp_exec(lvp_ptp.OP_LVP_PROBE, [f0, f1, 1518, 2])
        self.assertEqual(rc, lvp_ptp.OK)
        self.assertEqual(struct.unpack('<3I', probe), (1, 1519, len(b'LVP_KEEP_1519')))
        # Deleting again returns 0x2009.
        rc, _ = cam.ptp_exec(lvp_ptp.OP_LVP_DELETE, [f0, f1, 1518])
        self.assertEqual(rc, lvp_ptp.INVALID_OBJECT_HANDLE)

        # 6. Firmware returning 0 from FILE_DELETE still passes post-delete FS_OPEN confirmation.
        cam.file_delete_return_zero = True
        g0, g1 = folder_words(b'112NZ_30')
        rc, _ = cam.ptp_exec(lvp_ptp.OP_LVP_DELETE, [g0, g1, 42])
        self.assertEqual(rc, lvp_ptp.OK)
        self.assertNotIn('A:\\DCIM\\112NZ_30\\LVP_0042.JPG', cam.sd_files)
        self.assertEqual(cam.open_fds, {})

        # 7. Upgrading a legacy NFLOWLVP1-only WL.PATCH adds NFLOWLVPDEL1 cleanly & rejects re-injection.
        import inject_wl_patch as inj
        from z30_extensions import card
        legacy_path = PROJECT_DIR / 'output' / 'Z30' / 'WL.PATCH'
        if legacy_path.is_file():
            legacy_blob = legacy_path.read_bytes()
            legacy_parsed = card.parse(legacy_blob)
            if lvp_ptp.MARKER_ASCII in legacy_parsed.tail and lvp_ptp.DELETE_MARKER_ASCII not in legacy_parsed.tail:
                upgraded, report = inj.inject_bytes(
                    legacy_blob,
                    expected_resident_id=legacy_parsed.resident_id,
                    verify_card_parse=card.parse,
                )
                self.assertTrue(report['upgraded_from_legacy'])
                self.assertTrue(report['card_parse_verified'])
                self.assertIn(lvp_ptp.DELETE_MARKER_ASCII, upgraded)
                with self.assertRaises(inj.AlreadyInjectedError):
                    inj.inject_bytes(upgraded, expected_resident_id=legacy_parsed.resident_id)
        print('[test_14] 0x9FA9 DeleteLvp whitelist/errors/verify/legacy-upgrade OK')


if __name__ == '__main__':
    unittest.main(verbosity=2)
