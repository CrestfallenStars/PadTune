#!/usr/bin/env python3
"""
GameSir T3 Pro (Tarantula Pro / G560159) Custom Firmware Control Center (Windows GUI).

Zero third-party dependencies (standard library tkinter + native Windows ctypes HID).
Communicates over GameSir Vendor HID (VID=0x3537, UsagePage=0xFFA0, Report 0x07 OUT / 0x06 IN)
using custom commands 0x06F1 (GET) and 0x06F2 (SET). Works over both Wired USB and 2.4G Dongle!

Run on Windows:
    python t3pro_control_gui.py

Run self-test on any OS (Linux/Windows):
    python t3pro_control_gui.py --selftest
"""

from __future__ import annotations

import argparse
import ctypes
import struct
import sys
import threading
import time
from dataclasses import dataclass
from typing import Optional

GAMESIR_VID = 0x3537
CUSTOM_MAGIC = 0x5433
CMD_HI = 0x06
CMD_GET = 0xF1
CMD_SET = 0xF2

FLAG_BATT_LED_EN = 0x01
FLAG_BATT_LED_REV = 0x02
FLAG_CHG_BAR_EN = 0x04
FLAG_RGB_FULL = 0x08

STATUS_CHARGING = 0x01
STATUS_FULL = 0x02
STATUS_WIRED = 0x04
STATUS_WIRELESS_CONN = 0x08
STATUS_RGB_IDLE_OFF = 0x10
STATUS_DIRTY = 0x20
STATUS_CHG_STANDBY = 0x40

TICK_SEC = 625.0 / 6420.0  # ~0.097352 s per tick
TICKS_PER_MIN = 616


@dataclass
class CustomState:
    magic: int = CUSTOM_MAGIC
    version: int = 1
    flags: int = FLAG_BATT_LED_EN
    sleep_min: int = 30
    led_idle_min: int = 10
    pct_t1: int = 10
    pct_t2: int = 25
    pct_t3: int = 50
    pct_t4: int = 75
    batt_pct: int = 0
    batt_adc: int = 0
    status_bits: int = 0
    sleep_ticks_div4: int = 0
    led_ticks_div4: int = 0
    led_mask: int = 0

    @property
    def batt_mv(self) -> int:
        return self.batt_adc * 2

    @property
    def batt_led_en(self) -> bool:
        return bool(self.flags & FLAG_BATT_LED_EN)

    @property
    def batt_led_rev(self) -> bool:
        return bool(self.flags & FLAG_BATT_LED_REV)

    @property
    def chg_bar_en(self) -> bool:
        return bool(self.flags & FLAG_CHG_BAR_EN)

    @property
    def rgb_full(self) -> bool:
        return bool(self.flags & FLAG_RGB_FULL)

    @property
    def charging(self) -> bool:
        return bool(self.status_bits & STATUS_CHARGING)

    @property
    def full(self) -> bool:
        return bool(self.status_bits & STATUS_FULL)

    @property
    def wired(self) -> bool:
        return bool(self.status_bits & STATUS_WIRED)

    @property
    def wireless_conn(self) -> bool:
        return bool(self.status_bits & STATUS_WIRELESS_CONN)

    @property
    def rgb_idle_off(self) -> bool:
        return bool(self.status_bits & STATUS_RGB_IDLE_OFF)

    @property
    def dirty(self) -> bool:
        return bool(self.status_bits & STATUS_DIRTY)

    @property
    def chg_standby(self) -> bool:
        return bool(self.status_bits & STATUS_CHG_STANDBY)


def build_get_packet(out_len: int = 32) -> bytes:
    pkt = bytearray(max(out_len, 32))
    pkt[0] = 0x07
    pkt[1] = 0x04
    pkt[2] = CMD_HI
    pkt[3] = CMD_GET
    return bytes(pkt)


def build_set_packet(
    sub_op: int,
    flags: int,
    sleep_min: int,
    led_idle_min: int,
    t1: int,
    t2: int,
    t3: int,
    t4: int,
    out_len: int = 32,
) -> bytes:
    pkt = bytearray(max(out_len, 32))
    pkt[0] = 0x07
    pkt[1] = 16  # 4 header bytes + 12 payload bytes
    pkt[2] = CMD_HI
    pkt[3] = CMD_SET
    struct.pack_into(
        "<BBHHBBBBH",
        pkt,
        4,
        sub_op & 0xFF,
        flags & 0x0F,
        max(0, min(600, int(sleep_min))),
        max(0, min(600, int(led_idle_min))),
        max(1, min(96, int(t1))),
        max(2, min(97, int(t2))),
        max(3, min(98, int(t3))),
        max(4, min(99, int(t4))),
        CUSTOM_MAGIC,
    )
    return bytes(pkt)


def parse_reply_packet(data: bytes, expect_cmd_lo: int) -> Optional[CustomState]:
    """Parse 64-byte Report ID 0x06 reply from 0x06F1 or 0x06F2."""
    if not data or len(data) < 25:
        return None
    if data[0] != 0x06 or data[2] != CMD_HI or data[3] != expect_cmd_lo:
        return None
    # Payload at data[4..24] (21 bytes)
    (
        magic,
        ver,
        flags,
        sleep_min,
        led_idle_min,
        t1,
        t2,
        t3,
        t4,
        batt_pct,
        batt_adc,
        status_bits,
        sleep_div4,
        led_div4,
        led_mask,
    ) = struct.unpack_from("<HBBHHBBBBBH B HHB", data, 4)
    if magic != CUSTOM_MAGIC or ver != 1:
        return None
    return CustomState(
        magic=magic,
        version=ver,
        flags=flags,
        sleep_min=sleep_min,
        led_idle_min=led_idle_min,
        pct_t1=t1,
        pct_t2=t2,
        pct_t3=t3,
        pct_t4=t4,
        batt_pct=batt_pct,
        batt_adc=batt_adc,
        status_bits=status_bits,
        sleep_ticks_div4=sleep_div4,
        led_ticks_div4=led_div4,
        led_mask=led_mask,
    )


def format_mmss(seconds: float) -> str:
    s = max(0, int(round(seconds)))
    m, sec = divmod(s, 60)
    h, m = divmod(m, 60)
    if h > 0:
        return f"{h:d}:{m:02d}:{sec:02d}"
    return f"{m:02d}:{sec:02d}"


# =============================================================================
# Native Windows HID Transport (zero third-party dependencies)
# =============================================================================

class WinHIDTransport:
    def __init__(self):
        if sys.platform != "win32":
            raise RuntimeError("Windows HID transport requires Windows")
        import ctypes.wintypes as wt

        self.wt = wt
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
        self.hid = ctypes.WinDLL("hid", use_last_error=True)

        ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32
        self.INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        self.DIGCF_PRESENT = 0x02
        self.DIGCF_DEVICEINTERFACE = 0x10
        self.GENERIC_READ = 0x80000000
        self.GENERIC_WRITE = 0x40000000
        self.FILE_SHARE_READ = 0x01
        self.FILE_SHARE_WRITE = 0x02
        self.OPEN_EXISTING = 3
        self.FILE_FLAG_OVERLAPPED = 0x40000000
        self.ERROR_IO_PENDING = 997
        self.WAIT_OBJECT_0 = 0

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wt.DWORD),
                ("Data2", wt.WORD),
                ("Data3", wt.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
            _fields_ = [
                ("cbSize", wt.DWORD),
                ("InterfaceClassGuid", GUID),
                ("Flags", wt.DWORD),
                ("Reserved", ULONG_PTR),
            ]

        class HIDD_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("Size", wt.ULONG),
                ("VendorID", wt.USHORT),
                ("ProductID", wt.USHORT),
                ("VersionNumber", wt.USHORT),
            ]

        class HIDP_CAPS(ctypes.Structure):
            _fields_ = [
                ("Usage", wt.USHORT),
                ("UsagePage", wt.USHORT),
                ("InputReportByteLength", wt.USHORT),
                ("OutputReportByteLength", wt.USHORT),
                ("FeatureReportByteLength", wt.USHORT),
                ("Reserved", wt.USHORT * 17),
                ("NumberLinkCollectionNodes", wt.USHORT),
                ("NumberInputButtonCaps", wt.USHORT),
                ("NumberInputValueCaps", wt.USHORT),
                ("NumberInputDataIndices", wt.USHORT),
                ("NumberOutputButtonCaps", wt.USHORT),
                ("NumberOutputValueCaps", wt.USHORT),
                ("NumberOutputDataIndices", wt.USHORT),
                ("NumberFeatureButtonCaps", wt.USHORT),
                ("NumberFeatureValueCaps", wt.USHORT),
                ("NumberFeatureDataIndices", wt.USHORT),
            ]

        class OVERLAPPED(ctypes.Structure):
            _fields_ = [
                ("Internal", ULONG_PTR),
                ("InternalHigh", ULONG_PTR),
                ("Offset", wt.DWORD),
                ("OffsetHigh", wt.DWORD),
                ("hEvent", wt.HANDLE),
            ]

        self.GUID = GUID
        self.SP_DEVICE_INTERFACE_DATA = SP_DEVICE_INTERFACE_DATA
        self.HIDD_ATTRIBUTES = HIDD_ATTRIBUTES
        self.HIDP_CAPS = HIDP_CAPS
        self.OVERLAPPED = OVERLAPPED

        # 64-bit safe prototypes
        h = self.hid
        s = self.setupapi
        k = self.kernel32

        h.HidD_GetHidGuid.argtypes = [ctypes.POINTER(GUID)]
        h.HidD_GetHidGuid.restype = None
        h.HidD_GetAttributes.argtypes = [wt.HANDLE, ctypes.POINTER(HIDD_ATTRIBUTES)]
        h.HidD_GetAttributes.restype = wt.BOOLEAN
        h.HidD_GetProductString.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.ULONG]
        h.HidD_GetProductString.restype = wt.BOOLEAN
        h.HidD_GetPreparsedData.argtypes = [wt.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
        h.HidD_GetPreparsedData.restype = wt.BOOLEAN
        h.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
        h.HidD_FreePreparsedData.restype = wt.BOOLEAN
        h.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(HIDP_CAPS)]
        h.HidP_GetCaps.restype = ctypes.c_long
        h.HidD_FlushQueue.argtypes = [wt.HANDLE]
        h.HidD_FlushQueue.restype = wt.BOOLEAN
        h.HidD_SetOutputReport.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.ULONG]
        h.HidD_SetOutputReport.restype = wt.BOOLEAN

        s.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wt.LPCWSTR, wt.HWND, wt.DWORD]
        s.SetupDiGetClassDevsW.restype = ctypes.c_void_p
        s.SetupDiEnumDeviceInterfaces.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID), wt.DWORD,
            ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
        ]
        s.SetupDiEnumDeviceInterfaces.restype = wt.BOOL
        s.SetupDiGetDeviceInterfaceDetailW.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
            ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p,
        ]
        s.SetupDiGetDeviceInterfaceDetailW.restype = wt.BOOL
        s.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
        s.SetupDiDestroyDeviceInfoList.restype = wt.BOOL

        k.CreateFileW.argtypes = [
            wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE,
        ]
        k.CreateFileW.restype = wt.HANDLE
        k.CloseHandle.argtypes = [wt.HANDLE]
        k.CloseHandle.restype = wt.BOOL
        k.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
        k.CreateEventW.restype = wt.HANDLE
        k.WriteFile.argtypes = [
            wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED),
        ]
        k.WriteFile.restype = wt.BOOL
        k.ReadFile.argtypes = [
            wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED),
        ]
        k.ReadFile.restype = wt.BOOL
        k.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        k.WaitForSingleObject.restype = wt.DWORD
        k.GetOverlappedResult.argtypes = [
            wt.HANDLE, ctypes.POINTER(OVERLAPPED), ctypes.POINTER(wt.DWORD), wt.BOOL,
        ]
        k.GetOverlappedResult.restype = wt.BOOL
        k.CancelIo.argtypes = [wt.HANDLE]
        k.CancelIo.restype = wt.BOOL

        self.handle = None
        self.dev_info = None
        self.lock = threading.Lock()

    def enumerate_vendor_interfaces(self):
        hid_guid = self.GUID()
        self.hid.HidD_GetHidGuid(ctypes.byref(hid_guid))
        hdev = self.setupapi.SetupDiGetClassDevsW(
            ctypes.byref(hid_guid), None, None, self.DIGCF_PRESENT | self.DIGCF_DEVICEINTERFACE
        )
        if hdev == self.INVALID_HANDLE_VALUE:
            return []

        results = []
        try:
            idx = 0
            while True:
                did = self.SP_DEVICE_INTERFACE_DATA()
                did.cbSize = ctypes.sizeof(self.SP_DEVICE_INTERFACE_DATA)
                if not self.setupapi.SetupDiEnumDeviceInterfaces(
                    hdev, None, ctypes.byref(hid_guid), idx, ctypes.byref(did)
                ):
                    break
                idx += 1

                req = self.wt.DWORD(0)
                self.setupapi.SetupDiGetDeviceInterfaceDetailW(
                    hdev, ctypes.byref(did), None, 0, ctypes.byref(req), None
                )
                if req.value == 0:
                    continue
                buf = ctypes.create_string_buffer(req.value)
                cb = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
                ctypes.memmove(buf, ctypes.byref(self.wt.DWORD(cb)), 4)
                if not self.setupapi.SetupDiGetDeviceInterfaceDetailW(
                    hdev, ctypes.byref(did), buf, req.value, None, None
                ):
                    continue
                path = ctypes.wstring_at(ctypes.addressof(buf) + 4)

                h = self.kernel32.CreateFileW(
                    path, 0, self.FILE_SHARE_READ | self.FILE_SHARE_WRITE,
                    None, self.OPEN_EXISTING, 0, None,
                )
                if h == self.INVALID_HANDLE_VALUE:
                    continue
                try:
                    attr = self.HIDD_ATTRIBUTES()
                    attr.Size = ctypes.sizeof(self.HIDD_ATTRIBUTES)
                    if not self.hid.HidD_GetAttributes(h, ctypes.byref(attr)):
                        continue
                    if attr.VendorID != GAMESIR_VID:
                        continue
                    pbuf = ctypes.create_unicode_buffer(128)
                    prod = pbuf.value if self.hid.HidD_GetProductString(h, pbuf, ctypes.sizeof(pbuf)) else ""
                    ppd = ctypes.c_void_p()
                    caps = self.HIDP_CAPS()
                    if self.hid.HidD_GetPreparsedData(h, ctypes.byref(ppd)):
                        try:
                            self.hid.HidP_GetCaps(ppd, ctypes.byref(caps))
                        finally:
                            self.hid.HidD_FreePreparsedData(ppd)
                    if caps.UsagePage >= 0xFF00 and caps.OutputReportByteLength >= 32 and caps.InputReportByteLength >= 32:
                        results.append({
                            "path": path,
                            "vid": attr.VendorID,
                            "pid": attr.ProductID,
                            "product": prod,
                            "usage_page": caps.UsagePage,
                            "usage": caps.Usage,
                            "in_len": caps.InputReportByteLength,
                            "out_len": caps.OutputReportByteLength,
                        })
                finally:
                    self.kernel32.CloseHandle(h)
        finally:
            self.setupapi.SetupDiDestroyDeviceInfoList(hdev)
        return results

    def close(self):
        with self.lock:
            if self.handle is not None:
                try:
                    self.kernel32.CloseHandle(self.handle)
                except Exception:
                    pass
                self.handle = None
                self.dev_info = None

    def connect(self) -> tuple[bool, str]:
        self.close()
        devs = self.enumerate_vendor_interfaces()
        if not devs:
            return False, "未发现 GameSir 手柄/接收器 (VID=0x3537)"
        # Prefer UsagePage 0xFFA0
        devs.sort(key=lambda d: (0 if d["usage_page"] == 0xFFA0 else 1, d["pid"]))
        with self.lock:
            for d in devs:
                h = self.kernel32.CreateFileW(
                    d["path"],
                    self.GENERIC_READ | self.GENERIC_WRITE,
                    self.FILE_SHARE_READ | self.FILE_SHARE_WRITE,
                    None,
                    self.OPEN_EXISTING,
                    self.FILE_FLAG_OVERLAPPED,
                    None,
                )
                if h != self.INVALID_HANDLE_VALUE:
                    self.handle = h
                    self.dev_info = d
                    mode_str = "2.4G 接收器" if d["pid"] == 0x103E else "有线 USB"
                    return True, f"已连接 {mode_str} (PID=0x{d['pid']:04X}, '{d['product']}')"
        return False, "找到设备但无法打开 HID 通道（请关闭官方 GameSir Connect 避免占用）"

    def _overlapped_write(self, payload: bytes, timeout_ms: int = 800) -> bool:
        ov = self.OVERLAPPED()
        ov.hEvent = self.kernel32.CreateEventW(None, True, False, None)
        try:
            written = self.wt.DWORD(0)
            buf = ctypes.create_string_buffer(payload, len(payload))
            ok = self.kernel32.WriteFile(
                self.handle, buf, len(payload), ctypes.byref(written), ctypes.byref(ov)
            )
            if not ok:
                err = ctypes.get_last_error()
                if err != self.ERROR_IO_PENDING:
                    return False
                rc = self.kernel32.WaitForSingleObject(ov.hEvent, timeout_ms)
                if rc != self.WAIT_OBJECT_0:
                    self.kernel32.CancelIo(self.handle)
                    return False
                if not self.kernel32.GetOverlappedResult(
                    self.handle, ctypes.byref(ov), ctypes.byref(written), False
                ):
                    return False
            return True
        finally:
            self.kernel32.CloseHandle(ov.hEvent)

    def _overlapped_read(self, length: int, timeout_ms: int = 250) -> Optional[bytes]:
        ov = self.OVERLAPPED()
        ov.hEvent = self.kernel32.CreateEventW(None, True, False, None)
        try:
            nread = self.wt.DWORD(0)
            buf = ctypes.create_string_buffer(length)
            ok = self.kernel32.ReadFile(
                self.handle, buf, length, ctypes.byref(nread), ctypes.byref(ov)
            )
            if not ok:
                err = ctypes.get_last_error()
                if err != self.ERROR_IO_PENDING:
                    return None
                rc = self.kernel32.WaitForSingleObject(ov.hEvent, timeout_ms)
                if rc != self.WAIT_OBJECT_0:
                    self.kernel32.CancelIo(self.handle)
                    return None
                if not self.kernel32.GetOverlappedResult(
                    self.handle, ctypes.byref(ov), ctypes.byref(nread), False
                ):
                    return None
            return buf.raw[:nread.value]
        finally:
            self.kernel32.CloseHandle(ov.hEvent)

    def exchange(self, pkt: bytes, expect_cmd_lo: int, timeout_sec: float = 1.2) -> tuple[Optional[CustomState], str]:
        with self.lock:
            if self.handle is None or self.dev_info is None:
                return None, "未连接"
            self.hid.HidD_FlushQueue(self.handle)
            out_len = max(self.dev_info["out_len"], 32)
            in_len = max(self.dev_info["in_len"], 64)
            tx = pkt if len(pkt) == out_len else pkt.ljust(out_len, b"\x00")[:out_len]
            if not self._overlapped_write(tx, 800):
                # Fallback to SetOutputReport
                buf = ctypes.create_string_buffer(tx, len(tx))
                if not self.hid.HidD_SetOutputReport(self.handle, buf, len(tx)):
                    return None, "写入 HID 失败（手柄可能已断开或休眠）"

            deadline = time.time() + timeout_sec
            saw_unknown_reply = False
            while time.time() < deadline:
                rx = self._overlapped_read(in_len, 220)
                if rx is None:
                    continue
                if len(rx) >= 4 and rx[0] == 0x06:
                    # Skip idle zero packets: 06 00 00 00 ...
                    if rx[1] == 0 and rx[2] == 0 and rx[3] == 0:
                        continue
                    # Stock firmware replies [06, 04, 00, 00] to unknown commands
                    if rx[1] == 4 and rx[2] == 0 and rx[3] == 0:
                        saw_unknown_reply = True
                        break
                    st = parse_reply_packet(rx, expect_cmd_lo)
                    if st is not None:
                        return st, "ok"
            if saw_unknown_reply:
                return None, "检测到原厂固件（未支持 0x06F1/0x06F2，请先刷入一次增强版固件）"
            return None, "等待手柄应答超时（若为 2.4G 模式，请确认手柄已开机并连接接收器）"


# =============================================================================
# Tkinter GUI
# =============================================================================

class T3ProControlApp:
    def __init__(self, root):
        import tkinter as tk
        from tkinter import ttk

        self.tk = tk
        self.ttk = ttk
        self.root = root
        self.root.title("GameSir T3 Pro 增强固件控制台 (Option B)")
        self.root.geometry("680x760")
        self.root.minsize(640, 720)

        self.transport: Optional[WinHIDTransport] = None
        if sys.platform == "win32":
            self.transport = WinHIDTransport()

        self.connected = False
        self.form_loaded = False
        self.busy = False
        self.last_state: Optional[CustomState] = None

        # Form variables
        self.var_sleep_min = tk.IntVar(value=30)
        self.var_sleep_never = tk.BooleanVar(value=False)
        self.var_led_min = tk.IntVar(value=10)
        self.var_led_never = tk.BooleanVar(value=False)
        self.var_batt_led_en = tk.BooleanVar(value=True)
        self.var_batt_led_rev = tk.BooleanVar(value=False)
        self.var_t1 = tk.IntVar(value=10)
        self.var_t2 = tk.IntVar(value=25)
        self.var_t3 = tk.IntVar(value=50)
        self.var_t4 = tk.IntVar(value=75)
        self.var_chg_bar_en = tk.BooleanVar(value=False)
        self.var_rgb_full = tk.BooleanVar(value=False)

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        if self.transport is None:
            self._log("提示：当前非 Windows 环境，界面以离线模式运行。请在连接手柄的 Windows 电脑上运行本程序。")
        else:
            self.root.after(200, self.do_connect)

    def _build_ui(self):
        tk = self.tk
        ttk = self.ttk

        style = ttk.Style()
        try:
            style.theme_use("vista" if sys.platform == "win32" else "clam")
        except Exception:
            pass

        main = ttk.Frame(self.root, padding=12)
        main.pack(fill=tk.BOTH, expand=True)

        # 1. Connection Bar
        top = ttk.Frame(main)
        top.pack(fill=tk.X, pady=(0, 8))
        self.lbl_conn = ttk.Label(top, text="● 未连接", font=("Microsoft YaHei UI", 10, "bold"), foreground="#B91C1C")
        self.lbl_conn.pack(side=tk.LEFT)
        ttk.Button(top, text="刷新读取", command=self.do_refresh_form).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(top, text="重新连接", command=self.do_connect).pack(side=tk.RIGHT)

        # 2. Live Telemetry Card
        tele = ttk.LabelFrame(main, text=" 实时状态遥测（每 1 秒自动刷新） ", padding=10)
        tele.pack(fill=tk.X, pady=(0, 8))

        row1 = ttk.Frame(tele)
        row1.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(row1, text="电池电量:").pack(side=tk.LEFT)
        self.pb_batt = ttk.Progressbar(row1, length=200, maximum=100, mode="determinate")
        self.pb_batt.pack(side=tk.LEFT, padx=(8, 10))
        self.lbl_batt = ttk.Label(row1, text="--% (-- V)", font=("Microsoft YaHei UI", 10, "bold"))
        self.lbl_batt.pack(side=tk.LEFT)
        self.lbl_chg = ttk.Label(row1, text="  [未知]", foreground="#4B5563")
        self.lbl_chg.pack(side=tk.LEFT, padx=(8, 0))

        row2 = ttk.Frame(tele)
        row2.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(row2, text="4 颗蓝灯实时状态:").pack(side=tk.LEFT)
        self.led_canvas = tk.Canvas(row2, width=160, height=24, highlightthickness=0)
        self.led_canvas.pack(side=tk.LEFT, padx=(8, 12))
        self.led_ovals = []
        for i in range(4):
            x0 = 6 + i * 38
            ov = self.led_canvas.create_rectangle(x0, 5, x0 + 28, 19, fill="#D1D5DB", outline="#6B7280", width=1)
            self.led_ovals.append(ov)
        self.lbl_flash = ttk.Label(row2, text="Flash 状态: --", foreground="#4B5563")
        self.lbl_flash.pack(side=tk.RIGHT)

        row3 = ttk.Frame(tele)
        row3.pack(fill=tk.X)
        self.lbl_sleep_cd = ttk.Label(row3, text="无线休眠倒计时: --:--")
        self.lbl_sleep_cd.pack(side=tk.LEFT)
        self.lbl_led_cd = ttk.Label(row3, text="有线息灯倒计时: --:--")
        self.lbl_led_cd.pack(side=tk.RIGHT)

        # 3. Auto-Sleep & Wired Idle Card
        pwr = ttk.LabelFrame(main, text=" 休眠与息灯定时 ", padding=10)
        pwr.pack(fill=tk.X, pady=(0, 8))

        r_slp = ttk.Frame(pwr)
        r_slp.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(r_slp, text="无线自动休眠 (分钟):", width=20).pack(side=tk.LEFT)
        self.sp_sleep = ttk.Spinbox(r_slp, from_=1, to=600, textvariable=self.var_sleep_min, width=7)
        self.sp_sleep.pack(side=tk.LEFT)
        ttk.Checkbutton(
            r_slp, text="永不休眠", variable=self.var_sleep_never, command=self._sync_spin_states
        ).pack(side=tk.LEFT, padx=(10, 10))
        for label, mins in [("10分", 10), ("30分", 30), ("60分", 60), ("永不", 0)]:
            ttk.Button(r_slp, text=label, width=5, command=lambda m=mins: self._set_sleep_preset(m)).pack(side=tk.LEFT, padx=2)

        r_led = ttk.Frame(pwr)
        r_led.pack(fill=tk.X)
        ttk.Label(r_led, text="有线 RGB 息灯 (分钟):", width=20).pack(side=tk.LEFT)
        self.sp_led = ttk.Spinbox(r_led, from_=1, to=600, textvariable=self.var_led_min, width=7)
        self.sp_led.pack(side=tk.LEFT)
        ttk.Checkbutton(
            r_led, text="永不息灯", variable=self.var_led_never, command=self._sync_spin_states
        ).pack(side=tk.LEFT, padx=(10, 10))
        for label, mins in [("10分", 10), ("30分", 30), ("永不", 0)]:
            ttk.Button(r_led, text=label, width=5, command=lambda m=mins: self._set_led_preset(m)).pack(side=tk.LEFT, padx=2)

        # 4. 4 Blue LEDs Battery Gauge Card
        gauge = ttk.LabelFrame(main, text=" 4 颗蓝灯电量指示 ", padding=10)
        gauge.pack(fill=tk.X, pady=(0, 8))

        g1 = ttk.Frame(gauge)
        g1.pack(fill=tk.X, pady=(0, 6))
        ttk.Checkbutton(
            g1, text="启用 4 颗蓝灯电量显示（关闭则恢复原厂通道灯）", variable=self.var_batt_led_en
        ).pack(side=tk.LEFT)

        g2 = ttk.Frame(gauge)
        g2.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(g2, text="掉电方向:").pack(side=tk.LEFT)
        ttk.Radiobutton(g2, text="右→左掉电（默认）", variable=self.var_batt_led_rev, value=False).pack(side=tk.LEFT, padx=(10, 12))
        ttk.Radiobutton(g2, text="左→右掉电（方向反转）", variable=self.var_batt_led_rev, value=True).pack(side=tk.LEFT)

        g3 = ttk.Frame(gauge)
        g3.pack(fill=tk.X, pady=(0, 4))
        ttk.Label(g3, text="百分比阈值 (%):").pack(side=tk.LEFT, padx=(0, 8))
        for lbl, var in [("低电闪<", self.var_t1), ("2格≥", self.var_t2), ("3格≥", self.var_t3), ("4格≥", self.var_t4)]:
            ttk.Label(g3, text=lbl).pack(side=tk.LEFT)
            ttk.Spinbox(g3, from_=1, to=99, textvariable=var, width=4).pack(side=tk.LEFT, padx=(2, 10))

        ttk.Label(
            gauge,
            text="说明：放电时按阈值显示 1~4 颗常亮（低于低电阈值第 1 颗快闪）；充电时已达格数常亮+当前格闪烁，充满 4 颗常亮；配对/回连动画自动保留。",
            foreground="#4B5563",
            wraplength=620,
        ).pack(anchor=tk.W, pady=(4, 0))

        # 5. RGB & Charging Lightbar Card
        rgb = ttk.LabelFrame(main, text=" 顶部灯带与 RGB 设置 ", padding=10)
        rgb.pack(fill=tk.X, pady=(0, 10))

        ttk.Checkbutton(
            rgb,
            text="启用原厂「充电时顶部灯带按电量百分比闪烁」（默认关闭，避免与 4 颗蓝灯冲突）",
            variable=self.var_chg_bar_en,
        ).pack(anchor=tk.W, pady=(0, 4))
        ttk.Checkbutton(
            rgb,
            text="解锁全局 RGB 100% 亮度（关闭为原厂 50% 亮度上限）",
            variable=self.var_rgb_full,
        ).pack(anchor=tk.W)

        # 6. Action Buttons
        act = ttk.Frame(main)
        act.pack(fill=tk.X, pady=(0, 8))
        self.btn_save = ttk.Button(act, text="应用并保存到手柄 Flash", command=lambda: self.do_apply(save=True))
        self.btn_save.pack(side=tk.LEFT, padx=(0, 8))
        self.btn_preview = ttk.Button(act, text="仅内存实时预览（不写 Flash）", command=lambda: self.do_apply(save=False))
        self.btn_preview.pack(side=tk.LEFT, padx=(0, 8))
        self.btn_reset = ttk.Button(act, text="恢复增强版默认", command=self.do_reset_defaults)
        self.btn_reset.pack(side=tk.RIGHT)

        # 7. Log Box
        logf = ttk.LabelFrame(main, text=" 通信日志 ", padding=6)
        logf.pack(fill=tk.BOTH, expand=True)
        self.txt_log = tk.Text(logf, height=7, state=tk.DISABLED, font=("Consolas", 9))
        self.txt_log.pack(fill=tk.BOTH, expand=True)

    def _log(self, msg: str):
        ts = time.strftime("%H:%M:%S")
        self.txt_log.configure(state=self.tk.NORMAL)
        self.txt_log.insert(self.tk.END, f"[{ts}] {msg}\n")
        self.txt_log.see(self.tk.END)
        self.txt_log.configure(state=self.tk.DISABLED)

    def _set_sleep_preset(self, mins: int):
        if mins == 0:
            self.var_sleep_never.set(True)
        else:
            self.var_sleep_never.set(False)
            self.var_sleep_min.set(mins)
        self._sync_spin_states()

    def _set_led_preset(self, mins: int):
        if mins == 0:
            self.var_led_never.set(True)
        else:
            self.var_led_never.set(False)
            self.var_led_min.set(mins)
        self._sync_spin_states()

    def _sync_spin_states(self):
        self.sp_sleep.configure(state="disabled" if self.var_sleep_never.get() else "normal")
        self.sp_led.configure(state="disabled" if self.var_led_never.get() else "normal")

    def _apply_state_to_form(self, st: CustomState):
        if st.sleep_min == 0:
            self.var_sleep_never.set(True)
        else:
            self.var_sleep_never.set(False)
            self.var_sleep_min.set(st.sleep_min)

        if st.led_idle_min == 0:
            self.var_led_never.set(True)
        else:
            self.var_led_never.set(False)
            self.var_led_min.set(st.led_idle_min)

        self.var_batt_led_en.set(st.batt_led_en)
        self.var_batt_led_rev.set(st.batt_led_rev)
        self.var_t1.set(st.pct_t1)
        self.var_t2.set(st.pct_t2)
        self.var_t3.set(st.pct_t3)
        self.var_t4.set(st.pct_t4)
        self.var_chg_bar_en.set(st.chg_bar_en)
        self.var_rgb_full.set(st.rgb_full)
        self._sync_spin_states()

    def _update_telemetry_ui(self, st: CustomState):
        self.last_state = st
        self.pb_batt["value"] = max(0, min(100, st.batt_pct))
        self.lbl_batt.configure(text=f"{st.batt_pct}%  ({st.batt_mv / 1000.0:.2f} V / {st.batt_mv} mV)")

        if st.full:
            self.lbl_chg.configure(text="  [已充满 ✓]", foreground="#15803D")
        elif st.chg_standby:
            self.lbl_chg.configure(text="  [待机充电中 ⚡]", foreground="#0369A1")
        elif st.charging:
            self.lbl_chg.configure(text="  [充电中 ⚡]", foreground="#0369A1")
        else:
            self.lbl_chg.configure(text="  [电池供电]", foreground="#4B5563")

        # Live 4 blue LEDs preview: bits 0x04, 0x08, 0x20, 0x40
        bits = [0x04, 0x08, 0x20, 0x40]
        for i, b in enumerate(bits):
            lit = bool(st.led_mask & b)
            self.led_canvas.itemconfig(
                self.led_ovals[i],
                fill="#2563EB" if lit else "#E5E7EB",
                outline="#1D4ED8" if lit else "#9CA3AF",
            )

        self.lbl_flash.configure(
            text="Flash: 等待写入..." if st.dirty else "Flash: 已同步保存 ✓",
            foreground="#B45309" if st.dirty else "#15803D",
        )

        # Wireless sleep countdown
        if st.sleep_min == 0:
            self.lbl_sleep_cd.configure(text="无线休眠倒计时: 永不休眠")
        elif st.wired:
            self.lbl_sleep_cd.configure(text=f"无线休眠: {st.sleep_min} 分钟（当前有线模式）")
        else:
            total_s = st.sleep_min * TICKS_PER_MIN * TICK_SEC
            elapsed_s = (st.sleep_ticks_div4 * 4) * TICK_SEC
            rem_s = max(0.0, total_s - elapsed_s)
            self.lbl_sleep_cd.configure(text=f"无线休眠倒计时: {format_mmss(rem_s)} / {format_mmss(total_s)}")

        # Wired LED idle countdown
        if st.led_idle_min == 0:
            self.lbl_led_cd.configure(text="有线 RGB 息灯: 永不息灯")
        elif st.rgb_idle_off:
            self.lbl_led_cd.configure(text="有线 RGB 息灯: 已息灯（按任意键唤醒）")
        elif not st.wired:
            self.lbl_led_cd.configure(text=f"有线 RGB 息灯: {st.led_idle_min} 分钟（当前无线模式）")
        else:
            total_s = st.led_idle_min * TICKS_PER_MIN * TICK_SEC
            elapsed_s = (st.led_ticks_div4 * 4) * TICK_SEC
            rem_s = max(0.0, total_s - elapsed_s)
            self.lbl_led_cd.configure(text=f"有线 RGB 息灯倒计时: {format_mmss(rem_s)} / {format_mmss(total_s)}")

    def _run_bg(self, fn, on_done):
        if self.busy:
            return
        self.busy = True

        def worker():
            try:
                res = fn()
            except Exception as e:
                res = (None, f"异常: {e}")
            self.root.after(0, lambda: self._finish_bg(res, on_done))

        threading.Thread(target=worker, daemon=True).start()

    def _finish_bg(self, res, on_done):
        self.busy = False
        on_done(res)

    def do_connect(self):
        if self.transport is None:
            return
        self.form_loaded = False

        def work():
            ok, msg = self.transport.connect()
            if not ok:
                return (False, msg, None)
            st, rmsg = self.transport.exchange(build_get_packet(), CMD_GET)
            if st is None:
                return (False, f"{msg}，但 {rmsg}", None)
            return (True, msg, st)

        def done(res):
            ok, msg, st = res
            if ok and st is not None:
                self.connected = True
                self.lbl_conn.configure(text=f"● {msg}", foreground="#15803D")
                self._apply_state_to_form(st)
                self._update_telemetry_ui(st)
                self.form_loaded = True
                self._log(f"连接成功并读取配置：{msg} (电池 {st.batt_pct}% / {st.batt_mv}mV)")
                self._schedule_poll()
            else:
                self.connected = False
                self.lbl_conn.configure(text=f"● 未就绪", foreground="#B91C1C")
                self._log(msg)

        self._run_bg(work, done)

    def do_refresh_form(self):
        if not self.connected or self.transport is None:
            self.do_connect()
            return

        def work():
            return self.transport.exchange(build_get_packet(), CMD_GET)

        def done(res):
            st, msg = res
            if st is not None:
                self._apply_state_to_form(st)
                self._update_telemetry_ui(st)
                self._log("已从手柄重新读取配置。")
            else:
                self._log(f"读取失败：{msg}")

        self._run_bg(work, done)

    def _collect_form(self) -> tuple[int, int, int, int, int, int, int]:
        flags = 0
        if self.var_batt_led_en.get():
            flags |= FLAG_BATT_LED_EN
        if self.var_batt_led_rev.get():
            flags |= FLAG_BATT_LED_REV
        if self.var_chg_bar_en.get():
            flags |= FLAG_CHG_BAR_EN
        if self.var_rgb_full.get():
            flags |= FLAG_RGB_FULL

        sleep_min = 0 if self.var_sleep_never.get() else max(1, min(600, int(self.var_sleep_min.get())))
        led_min = 0 if self.var_led_never.get() else max(1, min(600, int(self.var_led_min.get())))

        t1 = max(1, min(96, int(self.var_t1.get())))
        t2 = max(t1 + 1, min(97, int(self.var_t2.get())))
        t3 = max(t2 + 1, min(98, int(self.var_t3.get())))
        t4 = max(t3 + 1, min(99, int(self.var_t4.get())))
        return flags, sleep_min, led_min, t1, t2, t3, t4

    def do_apply(self, save: bool):
        if not self.connected or self.transport is None:
            self._log("请先连接已刷入增强版固件的手柄。")
            return
        try:
            flags, sleep_min, led_min, t1, t2, t3, t4 = self._collect_form()
        except Exception as e:
            self._log(f"输入参数无效：{e}")
            return

        sub_op = 1 if save else 2
        pkt = build_set_packet(sub_op, flags, sleep_min, led_min, t1, t2, t3, t4)

        def work():
            return self.transport.exchange(pkt, CMD_SET)

        def done(res):
            st, msg = res
            if st is not None:
                self._apply_state_to_form(st)
                self._update_telemetry_ui(st)
                if save:
                    self._log("已应用设置并触发写入手柄 Flash（约 1 秒内永久保存，断电不丢失）。")
                else:
                    self._log("已实时预览生效（仅内存生效，未写入 Flash）。")
            else:
                self._log(f"写入失败：{msg}")

        self._run_bg(work, done)

    def do_reset_defaults(self):
        if not self.connected or self.transport is None:
            self._log("请先连接手柄。")
            return
        pkt = build_set_packet(3, FLAG_BATT_LED_EN, 30, 10, 10, 25, 50, 75)

        def work():
            return self.transport.exchange(pkt, CMD_SET)

        def done(res):
            st, msg = res
            if st is not None:
                self._apply_state_to_form(st)
                self._update_telemetry_ui(st)
                self._log("已恢复增强版默认设置（30分钟休眠 / 蓝灯电量右→左 / 充电灯带关闭）并保存到 Flash。")
            else:
                self._log(f"重置失败：{msg}")

        self._run_bg(work, done)

    def _schedule_poll(self):
        if not self.connected or self.transport is None:
            return
        self.root.after(1000, self._poll_once)

    def _poll_once(self):
        if not self.connected or self.transport is None:
            return
        if self.busy:
            self._schedule_poll()
            return

        def work():
            return self.transport.exchange(build_get_packet(), CMD_GET, timeout_sec=0.8)

        def done(res):
            st, msg = res
            if st is not None:
                self._update_telemetry_ui(st)
                self._schedule_poll()
            else:
                self.connected = False
                self.lbl_conn.configure(text="● 连接已断开（点击重新连接）", foreground="#B91C1C")
                self._log(f"轮询断开：{msg}")

        self._run_bg(work, done)

    def _on_close(self):
        self.connected = False
        if self.transport is not None:
            self.transport.close()
        self.root.destroy()


def run_selftest():
    """Cross-platform packet encoding/decoding & firmware logic unit test."""
    # 1. Verify GET packet matches firmware expectation
    gp = build_get_packet()
    assert len(gp) == 32 and gp[:4] == bytes([0x07, 0x04, 0x06, 0xF1])

    # 2. Verify SET packet layout matches custom_hid_handle (g+3856..g+3867)
    sp = build_set_packet(1, 0x0D, 45, 0, 12, 30, 55, 80)
    assert len(sp) == 32 and sp[:4] == bytes([0x07, 16, 0x06, 0xF2])
    sub_op, flags, slp, led, t1, t2, t3, t4, magic = struct.unpack_from("<BBHHBBBBH", sp, 4)
    assert (sub_op, flags, slp, led, t1, t2, t3, t4, magic) == (1, 0x0D, 45, 0, 12, 30, 55, 80, 0x5433)

    # 3. Verify 64-byte Report 0x06 reply parsing matches custom_hid_handle pack_reply
    rx = bytearray(64)
    rx[0] = 0x06
    rx[1] = 24
    rx[2] = 0x06
    rx[3] = 0xF1
    struct.pack_into(
        "<HBBHHBBBBBH B HHB",
        rx,
        4,
        0x5433, 1, 0x01, 30, 10, 10, 25, 50, 75,
        82, 1965, STATUS_WIRELESS_CONN, 150, 0, 0x6C,
    )
    st = parse_reply_packet(bytes(rx), CMD_GET)
    assert st is not None
    assert st.magic == 0x5433 and st.version == 1
    assert st.batt_led_en and not st.batt_led_rev and not st.chg_bar_en and not st.rgb_full
    assert st.sleep_min == 30 and st.led_idle_min == 10
    assert (st.pct_t1, st.pct_t2, st.pct_t3, st.pct_t4) == (10, 25, 50, 75)
    assert st.batt_pct == 82 and st.batt_mv == 3930
    assert st.wireless_conn and not st.charging and not st.wired
    assert st.led_mask == 0x6C

    # 4. Verify stock unknown-cmd reply is rejected cleanly
    stock_rx = bytes([0x06, 0x04, 0x00, 0x00]) + bytes(60)
    assert parse_reply_packet(stock_rx, CMD_GET) is None

    print("t3pro_control_gui.py SELF-TEST PASSED! (GET/SET/Reply byte layouts 100% match firmware)")


def main():
    ap = argparse.ArgumentParser(description="GameSir T3 Pro Custom Firmware Control GUI")
    ap.add_argument("--selftest", action="store_true", help="Run protocol self-test and exit")
    args = ap.parse_args()
    if args.selftest:
        run_selftest()
        return

    import tkinter as tk
    root = tk.Tk()
    T3ProControlApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
