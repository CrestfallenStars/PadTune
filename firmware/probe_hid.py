#!/usr/bin/env python3
"""
GameSir T3 Pro (Tarantula Pro) Step-1 Read-Only HID Probe (Windows, zero dependencies).

Uses native Windows setupapi.dll / hid.dll / kernel32.dll via ctypes.
Enumerates all GameSir (VID=0x3537) HID interfaces and sends a single 100% read-only
stock query (Report ID 0x07, cmd 0x0602) to confirm live bidirectional communication
over Wired USB and/or 2.4G receiver BEFORE flashing any custom firmware.
"""

import ctypes
import ctypes.wintypes as wt
import sys
import time

GAMESIR_VID = 0x3537

if sys.platform != "win32":
    print("Please run this probe on a Windows PC with the controller connected / 请在连接手柄的 Windows 电脑上运行: python firmware/probe_hid.py")
    sys.exit(1)

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
hid = ctypes.WinDLL("hid", use_last_error=True)

ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

DIGCF_PRESENT = 0x02
DIGCF_DEVICEINTERFACE = 0x10
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x01
FILE_SHARE_WRITE = 0x02
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
ERROR_IO_PENDING = 997
WAIT_OBJECT_0 = 0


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


# Function prototypes (strict 64-bit safe)
hid.HidD_GetHidGuid.argtypes = [ctypes.POINTER(GUID)]
hid.HidD_GetHidGuid.restype = None

hid.HidD_GetAttributes.argtypes = [wt.HANDLE, ctypes.POINTER(HIDD_ATTRIBUTES)]
hid.HidD_GetAttributes.restype = wt.BOOLEAN

hid.HidD_GetProductString.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.ULONG]
hid.HidD_GetProductString.restype = wt.BOOLEAN

hid.HidD_GetPreparsedData.argtypes = [wt.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
hid.HidD_GetPreparsedData.restype = wt.BOOLEAN

hid.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
hid.HidD_FreePreparsedData.restype = wt.BOOLEAN

hid.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(HIDP_CAPS)]
hid.HidP_GetCaps.restype = ctypes.c_long

hid.HidD_SetOutputReport.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.ULONG]
hid.HidD_SetOutputReport.restype = wt.BOOLEAN

hid.HidD_FlushQueue.argtypes = [wt.HANDLE]
hid.HidD_FlushQueue.restype = wt.BOOLEAN

setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wt.LPCWSTR, wt.HWND, wt.DWORD]
setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p

setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID), wt.DWORD,
    ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
]
setupapi.SetupDiEnumDeviceInterfaces.restype = wt.BOOL

setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
    ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p,
]
setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wt.BOOL

setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
setupapi.SetupDiDestroyDeviceInfoList.restype = wt.BOOL

kernel32.CreateFileW.argtypes = [
    wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE,
]
kernel32.CreateFileW.restype = wt.HANDLE

kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.CloseHandle.restype = wt.BOOL

kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
kernel32.CreateEventW.restype = wt.HANDLE

kernel32.WriteFile.argtypes = [
    wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED),
]
kernel32.WriteFile.restype = wt.BOOL

kernel32.ReadFile.argtypes = [
    wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED),
]
kernel32.ReadFile.restype = wt.BOOL

kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
kernel32.WaitForSingleObject.restype = wt.DWORD

kernel32.GetOverlappedResult.argtypes = [
    wt.HANDLE, ctypes.POINTER(OVERLAPPED), ctypes.POINTER(wt.DWORD), wt.BOOL,
]
kernel32.GetOverlappedResult.restype = wt.BOOL

kernel32.CancelIo.argtypes = [wt.HANDLE]
kernel32.CancelIo.restype = wt.BOOL


def enumerate_gamesir_hid():
    hid_guid = GUID()
    hid.HidD_GetHidGuid(ctypes.byref(hid_guid))
    hdev = setupapi.SetupDiGetClassDevsW(
        ctypes.byref(hid_guid), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
    )
    if hdev == INVALID_HANDLE_VALUE:
        raise OSError(f"SetupDiGetClassDevsW failed: {ctypes.get_last_error()}")

    results = []
    try:
        idx = 0
        while True:
            did = SP_DEVICE_INTERFACE_DATA()
            did.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
            if not setupapi.SetupDiEnumDeviceInterfaces(
                hdev, None, ctypes.byref(hid_guid), idx, ctypes.byref(did)
            ):
                break
            idx += 1

            req = wt.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdev, ctypes.byref(did), None, 0, ctypes.byref(req), None
            )
            if req.value == 0:
                continue

            buf = ctypes.create_string_buffer(req.value)
            # cbSize of SP_DEVICE_INTERFACE_DETAIL_DATA_W is 8 on 64-bit, 6 on 32-bit
            cb = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
            ctypes.memmove(buf, ctypes.byref(wt.DWORD(cb)), 4)

            if not setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdev, ctypes.byref(did), buf, req.value, None, None
            ):
                continue

            path = ctypes.wstring_at(ctypes.addressof(buf) + 4)

            # Query metadata with 0 access (works even on exclusive devices)
            h = kernel32.CreateFileW(
                path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None
            )
            if h == INVALID_HANDLE_VALUE:
                continue
            try:
                attr = HIDD_ATTRIBUTES()
                attr.Size = ctypes.sizeof(HIDD_ATTRIBUTES)
                if not hid.HidD_GetAttributes(h, ctypes.byref(attr)):
                    continue
                if attr.VendorID != GAMESIR_VID:
                    continue

                pbuf = ctypes.create_unicode_buffer(128)
                prod = pbuf.value if hid.HidD_GetProductString(h, pbuf, ctypes.sizeof(pbuf)) else ""

                ppd = ctypes.c_void_p()
                caps = HIDP_CAPS()
                if hid.HidD_GetPreparsedData(h, ctypes.byref(ppd)):
                    try:
                        hid.HidP_GetCaps(ppd, ctypes.byref(caps))
                    finally:
                        hid.HidD_FreePreparsedData(ppd)

                results.append({
                    "path": path,
                    "vid": attr.VendorID,
                    "pid": attr.ProductID,
                    "ver": attr.VersionNumber,
                    "product": prod,
                    "usage_page": caps.UsagePage,
                    "usage": caps.Usage,
                    "in_len": caps.InputReportByteLength,
                    "out_len": caps.OutputReportByteLength,
                    "feat_len": caps.FeatureReportByteLength,
                })
            finally:
                kernel32.CloseHandle(h)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)
    return results


def overlapped_write(h, payload: bytes, timeout_ms=1000):
    ov = OVERLAPPED()
    ov.hEvent = kernel32.CreateEventW(None, True, False, None)
    try:
        written = wt.DWORD(0)
        buf = ctypes.create_string_buffer(payload, len(payload))
        ok = kernel32.WriteFile(h, buf, len(payload), ctypes.byref(written), ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                return False, f"WriteFile err={err}"
            rc = kernel32.WaitForSingleObject(ov.hEvent, timeout_ms)
            if rc != WAIT_OBJECT_0:
                kernel32.CancelIo(h)
                return False, "WriteFile timeout"
            if not kernel32.GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(written), False):
                return False, f"WriteFile GetOverlappedResult err={ctypes.get_last_error()}"
        return True, f"wrote {written.value}B"
    finally:
        kernel32.CloseHandle(ov.hEvent)


def overlapped_read(h, length: int, timeout_ms=500):
    ov = OVERLAPPED()
    ov.hEvent = kernel32.CreateEventW(None, True, False, None)
    try:
        nread = wt.DWORD(0)
        buf = ctypes.create_string_buffer(length)
        ok = kernel32.ReadFile(h, buf, length, ctypes.byref(nread), ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                return None, f"ReadFile err={err}"
            rc = kernel32.WaitForSingleObject(ov.hEvent, timeout_ms)
            if rc != WAIT_OBJECT_0:
                kernel32.CancelIo(h)
                return None, "timeout"
            if not kernel32.GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(nread), False):
                return None, f"ReadFile GetOverlappedResult err={ctypes.get_last_error()}"
        return buf.raw[:nread.value], "ok"
    finally:
        kernel32.CloseHandle(ov.hEvent)


def test_vendor_interface(dev):
    print(f"\n>>> Testing interface / 测试接口 PID=0x{dev['pid']:04X} UsagePage=0x{dev['usage_page']:04X} Usage=0x{dev['usage']:04X} IN={dev['in_len']} OUT={dev['out_len']}")
    h = kernel32.CreateFileW(
        dev["path"],
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None,
    )
    if h == INVALID_HANDLE_VALUE:
        print(f"  Open failed / 打开失败: GetLastError={ctypes.get_last_error()}")
        return
    try:
        hid.HidD_FlushQueue(h)
        # Stock 100% read-only GameSir query: Report ID 0x07, len=0x04, cmd=0x0602 (read vibration/trigger config)
        out_len = max(dev["out_len"], 32)
        pkt = bytearray(out_len)
        pkt[0] = 0x07
        pkt[1] = 0x04
        pkt[2] = 0x06
        pkt[3] = 0x02

        ok, msg = overlapped_write(h, bytes(pkt), 1000)
        print(f"  WriteFile [07 04 06 02 ... ({out_len}B)]: ok={ok} ({msg})")
        if not ok:
            # Fallback: try HidD_SetOutputReport
            buf = ctypes.create_string_buffer(bytes(pkt), len(pkt))
            ok2 = hid.HidD_SetOutputReport(h, buf, len(pkt))
            print(f"  HidD_SetOutputReport fallback: ok={bool(ok2)} err={ctypes.get_last_error()}")

        # Read up to 8 packets within ~1.5s to find our reply (Report ID 0x06, cmd 06 02)
        deadline = time.time() + 1.5
        got = 0
        while time.time() < deadline and got < 8:
            data, rmsg = overlapped_read(h, max(dev["in_len"], 64), 300)
            if data is None:
                if rmsg != "timeout":
                    print(f"  ReadFile error: {rmsg}")
                break
            got += 1
            print(f"  RX[{got}] ({len(data)}B): {data[:20].hex(' ')}")
            if len(data) >= 4 and data[0] == 0x06 and data[2] == 0x06 and data[3] == 0x02:
                print("  *** Match! Received 0x0602 reply — bidirectional HID channel OK! / 匹配成功！双向 HID 通道已打通！ ***")
                break
        if got == 0:
            print("  No reply received (non-vendor sub-interface or mode ignores 0x0602) / 未收到回包")
    finally:
        kernel32.CloseHandle(h)


def main():
    print("=== GameSir T3 Pro / Tarantula Pro HID Probe (VID=0x3537) ===")
    devs = enumerate_gamesir_hid()
    if not devs:
        print("No GameSir HID device (VID=0x3537) found. Ensure controller is powered on (USB/2.4G). / 未检测到 VID=0x3537 设备。")
        return

    print(f"Found {len(devs)} GameSir HID interface(s) / 共找到 {len(devs)} 个接口:")
    for i, d in enumerate(devs):
        print(
            f"  [{i}] PID=0x{d['pid']:04X} Ver=0x{d['ver']:04X} "
            f"UP=0x{d['usage_page']:04X} U=0x{d['usage']:04X} "
            f"IN={d['in_len']} OUT={d['out_len']} FEAT={d['feat_len']} "
            f"Name='{d['product']}'"
        )

    # Probe vendor-defined interfaces (UsagePage >= 0xFF00) that support OUT reports
    candidates = [d for d in devs if d["usage_page"] >= 0xFF00 and d["out_len"] >= 32 and d["in_len"] >= 32]
    if not candidates:
        print("\nNo bidirectional 32/64B Vendor HID interface (UP >= 0xFF00) found. / 未找到双向 Vendor HID 接口。")
        return

    for d in candidates:
        test_vendor_interface(d)


if __name__ == "__main__":
    main()
