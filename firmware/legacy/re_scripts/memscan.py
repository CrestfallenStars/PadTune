import ctypes, ctypes.wintypes as wt, struct, sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD), ("Protect", wt.DWORD), ("Type", wt.DWORD)]

pid = int(sys.argv[1])
h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
print("handle", h)
if not h:
    print("open failed", ctypes.get_last_error()); sys.exit(1)

magic = bytes.fromhex("e0e084540600000000e81a00")
addr = 0
found = []
mbi = MEMORY_BASIC_INFORMATION()
while addr < 0x7FFFFFFF:
    if k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
        break
    base = mbi.BaseAddress or 0
    size = mbi.RegionSize
    if mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) in (0x02, 0x04, 0x20, 0x40, 0x80, 0x01):
        buf = ctypes.create_string_buffer(size)
        read = ctypes.c_size_t(0)
        if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(read)):
            data = buf.raw[:read.value]
            i = data.find(magic)
            while i >= 0:
                found.append(base + i)
                i = data.find(magic, i+1)
    addr = base + size
print("found:", [hex(a) for a in found])
k32.CloseHandle(h)
