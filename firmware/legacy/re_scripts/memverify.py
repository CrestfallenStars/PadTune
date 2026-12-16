import ctypes, ctypes.wintypes as wt, sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000

class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD), ("Protect", wt.DWORD), ("Type", wt.DWORD)]

pid = int(sys.argv[1])
h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
magic = bytes.fromhex("e0e084540600000000e81a00")
addr = 0
found = []
mbi = MBI()
while addr < 0x7FFFFFFF:
    if k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
        break
    base = mbi.BaseAddress or 0; size = mbi.RegionSize
    if mbi.State == MEM_COMMIT:
        buf = ctypes.create_string_buffer(size); read = ctypes.c_size_t(0)
        if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(read)):
            data = buf.raw[:read.value]
            i = data.find(magic)
            while i >= 0:
                found.append((base + i, data[i:i+16].hex()))
                i = data.find(magic, i+1)
    addr = base + size
print("found:", [(hex(a), m) for a, m in found])

if found:
    ufwp = open(r".\work\update_patched.ufw", "rb").read()
    orig = open(r".\work\update_.ufw", "rb").read()
    base = found[0][0]
    size = 0x1ae800
    buf = ctypes.create_string_buffer(size); read = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(read))
    print("read blob:", ok, read.value)
    if ok:
        mem = buf.raw[:read.value]
        u = mem[0x10a600:0x10a600+len(ufwp)]
        print("mem ufw == patched:", u == ufwp, " == original:", u == orig)
        print("mem ufw head:", u[:16].hex())
k32.CloseHandle(h)
