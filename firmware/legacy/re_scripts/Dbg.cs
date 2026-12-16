using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Collections.Generic;

class Dbg
{
    [StructLayout(LayoutKind.Sequential)]
    struct STARTUPINFO { public int cb; public IntPtr lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
    [StructLayout(LayoutKind.Sequential)]
    struct CONTEXT
    {
        public uint ContextFlags; public uint Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
        public FLOATING_SAVE_AREA FloatSave;
        public uint SegGs, SegFs, SegEs, SegDs, Edi, Esi, Ebx, Edx, Ecx, Eax, Ebp, Eip, SegCs, EFlags, Esp, SegSs;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 512)] public byte[] ExtendedRegisters;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FLOATING_SAVE_AREA { public uint ControlWord, StatusWord, TagWord, ErrorOffset, ErrorSelector, DataOffset, DataSelector; [MarshalAs(UnmanagedType.ByValArray, SizeConst = 80)] public byte[] RegisterArea; public uint Cr0NpxState; }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessW(string app, string cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] static extern bool WaitForDebugEvent(IntPtr ev, uint ms);
    [DllImport("kernel32.dll")] static extern bool ContinueDebugEvent(int pid, int tid, uint status);
    [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int size, out int read);
    [DllImport("kernel32.dll")] static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int size, out int written);
    [DllImport("kernel32.dll")] static extern bool GetThreadContext(IntPtr hThread, ref CONTEXT ctx);
    [DllImport("kernel32.dll")] static extern bool SetThreadContext(IntPtr hThread, ref CONTEXT ctx);
    [DllImport("kernel32.dll")] static extern IntPtr GetModuleHandle(string name);
    [DllImport("kernel32.dll")] static extern IntPtr GetProcAddress(IntPtr mod, string name);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    const uint DEBUG_ONLY_THIS_PROCESS = 0x2;
    const uint DBG_CONTINUE = 0x00010002;
    const uint DBG_EXCEPTION_NOT_HANDLED = 0x80010001;

    static Dictionary<string, int> bpOffsets = new Dictionary<string, int>();
    static Dictionary<string, int> bpAt = new Dictionary<string, int>();
    static Dictionary<int, byte> saved = new Dictionary<int, byte>();
    static IntPtr hProc;
    static int hitCount = 0;

    static int Off(string dll, string fn)
    {
        IntPtr m = GetModuleHandle(dll);
        IntPtr p = GetProcAddress(m, fn);
        return (int)((ulong)p - (ulong)m);
    }

    static void Main(string[] args)
    {
        string exePath = args[0];
        var si = new STARTUPINFO(); si.cb = Marshal.SizeOf(si);
        PROCESS_INFORMATION pi;
        if (!CreateProcessW(exePath, null, IntPtr.Zero, IntPtr.Zero, false, DEBUG_ONLY_THIS_PROCESS, IntPtr.Zero, System.IO.Path.GetDirectoryName(exePath), ref si, out pi))
        {
            Console.WriteLine("CreateProcess failed " + Marshal.GetLastWin32Error()); return;
        }
        hProc = pi.hProcess;
        Console.WriteLine("started pid " + pi.dwProcessId);

        var k32 = new[] { "CreateFileW", "ReadFile" };
        var adv = new[] { "CryptCreateHash", "CryptDecrypt", "CryptHashData" };
        foreach (var f in k32) bpOffsets["kernel32!" + f] = Off("kernel32.dll", f);
        foreach (var f in adv) { try { bpOffsets["advapi32!" + f] = Off("advapi32.dll", f); } catch { } }

        IntPtr ev = Marshal.AllocHGlobal(512);
        uint t0 = (uint)Environment.TickCount;
        while ((uint)Environment.TickCount - t0 < 15000)
        {
            if (!WaitForDebugEvent(ev, 500)) continue;
            int code = Marshal.ReadInt32(ev, 0);
            int pid = Marshal.ReadInt32(ev, 4);
            int tid = Marshal.ReadInt32(ev, 8);
            uint status = DBG_CONTINUE;
            if (code == 3) // CREATE_PROCESS
            {
                IntPtr baseAddr = Marshal.ReadIntPtr(ev, 12 + 16); // lpBaseOfImage
                Console.WriteLine("create_process base=0x" + baseAddr.ToInt64().ToString("x"));
                foreach (var kv in bpOffsets)
                {
                    // will set at first exception via module bases; store later
                }
            }
            if (code == 6) // LOAD_DLL
            {
                IntPtr baseAddr = Marshal.ReadIntPtr(ev, 12 + 8); // lpBaseOfDll
                IntPtr namePtr = Marshal.ReadIntPtr(ev, 12 + 24); // lpImageName
                string name = "";
                if (namePtr != IntPtr.Zero)
                {
                    byte[] nb = new byte[260];
                    int r;
                    if (ReadProcessMemory(hProc, namePtr, nb, nb.Length, out r)) name = Encoding.Unicode.GetString(nb).Split('\0')[0];
                }
                foreach (var kv in bpOffsets)
                {
                    string dll = kv.Key.Split('!')[0];
                    if (name.ToLower().EndsWith(dll))
                    {
                        int addr = (int)(baseAddr.ToInt64() + kv.Value);
                        if (!bpAt.ContainsKey(addr))
                        {
                            byte[] cur = new byte[1]; int rd;
                            ReadProcessMemory(hProc, (IntPtr)addr, cur, 1, out rd);
                            saved[addr] = cur[0];
                            WriteProcessMemory(hProc, (IntPtr)addr, new byte[] { 0xCC }, 1, out rd);
                            bpAt[addr] = kv.Key.GetHashCode();
                            Console.WriteLine("bp " + kv.Key + " @0x" + addr.ToString("x"));
                        }
                    }
                }
            }
            if (code == 1) // EXCEPTION
            {
                int ecode = Marshal.ReadInt32(ev, 12);
                int eaddr = (int)Marshal.ReadIntPtr(ev, 12 + 16);
                if (ecode == 0x80000003) // breakpoint
                {
                    CONTEXT ctx = new CONTEXT(); ctx.ContextFlags = 0x10007; ctx.ExtendedRegisters = new byte[512];
                    if (GetThreadContext(pi.hThread, ref ctx))
                    {
                        byte[] rb = new byte[4]; int rd;
                        ReadProcessMemory(hProc, (IntPtr)ctx.Esp, rb, 4, out rd);
                        int ret = BitConverter.ToInt32(rb, 0);
                        Console.WriteLine("HIT @0x" + eaddr.ToString("x") + " esp=0x" + ctx.Esp.ToString("x") + " ret=0x" + ret.ToString("x"));
                        // restore and step
                        WriteProcessMemory(hProc, (IntPtr)eaddr, new byte[] { saved.ContainsKey(eaddr) ? saved[eaddr] : (byte)0x90 }, 1, out rd);
                        ctx.Eip = (uint)eaddr; SetThreadContext(pi.hThread, ref ctx);
                        hitCount++;
                    }
                    status = DBG_CONTINUE;
                    if (hitCount > 40) break;
                }
                else status = DBG_EXCEPTION_NOT_HANDLED;
            }
            if (code == 5) { Console.WriteLine("exit"); ContinueDebugEvent(pid, tid, status); break; }
            ContinueDebugEvent(pid, tid, status);
        }
        try { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } catch { }
        Console.WriteLine("done hits=" + hitCount);
    }
}
