import sys
sys.path.insert(0, r".\work\pylibs")
import capstone
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

start = 0x76cc20
length = 0x140
va = 0x400000 + 0x1000 + (start - 0x400)
for insn in md.disasm(exe[start:start+length], va):
    mark = ""
    if "c8c684" in insn.op_str or "WinVerify" in insn.op_str: mark = "   <== WinVerifyTrust IAT"
    print("0x%08x  %-10s %s%s" % (insn.address, insn.mnemonic, insn.op_str, mark))
