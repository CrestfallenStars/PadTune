import sys
sys.path.insert(0, r".\work\pylibs")
import capstone

w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False

def dis(start, length):
    print("== file 0x%x (VA 0x%x) ==" % (start, 0x400000 + 0x1000 + (start - 0x400)))
    for insn in md.disasm(exe[start:start+length], 0x400000 + 0x1000 + (start - 0x400)):
        print("  0x%08x  %-10s %s" % (insn.address, insn.mnemonic, insn.op_str))

dis(0x84d830, 0x120)
print()
dis(0x84db40, 0x100)
