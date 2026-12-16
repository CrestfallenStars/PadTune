base = r"%LOCALAPPDATA%\Programs\GameSir Connect\resources\dfu\packages" + "\\"
files = [
    ("pc_update_GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.bin", 0x5FFD),
    ("pc_update_GDF-G560163(G_For_T3P_V2.06)_928E_V1.0_241118.bin", 0x928E),
    ("pc_update_GDF-G560622(G_For_T4NP_00_V1.21)_4E45_V1.1_260828.bin", 0x4E45),
]

def crc16_ccitt(data, init=0xFFFF, poly=0x1021):
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ poly) if (crc & 0x8000) else (crc << 1)
            crc &= 0xFFFF
    return crc

def crc16_modbus(data, init=0xFFFF, poly=0xA001):
    crc = init
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ poly if (crc & 1) else (crc >> 1)
    return crc

for name, expect in files:
    b = open(base + name, "rb").read()
    import zlib
    variants = {
        "ccitt(FFFF)": crc16_ccitt(b),
        "ccitt(0000)": crc16_ccitt(b, 0),
        "modbus": crc16_modbus(b),
        "crc32&FFFF": zlib.crc32(b) & 0xFFFF,
        "sum16": sum(b) & 0xFFFF,
    }
    print(name[-30:], "expect=%04X" % expect)
    for k, v in variants.items():
        mark = " <== MATCH" if v == expect else ""
        print("   %-12s %04X%s" % (k, v, mark))
