#!/usr/bin/env bash
set -euo pipefail

PROJ="$(cd "$(dirname "$0")" && pwd)"
WORK_RE="$(cd "$PROJ/.." && pwd)"
TC="${TC:-$PROJ/.toolchain}"
if [ ! -d "$TC" ] && [ -d "$WORK_RE/../firmware/work_re/t3pro_gui_rs/.toolchain" ]; then
    TC="$WORK_RE/../firmware/work_re/t3pro_gui_rs/.toolchain"
fi

if [ -d "$TC" ]; then
    export RUSTUP_HOME="$TC/rustup"
    export CARGO_HOME="$TC/cargo"
    export PATH="$TC/cargo/bin:$TC/bin:$PATH"
fi

PY="${PY:-python3}"
if [ -x "$WORK_RE/../firmware/work_re/tools/venv/bin/python" ]; then
    PY="$WORK_RE/../firmware/work_re/tools/venv/bin/python"
fi

cd "$PROJ"

echo "=== [1/3] Rust Protocol Unit Tests (Linux) ==="
cargo test -- --nocapture

echo ""
echo "=== [2/3] Cross-Compile Windows x86_64 Release EXE (PadTune.exe) ==="
cargo build --release --target x86_64-pc-windows-gnu

EXE="$PROJ/target/x86_64-pc-windows-gnu/release/PadTune.exe"
mkdir -p "$PROJ/dist"
cp -f "$EXE" "$PROJ/dist/PadTune.exe"

echo ""
echo "=== [3/3] PE Header, Embedded Icon/Version Resource & Zero-External-DLL Verification ==="
"$PY" - "$EXE" <<'PYEOF'
import os, sys, hashlib, pefile

exe = sys.argv[1]
pe = pefile.PE(exe)
size = os.path.getsize(exe)
sha = hashlib.sha256(open(exe, "rb").read()).hexdigest()
print(f"EXE Path  : {exe}")
print(f"File Size : {size:,} bytes ({size / (1024 * 1024):.2f} MiB)")
print(f"SHA256    : {sha}")
print(f"Machine   : 0x{pe.FILE_HEADER.Machine:04X} (x86_64=0x8664)")
print(f"Subsystem : {pe.OPTIONAL_HEADER.Subsystem} (2=WINDOWS_GUI)")

dll_map = {}
for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    name = entry.dll.decode("ascii", errors="replace").lower()
    dll_map[name] = dll_map.get(name, 0) + len(entry.imports)

print(f"\nUnique Imported DLLs ({len(dll_map)}):")
for dll in sorted(dll_map):
    print(f"  - {dll:<34s} ({dll_map[dll]} imports)")

forbidden_substrings = ("libgcc", "libwinpthread", "libstdc++", "mingw", "python", "vcruntime", "msvcp")
bad = [d for d in dll_map if any(sub in d for sub in forbidden_substrings)]
assert not bad, f"Unexpected external DLL dependencies: {bad}"
assert pe.FILE_HEADER.Machine == 0x8664, "Binary is not x86_64"
assert pe.OPTIONAL_HEADER.Subsystem == 2, "Binary is not WINDOWS_GUI (console would appear)"

# Confirm embedded icon (RT_ICON=3, RT_GROUP_ICON=14) & version info (RT_VERSION=16)
res_ids = []
if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
    for e in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        res_ids.append(e.id)
print(f"\nEmbedded PE Resource Type IDs: {res_ids}")
assert 3 in res_ids and 14 in res_ids, "Missing embedded RT_ICON / RT_GROUP_ICON!"
assert 16 in res_ids, "Missing embedded RT_VERSION!"

# Print ProductName & FileVersion from RT_VERSION
for fi in getattr(pe, "FileInfo", []):
    for st in fi:
        if hasattr(st, "StringTable"):
            for tbl in st.StringTable:
                for k, v in tbl.entries.items():
                    print(f"  {k.decode(errors='replace'):<18s}: {v.decode(errors='replace')}")

print("\n[PASS] Single-file PadTune.exe (v4.5.0) verified: Icon + VersionInfo + ZERO external DLLs!")
PYEOF
