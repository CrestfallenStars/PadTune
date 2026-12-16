**English | [简体中文](README_ZH.md)**

# GameSir T3 Pro / Tarantula Pro — Custom Firmware & Control Toolkit

Custom firmware (`v4.5`) and bilingual desktop control utility (`v4.6`) for **GameSir T3 Pro / Tarantula Pro** controllers (`G560159` / JieLi `AC695X` `BR23`), built from zero via full binary reverse engineering.

---

## Key Features

- **4-LED Battery Percentage Gauge**: Converts the 4 blue channel LEDs into a customizable battery level meter (toggleable ON/OFF, reversible drain direction, custom thresholds `T1–T4`, configurable charging/low-battery blink dividers, built-in `±2%` hysteresis & ~1.56s debounce).
- **Dynamic Power & Idle Timers**: Override fixed OEM timeouts with `0` (Never) or `1–600` minutes for wireless auto-sleep and wired RGB idle-off (32-bit counter).
- **Stepless Global RGB Dimming (0–100%)**: Linearly scales all 13 WS2812 RGB LEDs without affecting the 4 GPIO battery indicators.
- **Configurable Full-Charge Voltage Clamp (`3.90 V – 4.25 V`)**: Prevents premature `100%` readout caused by the stock `4.06 V` ceiling (default `4.15 V`).
- **Top Lightbar Toggles**: Independently suppress the stock charging lightbar blink and the stock `≤ 3.45 V` low-battery red flash warning (Hook 10), while preserving `3.33 V` hardware safety cutoff.
- **Live USB & 2.4G Wireless Control**: Custom Vendor HID protocol (`0x06F1` / `0x06F2`) persisted to Flash `VM ID 45`, with a zero-DLL standalone Windows GUI (`EN / 中文` live toggle + system tray).

---

## Usage

### 1. Download
Grab the latest release from **[GitHub Releases](https://github.com/CrestfallenStars/gamesir-t3pro-tarantula-pro-toolkit/releases)**:
- `GDF-G560159.G_For_T3P_V2.06._5FFD_V1.0_241112.exe` — CI-built v4.5 custom firmware updater (or inside the `.zip` bundle)
- `PadTune.exe` — Bilingual standalone Windows 64-bit control utility

### 2. Flash Custom Firmware (Required Once)
1. Close official **GameSir Connect** or any software accessing the controller.
2. Connect the controller via **wired USB**.
3. Hold **`HOME + X + Y`** together — **watch the 4 channel LEDs and wait until ONLY the two middle LEDs light up, then release**. (The controller enters ISP/firmware update mode.)
4. Run `GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe` from a normal local folder (e.g. Desktop or `D:\`) and click **Update Firmware**.

> **Factory Recovery**: To revert to 100% stock OEM firmware at any time, enter the same ISP mode and run [`firmware/stock/GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe`](firmware/stock/GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe).

### 3. Configure & Monitor
1. Connect via **2.4G dongle (`PID=0x103E`)** or **wired USB** (keep *GameSir Connect* closed).
2. Launch `PadTune.exe` (switch `EN / 中文` in the top-right bar anytime):
   - **Preview in RAM**: Instant live test without touching Flash.
   - **Apply & Save to Flash (`Ctrl+S`)**: Persists settings across power cycles.

---

## Repository Structure

| Path | Purpose |
|---|---|
| [`firmware/`](firmware/) | Reproducible v4.5 firmware pipeline (`src/cave_v45.s`, `build_firmware.py`), stock v2.06 updater (`stock/`), `pi32v2isa` assembler/linker/disassembler (`tools/`), stock extractor (`extract_stock.py`), HID probe (`probe_hid.py`), and legacy RE scripts (`legacy/`) |
| [`gui/`](gui/) | Bilingual Rust + `eframe` (`egui`) Windows GUI source (`src/`), icons/version resource (`assets/`), and cross-compile script (`build_windows.sh`) |
| [`docs/`](docs/) | Full technical & RE documentation ([`DEVELOPMENT.md`](docs/DEVELOPMENT.md) / [`DEVELOPMENT_ZH.md`](docs/DEVELOPMENT_ZH.md) + historical notes in [`docs/archive/`](docs/archive/)) |
| [`scripts/`](scripts/) | Prototype Python/Tkinter HID control tool (`t3pro_control_gui.py`) |

---

## Development & Building from Source

### Build the v4.5 Firmware Updater (Python 3.10+, Zero Third-Party Deps)
```bash
python firmware/build_firmware.py --out-dir firmware/out --verify-baseline
```
Extracts stock code, assembles `firmware/src/cave_v45.s`, patches all 12 hook sites, recalculates all container CRCs, and verifies deterministic SHA-256 parity across `cave`, `app_area`, `flash.bin`, and `embedded_blob.bin`.

Extract stock layers & full `pi32v2` disassembly when developing new hooks:
```bash
python firmware/extract_stock.py
```

### Build the Windows Control Tool (Linux → Windows x64 Cross-Compile)
```bash
sudo apt-get update && sudo apt-get install -y gcc-mingw-w64-x86-64-win32 binutils-mingw-w64-x86-64 python3-pefile
rustup target add x86_64-pc-windows-gnu
cd gui && ./build_windows.sh
```

---

## Future Development & Suggestions

- **Unused Code Cave Headroom**: `tone/paired.wtg` still has **428 bytes** free (`1652 / 2080 B`), and adjacent speakerless `tone/*.wtg` slots (`record.wtg`, `rtc.wtg`, `pc.wtg`) offer **3,990+ extra bytes** inside the XIP decryption window.
- **Forward-Compatible Flash Storage**: `CustomCfg` (`VM ID 45`, 24 bytes) reserves bytes `+16..+21` (`reserved[6]`) and `flags` bits `5–7` for new options without invalidating existing user Flash configs.
- **Ideas for Next Features**:
  - Per-channel / custom RGB color presets or low-battery breathing curves via `rgb_fill_helper` (`0x01013E`).
  - Stick deadzone / trigger curve or hardware turbo/macro hooks stored in `reserved[6]`.
  - Native Linux (`hidraw`) / macOS (`IOHIDManager`) transport backend in `gui/src/hid.rs`.

See [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) for the complete memory map, hook table, HID protocol spec, and step-by-step extension guide.

---

## Credits & Disclaimer

- Application & tray icon based on [Lucide Icons](https://lucide.dev/) `gamepad-2` (ISC License).
- `pi32v2isa` assembler/linker/disassembler by Julius Vitkauskas ([`firmware/tools/README_pi32v2isa.txt`](firmware/tools/README_pi32v2isa.txt), MIT-0).
- Custom firmware is provided as-is; always keep the stock updater in `firmware/stock/` for recovery.
