**[English](README.md) | 简体中文**

# GameSir T3 Pro / Tarantula Pro（九尾狐）增强固件与控制工具套件

针对 **GameSir T3 Pro / Tarantula Pro（九尾狐）** 手柄（`G560159` / 杰理 `AC695X` `BR23`）从零逆向开发的 **增强版固件 (`v4.5`)** 与 **双语桌面控制工具 (`v4.6`)**。

---

## 核心功能

- **4 颗指示灯电量百分比显示**：将 4 颗蓝色通道灯改造为可自定义的电量格数指示（可随时开关恢复原厂通道灯、支持掉电方向反转、自定义 `T1–T4` 百分比阈值、独立调节充电/低电闪烁分频，固件内置 `±2%` 滞回与约 1.56 秒消抖防抖）。
- **动态休眠与息灯定时**：解除原厂固定超时限制，支持 `0`（永不）或 `1–600` 分钟自由设置无线自动休眠与有线 RGB 息灯（32 位计数器）。
- **全局 RGB 无级调光（0–100%）**：线性缩放全部 13 颗 WS2812 RGB 灯珠亮度，4 颗独立 GPIO 电量指示灯不受影响。
- **可调满电钳位电压（`3.90 V – 4.25 V`）**：解决原厂 `4.06 V` 钳位导致充电过早显示 `100%` 的问题（默认 `4.15 V`）。
- **顶部灯带独立开关**：支持分别屏蔽原厂充电灯带闪烁与 `≤ 3.45 V` 低电量红灯警示双闪（Hook 10），同时完整保留 `3.33 V` 硬件安全关机保护。
- **USB / 2.4G 实时调参与持久化**：通过自定义 Vendor HID 协议（`0x06F1` / `0x06F2`）实时预览并写入手柄 Flash `VM ID 45`；控制端为单文件零依赖 Windows 程序（支持顶栏 `中文 / EN` 一键切换与系统托盘）。

---

## 使用方法

### 1. 下载发布包
前往 **[GitHub Releases](https://github.com/CrestfallenStars/gamesir-t3pro-tarantula-pro-toolkit/releases)** 下载最新版本：
- `GDF-G560159.G_For_T3P_V2.06._5FFD_V1.0_241112.exe` — CI 自动编译的 v4.5 增强版固件升级器（亦包含在 `.zip` 压缩包内）
- `PadTune.exe` — 中英双语单文件免安装 Windows 64 位控制工具

### 2. 刷入增强固件（首次使用刷一次即可）
1. 先退出官方 **GameSir Connect** 或其他占用手柄 HID 通道的软件。
2. 用 **有线 USB** 将手柄连接至电脑。
3. 同时按住 **`HOME + X + Y`** 组合键，**看到 4 颗通道指示灯变成只有中间两颗亮起后再松手**（此时手柄进入 ISP 固件升级模式）。
4. 将固件升级器放在普通本地目录（如桌面或 `D:\`），双击运行 `GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe` 并点击 **Update Firmware** 完成刷写。

> **恢复原厂固件**：如需回退 100% 原厂出厂固件，按同样方式进入升级模式，运行仓库内的 [`firmware/stock/GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe`](firmware/stock/GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe) 即可。

### 3. 实时配置与状态监控
1. 通过 **2.4G 接收器（`PID=0x103E`）** 或 **有线 USB** 连接手柄（请关闭官方 *GameSir Connect*）。
2. 双击运行 `PadTune.exe`（右上角可随时切换 `EN / 中文`）：
   - **仅内存实时预览**：立即生效且不写 Flash，方便边调边看灯效。
   - **应用并保存到手柄 Flash (`Ctrl+S`)**：约 1 秒内永久写入手柄 Flash，断电不丢失。

---

## 仓库目录结构

| 目录 | 说明 |
|---|---|
| [`firmware/`](firmware/) | 可复现 v4.5 固件构建管线（`src/cave_v45.s`、`build_firmware.py`）、原厂 v2.06 升级器（`stock/`）、`pi32v2isa` 汇编/链接/反汇编工具（`tools/`）、原厂镜像提取器（`extract_stock.py`）、HID 探测脚本（`probe_hid.py`）与历史逆向脚本（`legacy/`） |
| [`gui/`](gui/) | 双语 Rust + `eframe` (`egui`) Windows 控制端源码（`src/`）、图标与版本资源（`assets/`）及交叉编译脚本（`build_windows.sh`） |
| [`docs/`](docs/) | 完整逆向工程与二次开发文档（[`DEVELOPMENT_ZH.md`](docs/DEVELOPMENT_ZH.md) / [`DEVELOPMENT.md`](docs/DEVELOPMENT.md) 及历史归档 [`docs/archive/`](docs/archive/)） |
| [`scripts/`](scripts/) | 早期 Python / Tkinter 原型控制脚本（`t3pro_control_gui.py`） |

---

## 开发与从源码构建

### 构建 v4.5 固件升级器（Python 3.10+，零第三方依赖）
```bash
python firmware/build_firmware.py --out-dir firmware/out --verify-baseline
```
脚本会自动从原厂 EXE 解出镜像、汇编链接 `firmware/src/cave_v45.s`、打入全部 12 处 Hook、重算容器逐级 CRC-16，并校验 `cave` / `app_area` / `flash.bin` / `embedded_blob.bin` 的 SHA-256 与基线 100% 一致。

如需提取原厂二进制镜像与全量 `pi32v2` 反汇编进行二次开发：
```bash
python firmware/extract_stock.py
```

### 构建 Windows 控制端（Linux 交叉编译 Windows x64）
```bash
sudo apt-get update && sudo-apt-get install -y gcc-mingw-w64-x86-64-win32 binutils-mingw-w64-x86-64 python3-pefile
rustup target add x86_64-pc-windows-gnu
cd gui && ./build_windows.sh
```

---

## 后续开发与扩展建议

- **充裕的代码洞空间**：当前 `tone/paired.wtg` 仍剩余 **428 字节**（`1652 / 2080 B`），同在 XIP 硬件解密窗口内的闲置语音文件（`record.wtg`、`rtc.wtg`、`pc.wtg`）还可提供 **3,990+ 字节** 扩展空间。
- **向后兼容的持久化结构**：`CustomCfg`（`VM ID 45`，24 字节）预留了 `+16..+21`（`reserved[6]`）与 `flags` `bit 5–7`，新增选项不会破坏既有用户的 Flash 配置。
- **可探索的后续方向**：
  - 基于 `rgb_fill_helper` (`0x01013E`) 扩展自定义静态 RGB 配色或低电呼吸灯效。
  - 利用 `reserved[6]` 增加摇杆死区/曲线微调、按键连发或宏开关等固件级参数。
  - 在 `gui/src/hid.rs` 补充 Linux (`hidraw`) / macOS (`IOHIDManager`) 原生 HID 传输后端。

完整的内存地图、Hook 点位表、HID 协议规范与二次开发步骤请参阅 [`docs/DEVELOPMENT_ZH.md`](docs/DEVELOPMENT_ZH.md)。

---

## 致谢与声明

- 应用与系统托盘图标基于 [Lucide Icons](https://lucide.dev/) `gamepad-2`（ISC License）。
- `pi32v2isa` 汇编器/链接器/反汇编器作者 Julius Vitkauskas（[`firmware/tools/README_pi32v2isa.txt`](firmware/tools/README_pi32v2isa.txt)，MIT-0）。
- 自定义固件存在一定风险，请妥善保留 [`firmware/stock/`](firmware/stock/) 下的原厂升级器以便随时恢复。
