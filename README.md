# PadTune — GameSir T3 Pro 增强固件与控制端（Rust + egui 版）

## V4.5 更新内容

1. **新增：原厂低电量顶部灯带红灯警示闪烁独立开关（固件 Hook 10 + GUI 开关 + 实时触发状态提示）**：
   - **根因定位**：通过逆向原厂固件电池监控与 RGB 状态机发现，当非充电状态下平滑滤波电压 `b[g+836] ≤ 1725`（即 `≤ 3.450 V`，在静置约 15%~16%、大震动或无线瞬态压降下往往更早触发）时，原厂固件会置位 `b[g+820] = 1`，并在 `0x01C54C` 处周期性（约每 20.3 秒）调用 `rgb_fill_helper(layer=0, region=4, enable=1, 0x00FF00)`，强制让顶部 5 颗 RGB 灯带红灯双闪。
   - **固件级可控拦截**（已编入新版 `GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe`，代码洞 `1652 / 2080 B`，余 `428 B`，原厂 PE 与数字签名原封不动，旧版 Flash VM ID 45 配置 100% 自动无缝兼容）：
     - 在 `CustomCfg.flags` 分配 `bit 4 (0x10)` 作为 **`low_bar_en`**（**默认关闭**，升级自 v4.1 刷入后自动默认关闭且保留全部原有 Flash 配置）。
     - 新增 **Hook 10 (`0x01C54C` → `hook_low_batt_bar_check`)**：关闭时清零红闪相位计数器 `h[g+374]` 并返回 `0`，下一帧（~32.45 ms）即刻恢复正常灯效，无残留红灯；开启时 100% 还原原厂低电红灯双闪行为。
     - **完全保留 3.33 V 硬件安全关机保护**：仅屏蔽低电警示灯带动画，绝不干涉 `b[g+664]`（`≤ 3.328 V` 连续 10 次采样自动安全关机）与 4 颗电量指示灯的自定义 `< T1` 低电闪烁提示。
     - 在 `0x06F1/0x06F2` 回包 `status_bits` 空闲位 `bit 7 (0x80)` 实时上报原厂低电触发状态（`b[g+820] != 0`）。
   - **GUI 控制端升级（PadTune v4.5.0）**：
     - 在「顶部灯带与全局 RGB 亮度」卡片新增 **「低电量时启用原厂顶部灯带红灯警示闪烁」** 复选框（紧邻原厂充电灯带开关，支持内存实时预览、一键写入 Flash 与恢复默认重置）。
     - 当手柄处于 `≤ 3.45 V` 原厂低电触发区间时，开关旁自动亮起实时状态徽章（`原厂低电已触发 · 已屏蔽` 或 `低电警示触发中`），所见即所得。
     - 新增协议位宽与表单未保存状态追踪单元测试，并扩展无头多尺寸布局几何单元测试（覆盖 `1360×820` → `360×340` 全尺寸 0 越界、0 消失）。
2. **继承 V4.1 全部特性**：
   - 固件级 4 颗电量指示灯全节点 **±2% 双向滞回 + 约 1.56 秒（48 ticks）连续确认防抖**（覆盖 `T1 / T2 / T3 / T4 / 100%`，开机关机/插拔充电/调参即时生效）。
   - 自顶向下显式宽度预算与全自动单/双栏响应式布局（≥ `860pt` 双栏，`< 860pt` 单列居中）。
   - 全局 RGB 0%~100% 无级亮度调节、动态软件满电钳位电压（3.90 V ~ 4.25 V，默认 4.15 V）、5 段阈值可视化色带、双电量仪表卡片对照、原生 Win32 系统托盘图标（基于 Lucide `gamepad-2`）与 4 秒恢复默认二次确认。

## 下载与发布附件（GitHub Releases）

本仓库仅托管控制端 Rust 源码、图标资产与 GitHub Actions CI/Release 构建配置；预编译产物与增强版固件升级器请在 **[GitHub Releases](https://github.com/CrestfallenStars/PadTune/releases)** 获取：

| 发布附件 | 说明 |
|---|---|
| `PadTune.exe` | **Windows 64 位单文件免安装控制端**（`WINDOWS_GUI` 无黑框，内嵌多尺寸手柄图标与版本信息，零外部 DLL 依赖，由 GitHub Actions 自动编译并校验） |
| `PadTune_v4.5.0_win64.zip` | 包含 `PadTune.exe` 与 `README.md` 的 Windows 64 位发布压缩包 |
| `GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe` | **Option B v4.5 增强版固件升级器（含 Hook 10 原厂低电警示灯带开关 + v4.1 全节点电量灯滞回防抖）**（原厂 PE 与数字签名原封不动） |
| `SHA256SUMS.txt` | 各发布附件的 SHA-256 校验和清单 |

## Windows 使用说明

1. **刷入 v4.5 增强固件**：有线连接手柄，按住 `HOME + X + Y` 约 3 秒进入升级模式，运行 Release 附件中的 `GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe` 完成刷写（此前保存在手柄 Flash 内的配置会自动保留，且原厂低电红灯警示默认处于关闭状态）。
2. 通过 **2.4G 接收器（PID=0x103E）** 或 **有线 USB** 连接手柄；请先关闭官方 *GameSir Connect* 以免占用 Vendor HID 通道。
3. 双击运行 `PadTune.exe`，在「顶部灯带与全局 RGB 亮度」卡片即可随时勾选/取消 **「低电量时启用原厂顶部灯带红灯警示闪烁」**，支持「仅内存实时预览」或「应用并保存到手柄 Flash」。

## 开源图标致谢

- 应用与系统托盘手柄图标基于 **[Lucide Icons](https://lucide.dev/)** 的 `gamepad-2`（[ISC License](https://github.com/lucide-icons/lucide/blob/main/LICENSE)）。

## 从源码重新编译（Linux 交叉编译 Windows 64 位）

在 Ubuntu / Debian 上安装交叉编译依赖（注意使用 `win32` 线程模型以避免引入 `libwinpthread-1.dll`）：

```bash
sudo apt-get update && sudo apt-get install -y gcc-mingw-w64-x86-64-win32 binutils-mingw-w64-x86-64 python3-pefile
rustup target add x86_64-pc-windows-gnu
```

然后在仓库根目录运行单元测试、交叉编译与 PE 零外部 DLL 校验：

```bash
./build_windows.sh
```
