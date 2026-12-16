# 2026-12-06 固件补丁 + GUI v2.1.1 说明

一句话：固件不再用"电量百分比到 100%"判满电（只认硬件满电标志）；GUI 的软件估算不再被虚高电压拉到 100%。

---

## A. 固件补丁

### 现象
充电到较高电量时，第 4 颗指示灯"闪一下就常亮"；GUI 两个百分比同时显示 100，拔线后实际还差约 10%。

### 根因（从已刷入的 v2 固件反汇编得到）
代码洞位于 `tone/pc.wtg`（app 区偏移 `0x638B8`）：

```
063b80  r1 = 712
063b84  r1 = b[r15+r1] (u)     ; 硬件满电标志 g+712
063b88  if (r1 != 0) goto 6    ; 硬件满 → 常亮
063b8a  r1 = 100
063b8c  if (r0 < r1) goto 4    ; pct < 100 才闪烁
063b90  r6 = 4                 ; 否则 4 颗全亮
```

CV 阶段电压被钳在 4.06 V，电压映射的 pct 先到 100，电池仍在吸电 → 提前判满。

### 改动
- 唯一功能改动：`0x63B8A` 处 `r1 = 100` → `r1 = 101`（机器码 `59 24` → `59 25`）。
  pct 最大 100，`r0 < 101` 恒成立 → 只有硬件满电标志能让 4 颗常亮。
- 连带重算（已逐字节审计）：
  - `0x5BA28..2B`：`pc.wtg` 表项 hdr/data CRC
  - `0x5B6C8..CB`：tone 目录 hdr/data CRC
- tone 区域之外零改动；exe 大小与 v2 原版一致（6,958,804）。

### 验证
- 用官方 exe + v2 的 app 区走同一套打包流程，可**逐字节复现** v2 原版 exe（`equal=True`），说明打包流程与 v2 一致。
- 全链路 CRC 校验通过（PE 前缀/ blob / jl_isd.fw / update_.ufw / flash.bin / app.bin）。
- 升级器实测进入 `Adaptor F/W Update Tool V1.1`，Version 正常解析。

### 产物
```
.\build_root\firmware_build\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe
6,958,804 字节
sha256 9a9432ec523c4139a11ab66d8bb155a201353db6304610b734d192f90311fb2a
```

### 刷写
手柄有线连接 → 按住 `HOME+X+Y` 约 3 秒进升级模式 → 运行上面的 exe → Update Firmware。

### 回退
```
.\build_root\rust_v2\firmware\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe
sha256 41e599aee1781df484007e2207f72b5c93adf0ac08f008c75172a361feb4c674
```

### 重要注意事项（实测）
1. **必须从普通目录运行**（N 盘、桌面等）。放在 DSH 会话工作区 `...\default-workspace\` 下运行时，
   升级器会降级成"手动模式 + OFFLINE"。同样的文件放到 N 盘即恢复 Adaptor 模式。
2. **文件名不影响模式**：改成任意名字（放在普通目录）仍是 Adaptor 模式；Version 一栏可能显示为空。
3. `Device Status: OFFLINE` 只是手柄没插，不是故障。

---

## B. GUI v2.1.1

### 改动
```rust
// src/t3pro_control_gui_rs_source/src/app.rs, SocEstimator::update
- if full || hw_pct >= 100 { value = 100.0; }
+ if full { value = 100.0; } else { value = value.min(99.0); }
```
- 软件估算只在**固件硬件满电标志**置位时才到 100%，否则封顶 99%。
- 参数 `hw_pct` 改名 `_hw_pct`（不再参与判满）。
- 界面说明文字同步改为「充满（固件硬件满电标志）时 4 颗常亮不闪」。

### 实测
连手柄（2.4G，PID 0x103E）时：硬件显示 `100% (4.11 V)`，软件估算显示 `99%`。

### 产物
```
.\build_root\rust_v2\release\v2.1.1\t3pro_control_gui.exe
3,387,904 字节
sha256 8fafdb46d6c66c03d87049a5b694a1c0a9bc03f15e7a0a9c6295a0a99bdcbe3e
```

### 版本
git `tag v2.1.1`（commit `4fc85e8`）。历史版本 `release\v2.0.0`（`c2cf1b8d…`）、`release\v2.1.0`（`6a8f9aad…`）可直接回退。

### 重编译
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build_root\rust_v2\rebuild.ps1 -Commit
```
脚本会：镜像源码 → MinGW 编译 → 写入 `release\v<版本>\` → 重算 SHA256 → `git add -A` + 提交 + 打标签。

---

## C. 待观察
真正充满时，软件估算应从 99% 跳到 100%（依赖 `g+712` 置位）。
若充满后仍停在 99%，说明原厂满电标志没有置位，需再放宽判据（例如"硬件标志或电压顶格持续 N 分钟"）。

---

## D. 相关文件

| 用途 | 路径 |
|---|---|
| 补丁固件（刷写用） | `.\build_root\firmware_build\GDF-G560159(...)_241112.exe` |
| 固件原版（回退用） | `.\build_root\rust_v2\firmware\` |
| GUI 当前版本 | `.\build_root\rust_v2\release\v2.1.1\t3pro_control_gui.exe` |
| GUI 源码 | `.\build_root\rust_v2\src\t3pro_control_gui_rs_source\` |
| 固件逆向工作区 | `.\firmware\legacy\` |
| 补丁生成脚本 | `.\build_root\firmware_build\scripts\patch_v2_full.py` |
| 补丁审计脚本 | `.\build_root\firmware_build\scripts\audit_v2_patch.py` |

---

## E. 追加：全局 RGB 亮度档（GUI v2.2.0 + 固件第四补丁）

固件在满电补丁之外再打三处小改，共 18 字节（含 CRC）：

| 地址 | 原 | 新 | 作用 |
|---|---|---|---|
| `0x63A9C` 钩子 | `r1 = 1` / `if(bit3) r1 = 0` | `r1 = r2 >> 4` | 亮度档取自 flags 高 4 位 |
| `0x638E8` | `r0 = r0 & 0xF` | `r0 = r0 & 0xFF` | 放开高 4 位 |
| `0x63976` 出厂默认 | `r0 = 1` | `r0 = 17`（0x11） | 默认 50% |

档位：0=100%、1=50%（默认）、2=25%、3=12.5%、4=6.2%。
4 颗蓝色电量指示灯是 GPIO 开关，**不可调光**；可调的是 13 颗 WS2812（含顶部灯带）。

- 固件产物：`firmware_build\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe`
  sha256 `e9e5a6b0fc091749…`；同目录 `_prev_fullcharge_only.exe` 是只带满电补丁的上一版
- 生成脚本：`firmware_build\scripts\patch_v2_brightness.py`
- GUI v2.2.0：`全局 RGB 亮度` 五档按钮，取代原「解锁 100%」复选框；「恢复增强版默认」会把亮度复位到 50%
- 协议长度未变（flags 本来就在 SET/回包中）；**旧固件会裁掉高 4 位**，此时亮度恒为 50%
