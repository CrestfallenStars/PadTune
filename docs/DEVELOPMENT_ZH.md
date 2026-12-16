**[English](DEVELOPMENT.md) | 简体中文**

# GameSir T3 Pro / Tarantula Pro（九尾狐）逆向工程与二次开发指南

本文档完整记录针对 **GameSir T3 Pro / Tarantula Pro（九尾狐）** 手柄（`G560159` / 杰理 `AC695X` `BR23`）从零逆向得出的硬件内存地图、容器封包格式、v4.5 增强固件架构、自定义 HID 协议及后续扩展指南。

早期逐步逆向分析笔记与版本变更历史归档于 [`archive/`](archive/)。

---

## 1. 硬件与 USB / HID 标识

| 项目 | 参数 |
|---|---|
| 主控芯片 / 架构 | **杰理 AC695X**（`BR23`，`pi32v2` 指令集） |
| SPI Flash | 1 MB（`0xFF000`），JLFS v2，支持 `JL_SFCENC` 硬件实时 XIP 解密 |
| 固件入口地址 | `VA = 0x1E000C0`（`app_area + 0xC0`） |
| USB VID | `0x3537` |
| USB PID | 有线模式：`0x1050` · 2.4G 接收器：`0x103E` |
| Vendor HID 通道 | `UsagePage >= 0xFF00`（优先 `0xFFA0`），OUT 报告 `0x07`（32 B）/ IN 报告 `0x06`（64 B） |
| ISP 固件升级模式 | 有线连接手柄后按住 **`HOME + X + Y`**，**看到 4 颗通道灯变成只有中间两颗亮起后再松手** |

---

## 2. 官方升级器 5 层容器结构

每一层均采用 **CRC-16/XMODEM**（多项式 `0x1021`，初值 `0x0000`），任意一处校验错误都会导致升级器降级或拒绝刷写：

1. **Windows PE + Authenticode 签名段（`[0x000000 .. 0x516FA0)`）**
   - 原厂升级器 PE 与数字签名位于 `0x516FA0` 之前（`SecurityDir.VA 0x515A20 + Size 0x1580`）。
   - Overlay 格式（自 `0x516FA0` 起）：`BE_u32(解压后长度) + zlib.compress(embedded_blob.bin, 9)`。
   - **严禁改动 `0x516FA0` 之前的任何字节**，可确保 Windows 数字签名始终有效。
2. **`embedded_blob.bin`（`JL_PACKAGE_ZIP`，1,763,328 字节）**
   - 头（`0x20` B）：`u16 hdr_crc`、`u16 tbl_crc`、`u32 count=6`、`u32 total_size`。
   - 6 个成员（每项 `0x210` B）：`data\bt_update_.bin`、`data\config.ini`、`data\isd_config.ini`、`data\jl_isd.fw`、`data\update_.ufw`、`tail.bin`。
   - `data\config.ini` 中配置 `[Firmware] value=jl_isd.fw`，构建脚本会同步更新 `jl_isd.fw`、`update_.ufw` 与 `bt_update_.bin`。
3. **`jl_isd.fw` 与 `update_.ufw`（`jl_fw` 容器）**
   - `0x40` 头 + `8 × 0x50` 目录项通过 `xcode_raw(..., key)` 加扰（`jl_isd.fw` 用 `0xA80F`，`update_.ufw` 用 `0xFFFF`）。
   - 成员 `[0]` 即为 `flash.bin`（`0x67000` = `421,888` 字节）。
4. **`flash.bin` 与硬件 XIP 加密（`JL_SFCENC`）**
   - `app_area.bin` 位于 `flash[0x3020 .. 0x3020 + 0x63E38]`（`409,144` 字节），采用 32 字节分块 LFSR 流密码（`seed0 = 0xA80F`，`seed_k = seed0 ^ (k * 8)`）。
   - `uboot` 启动后将 `app_area` 线性映射至虚拟地址 **`VA = 0x1E00000 + area_off`**，并对 `VM`（`0x0F6000`）以下区域自动开启透明 XIP 硬件解密。
5. **`app_area.bin` 内部结构**
   - `0x00000..0x00020`：`app_area_head`（`dcrc` 覆盖 `0x00020..0x5B6C8`）
   - `0x00020..0x00040`：`app.bin` 目录项（`dcrc` 覆盖 `0x000C0..0x5B358`）
   - `0x000C0..0x54E94`：`app_code.bin`（`.text` + `.rodata`，`VA = 0x1E000C0 + code_off`）
   - `0x54E94..0x5B358`：`.data` 初始化映像（开机拷贝到 SRAM `0x0000..0x64C4`，**切勿当作代码洞**）
   - `0x5B6C8..0x63E38`：杰理音箱 SDK 遗留的 `tone/*.wtg` 语音提示目录（手柄无扬声器，代码零引用，且完全处于 XIP 硬件解密窗口内）。

---

## 3. SRAM 布局、主结构体 `g` 与硬件映射

### 3.1 SRAM 分布
- `.data`：`0x0000 .. 0x64C4`（含 `state2 = 0x4800 / 18432`）
- `.bss`：`0x6D40 .. 0x160E8`
  - 主全局结构体 `g = 0x6EC0 (28352)`（主循环 `0x18eee` 常驻 `r15`，HID 处理 `0x10272` 常驻 `r5`）
- 原厂堆区 1 结束于 `0x2BF00`（`179968`，中断向量表起始处）。
- **自定义静态 SRAM 区（`CUSTOM_RAM = 0x2BE80 / 179840`，128 字节）**：通过将 `code+0x049B72` 的堆上限从 `179968` 改为 `179840` 干净切出。

### 3.2 主结构体 `g`（`0x6EC0 / 28352`）关键偏移

| 偏移 | 类型 | 含义 |
|---|---|---|
| `g + 10` | `u8` | 无线已连接标志 |
| `g + 51` | `u8` | 休眠状态（非 0 表示处于休眠） |
| `g + 59` | `u8` | 正在充电标志 |
| `g + 84` | `u8` | 灯光状态：`0`=关机/待机，`1`=正常活跃，`2`=关机/底座充电灯带模式 |
| `g + 94` | `u8` | 实时电池百分比（`0..100%`） |
| `g + 95` | `u8` | 原厂灯光模式 |
| `g + 148` | `u8` | USB 有线模式标志 |
| `g + 152` | `u8` | 无线连接稳定标志（配对/回连期间为 `0`） |
| `g + 187` | `u8` | 7 颗分立指示灯位掩码（4 颗蓝色通道灯掩码为 `0x6C`：`0x04, 0x08, 0x20, 0x40`） |
| `g + 272` | `u16` | 原厂有线待机息灯计数器（已被 32 位 `CUSTOM_RAM+36` 取代） |
| `g + 308` | `u16` | 延迟写入 Flash VM 倒计时（每 `~16.225 ms` 减 1） |
| `g + 374` | `u16` | 原厂低电红灯双闪相位计数器 |
| `g + 660` | `u8` | 关机/模式切换中标志 |
| `g + 696` | `u8` | 有线 RGB 待机息灯激活标志 |
| `g + 700` | `u32` | 无线无操作休眠计数器（`~97.352 ms/tick`，`616` ticks ≈ 1 分钟） |
| `g + 712` | `u8` | 硬件满电标志（`1` = 已充满） |
| `g + 776` | `u8` | 无线活跃/配对请求标志 |
| `g + 820` | `u8` | 原厂低电量顶部红灯警示触发标志（`b[g+836] <= 1725` 即 `≤ 3.45 V`） |
| `g + 836` | `u32` | 平滑滤波电池 ADC 电压（单位 `mV / 2`，如 `2075` = `4.150 V`） |
| `g + 844` | `u8` | 产测全灯常亮标志 |
| `g + 868` | `u8` | RGB 刷新使能标志 |
| `g + 1032` | `u8` | USB 有线连接标志 |
| `g + 2252` | `u8[32]` | HID TX 应答缓存（`+0=0x5A`, `+1=len`, `+2..=cmd+payload`） |
| `g + 3852` | `u8[32]` | HID RX 接收缓存（`+0=0x07`, `+1=len`, `+2..=cmd+payload`） |

### 3.3 关键原厂函数符号（`VA = 0x1E000C0 + code_off`）
- `syscfg_read = 0x048BD0`、`syscfg_write = 0x048CA8`（原厂已用 VM ID `6,7,35..41`；增强版占用 **`VM ID 45`**）
- `flash_lock = 0x00B408`、`flash_unlock = 0x00B414`
- `save_vm_41 = 0x0100E4`、`rgb_fill_helper = 0x01013E`、`chg_lightbar_set = 0x0180BA`
- `is_wireless_conn = 0x00A802`、`hid_unknown_cont = 0x0105B0`、`hid_send_reply = 0x0111DA`

---

## 4. v4.5 增强固件架构

### 4.1 代码洞与扩展空间（`app_area.bin` `tone/*.wtg`）

| 槽位 | `area_off` | VA | 总容量 | v4.5 状态 |
|---|---|---|---|---|
| **`tone/paired.wtg`** | `0x0616A8` | `0x1E616A8` | `2,080 B` | **已用 `1,652 B`（剩余 `428 B`）** |
| `tone/record.wtg` | `0x062E88` | `0x1E62E88` | `1,260 B` | 空闲（可供扩展） |
| `tone/rtc.wtg` | `0x063378` | `0x1E63378` | `1,330 B` | 空闲（可供扩展） |
| `tone/pc.wtg` | `0x0638B8` | `0x1E638B8` | `1,400 B` | 空闲（可供扩展） |

### 4.2 全部 12 处 Hook 点位（`app_code.bin` 偏移）

| # | `code_off` | 长度 | 符号 | 功能 |
|---|---|---|---|---|
| 1 | `0x049B72` | 6 B | *(内联修改)* | 堆上限缩至 `0x2BE80`，保留 128 B `CUSTOM_RAM` |
| 2 | `0x007B90` | 4 B | `hook_boot_load` | 开机加载并校验 `VM ID 45`（无效则回退默认） |
| 3 | `0x01A762` | 4 B | `hook_deferred_save` | 主循环在 `flash_lock` 保护下延迟写回 `VM ID 45` |
| 4 | `0x0105AA` | 6 B | `hook_hid_cmd` | 拦截 `0x06F1` / `0x06F2`，其余命令回原厂路径 |
| 5a | `0x01E91E` | 18 B | `hook_sleep_tick` | 动态无线自动休眠定时（`0` = 永不） |
| 5b | `0x01E952` | 20 B | `hook_led_idle_tick` | 动态 32 位有线 RGB 息灯定时（`0` = 永不） |
| 5c | `0x01E718` | 6 B | `hook_led_idle_reset` | 按键活动时同步清零 32 位息灯计数 |
| 6 | `0x019240` | 8 B | `hook_batt_led_gauge` | 4 蓝灯电量指示（含 `±2%` 滞回 + 48 ticks 约 1.56s 防抖） |
| 7 | `0x019FB0` | 8 B | `hook_chg_bar_check` | 开关原厂充电顶部灯带闪烁（`flags` bit 2） |
| 8 | `0x0195E6` | 6 B | `hook_rgb_scale` | 全局 WS2812 RGB 0–100% 线性无级亮度缩放 |
| 9 | `0x01A4C0` | 40 B | `hook_batt_pct_calc` | 动态软件满电钳位电压映射（`3.90 V – 4.25 V`，默认 `4.15 V`） |
| 10 | `0x01C54C` | 8 B | `hook_low_batt_bar_check` | 开关原厂 `≤ 3.45 V` 低电顶部灯带红灯警示双闪（`flags` bit 4） |

### 4.3 `CustomCfg` 持久化结构（`RAM 0x2BE80` & `VM ID 45`，24 字节）

| 偏移 | 类型 | 字段 | 默认值 / 范围 |
|---|---|---|---|
| `+0` | `u16` | `magic` | `0x5433`（`"T3"`） |
| `+2` | `u8` | `version` | `1` |
| `+3` | `u8` | `flags` | `b0`: 4灯电量、`b1`: 方向反转、`b2`: 充电灯带、`b3`: 100% 兼容位、`b4`: 低电红灯警示、`b5..b7`: 预留 |
| `+4` | `u16` | `sleep_min` | `30`（`0` = 永不，`1..600`） |
| `+6` | `u16` | `led_idle_min` | `10`（`0` = 永不，`1..600`） |
| `+8..+11` | `u8[4]` | `pct_t1..pct_t4` | `10, 25, 50, 75`（严格递增 `1..99`） |
| `+12` | `u8` | `chg_blink_div` | `12`（`1..100`） |
| `+13` | `u8` | `low_blink_div` | `6`（`1..100`） |
| `+14` | `u8` | `rgb_bright_p1` | `亮度% + 1`（`1..101`；`0` 触发旧版兼容迁移） |
| `+15` | `u8` | `full_volt_off` | `(钳位_mV - 3800) / 2`（`50..225` 对应 `3.90..4.25 V`，默认 `175` = `4.15 V`） |
| `+16..+21` | `u8[6]` | `reserved[6]` | `0`（预留字段，可直接扩展新配置而不破坏旧版 VM） |
| `+22` | `u16` | `cksum` | `djb2-16` 校验和，覆盖 `[0..21]`（初值 `0x5A5A`） |

### 4.4 自定义 HID 协议（`0x06F1` / `0x06F2`）
- **GET (`0x06F1`)**：`[0x07, 0x04, 0x06, 0xF1, 0x00 ...]`（32 B OUT）
- **SET (`0x06F2`)**：`[0x07, 0x16, 0x06, 0xF2, sub_op, flags, sleep_min(le16), led_min(le16), t1, t2, t3, t4, 0x33, 0x54, chg_div, low_div, rgb_p1, full_v_off, ...]`
  - `sub_op`：`1` = 应用并写 Flash、`2` = 仅内存预览、`3` = 恢复默认并写 Flash
- **回包（`0x06`，有效载荷 30 字节）**：`[0x06, 30, 0x06, cmd_lo, CustomCfg[0..12], batt_pct, batt_adc(le16), status_bits, sleep_div4(le16), led_div4(le16), led_mask, chg_div, low_div, rgb_brightness(0..100), full_v_off, stock_led_mode, proto_desc]`
  - `status_bits`：`b0` 充电中、`b1` 硬件满电、`b2` 有线、`b3` 无线已连、`b4` RGB 息灯中、`b5` VM 待写、`b6` 充电灯带模式、`b7` 原厂低电触发状态（`b[g+820] != 0`）

---

## 5. 后续开发工程规范

1. **先跑 0-diff 恒等回环校验再修改指令**：`build_firmware.py` 每次构建都会先验证零改动重打包 `blob` 与原厂字节 100% 一致。
2. **新增通信命令前先跑实机只读探测**：`python firmware/probe_hid.py` 发送原厂 `0x0602` 验证链路。
3. **代码洞扩展**：优先使用未用的 `tone/*.wtg` 槽位（`record.wtg` / `rtc.wtg` / `pc.wtg`），并同步重算表项及 `tone` 目录 CRC-16。
4. **全程使用 `pi32v2isa` 汇编器与链接器 + 指令回环反汇编**，切勿手算长跳转偏移。
5. **严禁在 HID/USB 中断里直接写 Flash**：只设置 `dirty = 1` 与倒计时 `h[g+308] = 45`，交由主循环 `hook_deferred_save` 加锁写入。
