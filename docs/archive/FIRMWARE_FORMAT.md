# GameSir T3 Pro（G560159 / AC695X）固件格式与重打包说明

## 1. 芯片与 Flash 布局

- 芯片：**AC695X**（杰理 br23 家族），Flash 1 MB（0xFF000），FS 版本 2
- PID：`G560159_V1.0`，VID：`0.01`
- 入口：`0x1E000C0`

Flash 映像（`flash.bin`，0x67000 字节）文件表：

| 文件 | 偏移 | 大小 | 说明 |
|---|---|---|---|
| `uboot.boot` | 0x000C0 | 0x1FE8 | 二级引导 |
| `isd_config.ini` | 0x020A8 | 0x71 | 系统配置（二进制键值） |
| `app_dir_head` | 0x03020 | 0x63E38 | **app 区** |
| `app_dir_head2` | 0x7C020 | 0x7C000 | 双 bank 第二份 |
| `key_mac` | 0xFF000 | 0x1000 | MAC/密钥区 |

app 区内部目录：

| 文件 | 偏移 | 大小 |
|---|---|---|
| `app.bin` | 0x0C0 | 0x5B298 |
| `cfg_tool.bin` | 0x5B358 | 0x370 |
| `VM` | 0xF6000 | 0x8000（Flash 地址，不在本映像内） |
| `BTIF` | 0xFE000 | 0x1000（Flash 地址） |

## 2. UFW 容器（`update_.ufw`，0x40 头 + 8×0x50 表）

- 头/表用 **LFSR 加扰**：种子 `0xFFFF`，首字节取反，其后每字节 XOR 状态低 8 位。
- 头：`u16 hdr_crc`（覆盖 0x02..0x3F）、`u16 table_crc`、`u32 total`、`u16 count`、`u16 ?`、`u16 ?`、`char chip[8]`。
- 表项（0x50）：`u8 flag`、`u16 idx`、`u16 crc`（成员数据 CRC16）、`u32 off`、`u32 size`、`u32 rsize`、`char name[16]`（在 +0x40）。

成员：`flash.bin`、`info.log`、`isd_config.ini`、`ota.bin`、`script.ver`、`br23loader.bin`、`blimit.bin`、`tail.bin`。

## 3. Flash 映像加扰/加密

1. **Flash 头 + 文件表**：同 UFW 的 LFSR 加扰（种子 `0xFFFF`）。明文 VID/PID 字段在密文中保持明文。
2. **app 区数据**：32 字节分块流密码：
   - 每块种子 `seed_k = seed0 ^ (k*8)`，`seed0 = 0xA80F`（本固件实测值）
   - 块内第 0 字节 XOR 种子低 8 位，后续字节 XOR LFSR 次态低 8 位
3. **CRC**：CRC-16/XMODEM（poly 0x1021，初值 0）
   - app 区头：`0x00` 覆盖 `0x02..0x1F`；`0x02` 覆盖 `0x20..area_len`
   - app.bin 条目：头 CRC 覆盖 `0x02..0x1F`；data CRC 覆盖代码区
   - UFW 成员 CRC 覆盖存储的成员字节

## 3.5 `ota.bin` 与 compress_head 镜像

`ota.bin`（UFW 成员，0x35AFA 字节）本身是**明文**，结构为：

- 目录：8 个 0x20 字节条目，从 0x00 开始
  `[u32 crc][u32 data_off][u32 size][u32 flags][char name[16]]`
  flags 低字节是序号，`0x40` 位表示压缩（与 JLFS 的 attr 约定一致）。

| 镜像 | data_off | size | flags |
|---|---|---|---|
| `ble_app_ota.bin` | 0x100 | 0xDE12 | 0x41 |
| `edr_ota2.bin` | 0xDF12 | 0x85B4 | 0x10041 |
| `uart_update.bin` | 0x164C6 | 0x4418 | 0x20001 |
| `ble_ota.bin` | 0x1A8DE | 0x9D38 | 0x30041 |
| `sd_update2.bin` | 0x24616 | 0x4EA7 | 0x40041 |
| `usb_update2.bin` | 0x294BD | 0x4F9D | 0x50041 |
| `nor_ota.bin` | 0x2E45A | 0x37C9 | 0x60041 |
| `uart_user.bin` | 0x31C23 | 0x3DDB | 0x70041 |

每个镜像数据以 **32 字节 `compress_head`** 开头（与公开 uboot `upgrade.h` 一致）：

```
u16 crc_head; u16 crc_data; u32 originalSize; u32 run_addr; u32 arg; char name[16];
```

例：`ble_app_ota.bin` 的 head 为 `crc=0x88B6/0x3E5C, originalSize=0xF94C, run_addr=0x9000, name="ble_app_ota.bin"`。

随后是 **4KB 分块压缩流**：`[u32 csize][u32 usize=0x1000][csize 字节数据]`，逐块排列
（第一块 `csize=0x0F0D`，下一块头 `csize=0x0E2D`）。

> **压缩算法已确认：LZ4（块间共享 64KB 历史窗口）**。
> 每个 `[csize][usize]` 段是一个 LZ4 块，匹配可跨块回引前文；`flags & 0x40 == 0` 的镜像
> （如 `uart_update.bin`）则是 `compress_head` + 原始数据。
> 全部 8 个镜像均已解出并逐个校验 `crc16(output) == compress_head.crc_data`：
>
> | 镜像 | 块数 | 原始大小 | CRC |
> |---|---|---|---|
> | ble_app_ota.bin | 16 | 0xF94C | 0x3E5C ✓ |
> | edr_ota2.bin | 10 | 0x966C | 0x5C7B ✓ |
> | uart_update.bin | 原始 | 0x43F8 | 0xC64A ✓ |
> | ble_ota.bin | 12 | 0xB1F4 | 0x3E4F ✓ |
> | sd_update2.bin | 6 | 0x57D0 | 0xFB4A ✓ |
> | usb_update2.bin | 6 | 0x57DC | 0x99CF ✓ |
> | nor_ota.bin | 4 | 0x3F30 | 0x8204 ✓ |
> | uart_user.bin | 5 | 0x4648 | 0x055F ✓ |
>
> 解压结果保存在 `ota_<name>` 文件中，解压脚本 `ota_extract2.py`。

## 3.6 `uboot.boot`（BANKCB + xcode）

`uboot.boot` 数据（偏移 0xC0，0x1FE8 字节）结构为：

```
u16 count=1; u16 size=0x1FD8; u32 load=0x4000; u32 offset=0x10;
u16 data_crc=0xC5A1; u16 hdr_crc=0x1C8D
```

- 16 字节头：xcode（LFSR，seed 0xFFFF，首字节取反）解扰；
- 0x10 起的 0x1FD8 字节数据：**单独**用 xcode 解扰，`crc16 == 0xC5A1` ✓；
- 解析结果：`uboot_data_plain.bin`（加载地址 0x4000）。

## 4. 工具脚本（工作区）

| 脚本 | 作用 |
|---|---|
| `jlufw.py` | LFSR / CRC16 / 成员解密 |
| `flash_parse.py` | 解析 flash 头与文件表 |
| `dec_area.py` | 解密 app 区并校验 |
| `full_disasm.py` | pi32v2 全量反汇编（需 `pi32v2isa`） |
| `make_patch.py` | 打补丁并重打包出 `update_patched.ufw` / `flash_patched.bin` |
| `build_patched_exe.py` | 把补丁 ufw 塞回官方升级器，生成 `GDF-G560159_patched.exe` |

## 5. 本次补丁

**自动休眠定时器**位于 app 代码 `0x15F28`：

- `0x15F7E`：`if (r2 <= 600)` → `if (r2 <= 1800)`
- `0x1600E`：`if (r0 != 600)` → `if (r0 != 1800)`

即 600 个 tick（实测 ~1 秒/tick，约 10 分钟）触发休眠 → 改为 **1800（约 30 分钟）**。

重打包后各级 CRC 全部重算并通过：

```
ufw header CRC 0xd9fb ✓
member0 CRC    0xa9b5 ✓
area header    0x7ab9 ✓
area data      0x9580 ✓
app.bin entry  0xa038 ✓
code data      0xfaf4 ✓
```

## 6. 刷写步骤

1. 关闭 GameSir Connect / 一切占用手柄的软件；
2. 用**有线**连接手柄；
3. 按住 **HOME + X + Y**，直到两颗通道灯亮起后全部熄灭（进入 ISP 模式）；
4. 运行 `GDF-G560159_patched.exe`，点击“升级固件”；
5. 升级完成后重新连接，观察 10 分钟是否还会休眠。

> 补丁版升级器未修改任何校验逻辑，仅替换内嵌固件；若刷写失败，可用原版升级器回刷官方固件恢复。
