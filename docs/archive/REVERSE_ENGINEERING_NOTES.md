# GameSir T3 Pro（G560159 / AC695X）逆向总结简报

> 目的：把本次逆向的全部结论、脚本、二进制产物整理成可交接的资料包。
> 目标设备：GameSir T3 Pro 手柄（九尾狐/Tarantula），2.4G + 有线。
> 最终目标：修改固件中的自动休眠时间（实测 10 分 25 秒 → 目标 30 分钟）。
> 当前状态：**固件格式已完全打通、补丁固件已生成并逐级 CRC 验证；刷入被官方升级器 exe 的“内嵌包完整性校验”挡住，正在针对该 exe 继续逆向（不依赖其它软件通道）。**

---

## 0. 一句话现状

- ✅ 固件容器（UFW）、Flash 映像、app 区加密、app 代码、OTA 子镜像、uboot 全部解出并 CRC 验证。
- ✅ 找到自动休眠定时器（app 代码 `0x15F28`，计数到 600 触发），已打补丁 600→1800，生成 `update_patched.ufw` / `flash_patched.bin`。
- ✅ 官方升级器（打包版 exe）可以在**不改 PE、只改 overlay 固件数据**的情况下正常启动（签名校验通过）。
- ❌ 但程序启动时会校验**内嵌固件包中的文件数据**（tail 哈希/签名）；改固件后校验失败，程序退化为“手动选择 .fw”模式，设备状态显示 OFFLINE。
- ❌ 手动模式要求 `.fw` 为 `JL_ZIP` 容器（ZIP + 末尾 0x40 字节 tail，含 `JL_ZIP` 魔数和 40 字节哈希）；该哈希算法尚未逆出。

---

## 1. 设备与固件识别

| 项 | 值 |
|---|---|
| 芯片 | **AC695X**（杰理 JieLi，br23 家族） |
| Flash | 1 MB（0xFF000），FS 版本 2（BR23） |
| PID / VID | `G560159_V1.0` / `0.01` |
| 入口地址 | `0x1E000C0` |
| USB VID/PID | `0x3537`；有线 `0x1050`，2.4G 接收器 `0x103E`，T4N Pro 有线 `0x100E` |
| 升级模式 | 有线连接 + 按住 **HOME+X+Y** 约 3 秒进入 ISP/升级模式；此时系统里出现一个 **USB Drive（无介质）** |
| 官方升级器 | `GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe`（UPX 打包，6,958,863 字节） |

### 官方固件包构成

UPX 脱壳后的 exe（14,600,975 字节）内嵌一个 zlib 流（偏移 `0xC60BA4`，解压 1,763,328 字节），
解压后是一个 **JL 包**（`embedded_blob.bin`），包含 6 个文件：

| 顺序 | 名称 | 包内偏移 | 大小 | CRC16 |
|---|---|---|---|---|
| 0 | `data\bt_update_.bin` | 0x1200 | 0x63E38 | 0x96C4 |
| 1 | `data\config.ini` | 0x65200 | 0x507 | 0xFF37 |
| 2 | `data\isd_config.ini` | 0x65800 | 0xE92 | 0xD60B |
| 3 | `data\jl_isd.fw` | 0x66800 | 0xA3E00 | 0x5FFD |
| 4 | `data\update_.ufw` | 0x10A600 | 0xA3EA0 | 0x1172 |
| 5 | `tail.bin` | 0x1AE600 | 0x40 | 0xECF7 |

包结构（小端）：
```
0x00 u32 magic = 0x5484E0E0
0x04 u32 count = 6
0x08 u32 total_size = 0x001AE800
0x0C..0x1F 0
0x20 u16 pad, u16 crc(bt_update), u32 off(0x1200), u32 size(0x63E38)
0x30 起：每 0x210 字节一条记录
      [0x000..0x1FF] 文件名字符串（如 "data\bt_update_.bin"）
      [0x200..0x20F] u16 index? u16 crc16 | u32 end/offset | u32 size
记录之间“名字”和“元数据”错位一位：第 k 条记录末尾的 CRC 实际对应第 k+1 个名字的文件。
update_.ufw 的 CRC16 字段位于 blob 偏移 0x862。
tail.bin：0x00..0x27 40 字节哈希，0x36 起 ASCII "JL_ZIP"，其余 0。
```

---

## 2. UFW 容器格式（`update_.ufw`）

- 结构：0x40 字节头 + 8 × 0x50 字节成员表 + 成员数据。
- 头/表用 **JL LFSR 加扰**（见下），首字节取反。
- 头字段（解扰后）：
```
0x00 u16 hdr_crc      （覆盖 0x02..0x3F）
0x02 u16 table_crc    （覆盖“存储态”的成员表）
0x04 u32 total_size
0x08 u16 count = 8
0x0A u16 ? / 0x0C u16 ?
0x10 char chip[8] = "AC695X"
```
- 成员表项（0x50，每项独立加扰）：
```
0x00 u8  flag
0x02 u16 index
0x04 u16 crc16（覆盖成员“存储态”数据）
0x08 u32 offset
0x0C u32 size
0x10 u32 rsize
0x40 char name[16]
```
- 8 个成员：`flash.bin`(0x67000)、`info.log`(0)、`isd_config.ini`(0xE8F)、`ota.bin`(0x35AFA)、
  `script.ver`(0x1B)、`br23loader.bin`(0x6000)、`blimit.bin`(0x90)、`tail.bin`(0x40)。

### LFSR 加扰算法（对 0x40/0x50 这类“头/表”缓冲）

```python
def lfsr_next(v):
    w10 = v & 0xffffffff
    w16 = (w10 >> 0xf) & 1
    w15 = ((w10 & 0xffff) >> 0xb & 1) ^ w16
    w1 = (w10 << 1) & 0xffffffff
    w3 = w1 & 0xffffe000
    w4 = w1 & 0x40
    w1 = (w1 & ~1) | ((w10 >> 0xf) & 1)
    w3 = (w3 & ~(1 << 0xc)) | ((w15 & 1) << 0xc)
    w15b = w10 & 0xff; w10b = (w15b >> 7) & 1
    w15 = ((w15b >> 4) & 1) ^ w16
    w3 = (w3 & ~(1 << 0xb)) | (((w10 >> 0xa) & 1) << 0xb)
    w4 = (w4 & ~0b11) | (w1 & 0b11)
    w3 = (w3 & ~(1 << 0xa)) | (((w10 >> 9) & 1) << 0xa)
    w4 = (w4 & ~(1 << 4)) | (((w10 >> 3) & 1) << 4)
    w3 = (w3 & ~(1 << 9)) | (((w10 >> 8) & 1) << 9)
    w4 = (w4 & ~(1 << 3)) | (((w10 >> 2) & 1) << 3)
    w3 = (w3 & ~(1 << 8)) | ((w10b & 1) << 8)
    w4 = (w4 & ~(1 << 2)) | (((w10 >> 1) & 1) << 2)
    w3 = (w3 & ~(1 << 7)) | (((w10 >> 6) & 1) << 7)
    w4 = (w4 & ~(1 << 5)) | ((w15 & 1) << 5)
    return (w4 | w3) & 0xffffffff

def xcode(buf, seed=0xffff):
    b = bytearray(buf); v = seed
    b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return bytes(b)
```
`xcode` 自反：解扰与加密是同一函数。

### CRC16 = CRC-16/XMODEM（poly 0x1021，init 0，无最终异或）
```python
_T=[0x0,0x1021,0x2042,0x3063,0x4084,0x50a5,0x60c6,0x70e7,
    0x8108,0x9129,0xa14a,0xb16b,0xc18c,0xd1ad,0xe1ce,0xf1ef]
def crc16(data, crc=0):
    for byte in data:
        crc=(_T[((crc>>12)^(byte>>4))&0xf]^(crc<<4))&0xffff
        crc=(_T[((crc>>12)^(byte&0xf))&0xf]^(crc<<4))&0xffff
    return crc
```

---

## 3. Flash 映像（`flash.bin`，0x67000 字节）

### 3.1 Flash 头（0x00..0x1F，xcode 解扰，seed 0xFFFF）
```
0x00 u16 hdr_crc        （覆盖 0x02..0x1F）
0x02 u16 burner_size = 0x200
0x04 char vid[4] = "0.01"   ← 该字段在密文中保持明文
0x08 u32 flash_size = 0xFF000
0x0C u8  fs_ver = 2 (BR23)
0x0D u8  block_align = 16（×256=4096）
0x0E u8  resvd
0x0F u8  special_opt
0x10 char pid[16] = "G560159_V1.0"  ← 明文
```
注意：VID/PID 在最终映像中保持明文，其余字段是密文；CRC 对“加密后的存储字节”不成立，
要对 **xcode 解扰后的内容** 计算才正确（0x1F84）。

### 3.2 文件表（0x20 起，每 0x20 字节，xcode 解扰，seed 0xFFFF）
```
u16 hdr_crc（覆盖 0x02..0x1F）
u16 data_crc（0xFFFF=未定义）
u32 offset
u32 size
u8  attr
u8  resvd
u16 index
char name[16]
```
解出：

| 文件 | 偏移 | 大小 | attr |
|---|---|---|---|
| `uboot.boot` | 0x000C0 | 0x1FE8 | 0x00 |
| `isd_config.ini` | 0x020A8 | 0x71 | 0x02 |
| `app_dir_head` | 0x03020 | 0x63E38 | 0x81 |
| `app_dir_head2` | 0x7C020 | 0x7C000 | 0x81（第二 bank，超出本映像范围） |
| `key_mac` | 0xFF000 | 0x1000 | 0x12 |

### 3.3 app 区（0x3020，0x63E38 字节）

**32 字节分块流密码，seed0 = 0xA80F**（由 app_area_head 的 CRC 反推）：
```python
def area_decrypt(buf, seed0=0xA80F):
    out = bytearray(buf); st = seed0; blk = 0
    for i in range(len(out)):
        if i and i % 32 == 0:
            blk += 1
            st = seed0 ^ ((blk * 32) >> 2)   # 等价于 seed0 ^ (k*8)
        out[i] ^= (st & 0xff)
        st = lfsr_next(st)
    return bytes(out)
```
自反（XOR），加解密同一函数。

解密后的 app 区：
```
0x00  app_area_head：u16 hdr_crc(0x4BAC)、u16 data_crc(0xE254)、
      u32 area_len=0x5B6C8、name "app_area_head"
0x20  app.bin 条目：hdr_crc 0x01D1、data_crc 0xD810、code_off=0xC0、size=0x5B298、"app.bin"
0xC0  app 代码（0x5B298 = 373,400 字节）
0x5B358 cfg_tool.bin（0x370）
0x060  VM  条目：off=0xF6000（Flash 地址，不在映像内）、size=0x8000
0x080  PRCT 条目：off=0、size=0xF6000
0x0A0  BTIF 条目：off=0xFE000、size=0x1000
```
CRC 定义：
- area 头 CRC：`crc16(plain[0x02:0x20])`
- area 数据 CRC：`crc16(plain[0x20:area_len])`
- app.bin 条目头 CRC：`crc16(entry[0x02:0x20])`
- app.bin 数据 CRC：`crc16(code_plain)`（即 `plain[0xC0:0xC0+0x5B298]`）

---

## 4. app 代码与 pi32v2

- 解密后 `app_code.bin`：373,400 字节，熵 7.05，含调试字符串：
  `D:\zz\work\GDF-G560159\SCode\V1.0\apps\dongle\board\br23\board_ac695x_demo.c`
- 日志标签示例：`[DONGLE]`、`[USER_CFG]`、`[PMU]`、`[BTSTACK]`。
- 反汇编工具：开源纯 Python `pi32v2isa`（作者 Julius Vitkauskas，MIT-0），
  仓库 https://github.com/jvitkauskas/pi32v2-isa ；ISA 表 `isa/pi32v2.toml`。
  用法：
  ```python
  import pi32v2isa
  t = pi32v2isa.load("pi32v2isa/isa/pi32v2.toml")
  insn, fields, ln = pi32v2isa.decode(t, data, off)
  print(pi32v2isa.format(insn, fields))
  ```
  全量反汇编脚本 `full_disasm.py` → `app_disasm.txt`（136,070 条，约 120 秒）。
- 地址映射：**file offset + 0x1E00000 = VA**（例如 cfg_tool.bin 指针 0x1E5B358 对应 offset 0x5B358）。
- 载入地址：0x1E00000，入口 0x1E000C0。

### 4.1 关键字符串（文件内偏移）

| 偏移 | 字符串 |
|---|---|
| 0x0260df | `[Info]: [APP_IDLE]ACTION_IDLE_MAIN` |
| 0x026203 | `[Info]: [BTSTACK]2_Gamepad_ST_Sleep_F=1` |
| 0x0262b8 | `[Info]: [DONGLE]Set_Gamepad_Sleep` |
| 0x029287 | `GameSir-Tarantula Pro>>>>>Set_Chip_Sleep=%d` |
| 0x029e22 | `[Info]: [DONGLE]Sleep_Status` |
| 0x02b59f | `[Info]: [USER_CFG]auto_off_time:%d` ← 自动关机时间 |
| 0x02c4a0 | `[Info]: [PMU]--Enter Power off(Soft)` |

---

## 5. 自动休眠逻辑与补丁（核心成果）

### 5.1 定时器函数（file offset 0x15F28，VA 0x1E15F28）

```
015f28  [--sp] = {rets, r7-r4}
...
015f74  r0 = h[r5+208] (u)     ; 16 位计数器（struct+208）
015f78  r1 = r0 + 1
015f7a  r2 = r1.l (u)
015f7c  r0 = 0
015f7e  if (r2 <= 600) {       ; ← 计数上限/超时
015f82      r0 = r1
015f84      h[r5+208] = r0
015f88      r1 = r0.l (u)
015f8a      r4 = 31622740
015f90      if (r1 != 30) goto 120
...                             ; 每 30 tick 做一次动作（日志/状态）
016008  r0 = h[r5+208] (u)
01600c  r0 = r0.l (u)
01600e  if (r0 != 600) goto 18  ; ← 到 600 触发
016014  r0 = r4 + 176
016018  r1 = 0
01601a  call 125806             ; 触发动作（进入休眠/低功耗）
016020  r0 = 0
016022  h[r5+208] = r0         ; 清零
```
实测手柄休眠 ≈625 秒，与 600 tick（≈1 秒/tick）吻合，判断该定时器即自动休眠。

**触发后的动作**：`call 125806`（offset 0x1EB6E），参数 `(r4+176, 0)`。

### 5.2 补丁（600 → 1800，约 10 分钟 → 30 分钟）

两处立即数（12 位，1800=0x708 放得下）：

| 位置 | 原字节 | 新字节 | 反汇编 |
|---|---|---|---|
| `0x15F7E` | `b2 ec 58 02` | `b2 ec 08 07` | `if (r2 <= 1800)` |
| `0x1600E` | `01 ff 58 02 09 00` | `01 ff 08 07 09 00` | `if (r0 != 1800) goto 18` |

重编码用 `pi32v2isa.encode(insn, fields)`，已验证反汇编回读正确。
补丁脚本 `patch_code.py` → `app_code_patched.bin`。

### 5.3 其他 600 位置（未改，供参考）
- `0x141ec: r0 = 600`
- `0x164ce: r1 = 600`
- `0x16542: r2 = 600`（写入配置字节 `b[r1+7] = r2`，可能是配置回包里的默认值）
- `0x1600e/0x15f7e`（已改）

---

## 6. 重打包流程（已验证字节级正确）

### 6.1 各级 CRC 重算顺序

1. `app_code_patched.bin` 写回 `area[0xC0:0xC0+0x5B298]`
2. `area[0x20+2:0x20+4] = crc16(code)`（app.bin 条目 data_crc）
3. `area[0x20:0x22] = crc16(area[0x22:0x40])`（条目头 CRC）
4. `area[0x02:0x04] = crc16(area[0x20:area_len])`（area data CRC，area_len=0x5B6C8）
5. `area[0x00:0x02] = crc16(area[0x02:0x20])`（area 头 CRC）
6. `area_decrypt(area, 0xA80F)` 重新加密，写回 `flash[0x3020:0x3020+0x63E38]`
7. UFW：成员 0（flash.bin）替换，`ent0[4:6] = crc16(stored flash.bin)`
8. UFW 表项重新 `xcode` 写回；`hdr[2:4] = crc16(ufw[0x40:0x40+count*0x50])`；
   `hdr[0:2] = crc16(hdr[2:0x40])`；头 `xcode` 写回

### 6.2 验证结果（补丁后）

```
ufw header CRC 0xd9fb ✓
member0 CRC    0xa9b5 ✓
area header    0x7ab9 ✓
area data      0x9580 ✓
app.bin entry  0xa038 ✓
code data      0xfaf4 ✓
```

### 6.3 回封正确性证明

- 用 `zlib.compress(blob, 9)` 重压缩官方 blob，输出与官方压缩流**逐字节相同**（1,621,867 字节）。
- 未修改情况下重建 flash.bin/UFW，与原文件逐字节一致。
- 解密/加密自反，round-trip 完全一致。

### 6.4 补丁后差异

`flash.bin` 仅 12 字节差异：2 条指令立即数（4 字节）+ area/条目 CRC（8 字节）。
UFW 仅 18 字节差异（含头/表 CRC 与成员 CRC）。

---

## 7. ota.bin 与 compress_head 镜像（全部解压 + CRC 验证）

`ota.bin`（UFW 成员，0x35AFA）为**明文**：
- 目录 8 × 0x20：`u32 crc | u32 data_off | u32 size | u32 flags | char name[16]`
- flags 低字节为序号，`0x40` 位=压缩

| 镜像 | data_off | size | flags | 原始大小 | CRC16 |
|---|---|---|---|---|---|
| ble_app_ota.bin | 0x100 | 0xDE12 | 0x41 | 0xF94C | 0x3E5C ✓ |
| edr_ota2.bin | 0xDF12 | 0x85B4 | 0x10041 | 0x966C | 0x5C7B ✓ |
| uart_update.bin | 0x164C6 | 0x4418 | 0x20001 | 0x43F8 | 0xC64A ✓（未压缩） |
| ble_ota.bin | 0x1A8DE | 0x9D38 | 0x30041 | 0xB1F4 | 0x3E4F ✓ |
| sd_update2.bin | 0x24616 | 0x4EA7 | 0x40041 | 0x57D0 | 0xFB4A ✓ |
| usb_update2.bin | 0x294BD | 0x4F9D | 0x50041 | 0x57DC | 0x99CF ✓ |
| nor_ota.bin | 0x2E45A | 0x37C9 | 0x60041 | 0x3F30 | 0x8204 ✓ |
| uart_user.bin | 0x31C23 | 0x3DDB | 0x70041 | 0x4648 | 0x055F ✓ |

每个镜像：
```
32 字节 compress_head：
  u16 crc_head | u16 crc_data | u32 originalSize | u32 run_addr | u32 arg | char name[16]
随后 4KB 分块：u32 csize | u32 usize(=0x1000) | csize 字节 LZ4 数据
```
**压缩算法 = 普通 LZ4 块，但块间共享 64KB 历史窗口**（后续块的 match 可回引前块输出；
跨块连续解码即可）。解压脚本 `ota_extract2.py`，全部 8 个镜像 CRC 通过，结果见 `ota_*.bin`。

---

## 8. uboot.boot（BANKCB + xcode）

`uboot.boot`（0xC0，0x1FE8）：
```
16 字节 BANKCB 头（xcode 解扰，seed 0xFFFF）：
  u16 count=1 | u16 size=0x1FD8 | u32 load=0x4000 | u32 offset=0x10
  u16 data_crc=0xC5A1 | u16 hdr_crc=0x1C8D
0x10 起 0x1FD8 字节数据：单独再 xcode 一次，crc16 == 0xC5A1 ✓
```
脚本：`uboot_seed.py`（暴力 seed）、`uboot_dec.py`、`uboot_data3.py`、`uboot_save.py`。

---

## 9. 官方升级器 exe 分析（关键，也是当前卡点）

### 9.1 结构

- 原始 exe：UPX 4.2.4 打包，6,958,863 字节。
- 脱壳后：14,600,975 字节，PE32（x86），ImageBase 0x400000。
- 节区：.text/.rdata/.data/.qtmetad/.tls/_RDATA/.rsrc/.reloc；**无 PE 安全目录**。

### 9.2 overlay 结构（打包版与脱壳版都有）

| 区域 | 打包版偏移 | 脱壳版偏移 |
|---|---|---|
| PKCS#7 签名块 | 0x515A28 | 0xC5F600（TLV 从 0xC5F628 起） |
| BE u32 解压大小 0x001AE800 | 0x516FA0 | 0xC60BA0 |
| zlib 流（78 DA） | 0x516FA4 | 0xC60BA4 |
| 压缩长度 | 1,621,867 | 1,621,867 |
| 解压后 | 1,763,328（= embedded_blob.bin） | 同 |

PKCS#7：`signedData`（OID 1.2.840.113549.1.7.2），内含
`SpcIndirectDataContent`（OID 1.3.6.1.4.1.311.2.1.4）、SHA-1、证书链、
20 字节摘要`3dd4d5bf581d4160e8fa5e48d9977470d7987dd8`、RSA 签名（384 字节）。
该摘要对不上文件/流/blob 的简单 SHA-1（已测多种范围）。

### 9.3 自校验（为什么脱壳版必报错）

- 脱壳版启动 → 弹 `ERROR: Program data corruption`。
- **未改任何固件的脱壳原版也一样报错**；原始打包版正常。
- 结论：程序用 `WinVerifyTrust` 校验**自身文件的 Authenticode 签名**；UPX 脱壳后文件变了、无签名 → 失败。

校验函数（脱壳版）：
```
0x4158b0  函数开始
0x4158c8  or esi, -1
0x415997  call 0xb6d8a0        ; thunk: jmp [WinVerifyTrust IAT 0xc8c684]
0x41599c  cmp eax, 0x800B0100  ; TRUST_E_NOSIGNATURE
0x4159a1  je 0x4159ab          ; 无签名 → 仍失败
0x4159a7  xor esi, esi         ; 只有 S_OK 才成功
0x4159e6  mov eax, esi
调用者 0x478ad0：test edi,edi / je 成功
```
尝试过的绕过（均未彻底成功）：
- 改 thunk 为 `xor eax,eax; ret 0xC`（stdcall 清栈）→ 窗口能起，但错误仍在；
- 改无签名分支 `je`→`jmp` 到 `xor esi,esi` → 仍报错；
- 改函数返回 `mov eax,esi`→`xor eax,eax` → 仍报错。
说明还有**第二层校验**（多半是 PKCS#7/包哈希）。

### 9.4 正确思路：只改 overlay，不动 PE

- 打包版 exe 的 PE 部分（UPX stub + 压缩节区）保持原样 → **Authenticode 通过**。
- 只替换 overlay 里的 zlib 流（同一长度，用 zlib level 9 重压缩；新流比原短 1 字节，末尾补 0x00）。
- 结果：`GDF-G560159_patched_packed.exe` **启动无报错**，进入 UI。

### 9.5 但发现“内嵌包校验”（当前卡点）

对照实验（不需要手柄，看 UI 即可）：

| 改动 | UI 模式 |
|---|---|
| 官方原版 | **Adaptor F/W Update Tool**（显示 Version、Step1/Step2） |
| 只改内嵌包填充字节（blob[0x1000] 0xFF→0xFE，不动文件数据） | **Adaptor 模式**（通过） |
| 替换 update_.ufw 为补丁版（+ CRC 字段更新） | **手动模式**（Firmware File/OPEN，OFFLINE） |

结论：程序启动时校验**包内文件数据**（tail 哈希/签名），失败则退化为手动模式；
手动模式无法匹配设备 → `Device Status: OFFLINE`。

另外：UI 的 `Version` 是从**自己的文件名**解析的：
`GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe` → `G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112`。
所以补丁版必须改成同样的文件名才会显示 Version。

### 9.6 手动模式的 `.fw` 格式（未完全破解）

- 程序要求 `.fw`；字符串：`*.fw`、`please select a FW file`、
  `ERROR: PID is empty, please select a valid FW file`、`ERROR: Invalid firmware file, please re-select.`
- 包库字符串：`JL_ZIP`、`JL_PACKAGE_ZIP::makeTailInfo/unpackage/package/hasTailInfo/generateFilesHead`、
  `jl_fw::package/unpackage/hasTailInfo/setFileItem`、`CRC:%1-%2`、`tail.bin`。
- 内嵌包的 `tail.bin`（0x40 字节）：
```
0x00..0x13 20 字节哈希 A = 203413d65997fa2e6f41768928f01eb81c4bb54a
0x14..0x27 20 字节哈希 B = a815520a5af99457570b2e2292bd139265367342
0x36..0x3B ASCII "JL_ZIP"
其余 0
```
- 尝试过的 `.fw` 构造（均报 Invalid firmware file）：
  1. 直接给内嵌包 `GDF-G560159_patched.fw`（1,763,328 字节）；
  2. ZIP（entries：`data/bt_update_.bin`、`data/config.ini`、`data/isd_config.ini`、
     `data/jl_isd.fw`、`data/update_.ufw`、`tail.bin`）+ 追加 tail.bin（1,623,196 字节）。
- 哈希 A/B 对不上：各文件 SHA-1/MD5/SHA-256 截断、文件拼接、blob 各区间、blob 去尾、
  blob 补零等（脚本 `tail_hash.py`、`tail_hash2.py`）。
- 下一步方向：逆 `JL_PACKAGE_ZIP::makeTailInfo` / `jl_fw::package` 的哈希算法；
  相关字符串引用：`makeTailInfo` @0x899908（VA 0xc9a908）xref 0x1f7fd/0x1f898；
  `hasTailInfo` @0x8999c0 xref 0x1f23e/0x1f2b6/0x1f4b6/0x1f642；
  `unpackage` @0x899928 xref 0x2078b…

### 9.7 exe 内其它有用地址

- `CryptCreateHash` IAT 0xc8c070，调用点 0x84d864、0x84dd84
- `CryptDecrypt` IAT 0xc8c06c，调用点 0x84db92
- `CryptSignHashA` IAT 0xc8c078，调用点 0x84d942、0x84de5c
- `CryptAcquireContextA` IAT 0xc8c054，调用点 0x84e92d、0x84f0f5、0x84fc00
- `WinVerifyTrust` IAT 0xc8c684，thunk 0xb6d8a0，调用点 0x415997、0x4159c5
- 字符串池：`ERROR: Program data corruption` @0x89ca83（VA 0xc9da83），
  `ERROR: Illegal running environment` @0x89ca58，`ERROR: No permission to run this program` @0x89cb50

---

## 10. 交付物清单（本包内）

### 文档
- `README.md`（本文件）
- `T3Pro_FIRMWARE_FORMAT.md`（格式速查，稍简）

### 关键二进制
| 文件 | 说明 |
|---|---|
| `update_.ufw` | 官方 UFW 原包（671,392） |
| `update_patched.ufw` | **补丁 UFW**（30 分钟休眠，各级 CRC 已验证） |
| `flash.bin` | 官方 flash 映像（421,888） |
| `flash_patched.bin` | **补丁 flash 映像**（仅 12 字节差异） |
| `app_area.bin` | 解密后的 app 区（409,144） |
| `app_code.bin` / `app_code_patched.bin` | app 代码原版/补丁版（373,400） |
| `uboot_data_plain.bin` | 解出的 uboot 数据（8,152） |
| `ota_*.bin` | 8 个解压并 CRC 验证的 OTA 子镜像 |
| `GDF-G560159_patched.fw` | 内嵌包格式的 .fw（被 exe 判 invalid，仅供参考） |
| `GDF-G560159_patched_zip.fw` | ZIP+tail 格式的 .fw（被 exe 判 invalid，仅供参考） |
| `GDF-G560159_patched_packed.exe` | **打包版 exe + 补丁 overlay**（签名通过、能启动；会退化手动模式） |
| `GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe` | **官方原版升级器**（UPX 打包，6,958,863 字节；SHA-256 `8DF0E435A9A52B25A09659CB675E4392BAF6DE343884E69352409FC4E3AB5B52`，未修改，用于对照/回滚/重新脱壳） |
| `embedded_blob.bin` | exe 内嵌包解压结果（1,763,328） |
| `jl_isd.fw` | 内嵌 ISD 镜像（671,232） |
| `br23loader.bin` | UFW 成员（24,576） |
| `app_disasm.txt` | 全量 pi32v2 反汇编（3 MB） |

### 脚本（按用途）
| 脚本 | 用途 |
|---|---|
| `jlufw.py` | LFSR / CRC16 / xcode / 成员解密核心库 |
| `flash_parse.py` | 解析 flash 头与文件表 |
| `dec_area.py` / `area_entries.py` | 解密 app 区、解析目录、校验 CRC |
| `patch_code.py` | 打 600→1800 补丁（pi32v2 重编码） |
| `make_patch.py` / `verify_patch.py` | 重打包 UFW 并验证各级 CRC |
| `repack_test.py` / `roundtrip.py` | 回封正确性证明 |
| `build_patched_exe.py` / `fix_crc_exe.py` | 脱壳版 exe 重打包（已被证明会触发自校验） |
| `patch_packed.py` | **打包版 exe overlay 替换**（正确路线） |
| `uboot_seed.py` / `uboot_dec.py` / `uboot_data3.py` / `uboot_save.py` | uboot 破解链 |
| `ota_extract2.py` / `ota_dir.py` / `lz4_refs.py` | OTA 目录解析与 LZ4 跨块解压 |
| `full_disasm.py` / `speed.py` / `inspect_insn.py` | pi32v2 反汇编与指令字段检查 |
| `wv_sites.py` / `wv_callers.py` / `dis_wv.py` / `dis_wvcall.py` | WinVerifyTrust 定位 |
| `patch_wv*.py` | 三种自校验绕过尝试（均未彻底成功） |
| `crypto_calls.py` / `peimp.py` / `pedirs.py` | CryptoAPI 调用点与导入表 |
| `tail_hash.py` / `tail_hash2.py` / `tailref.py` / `fwctx.py` / `fwstr.py` | tail/.fw 格式探查 |
| `memscan.py` / `memverify.py` / `Dbg.cs` | 内存扫描 / 调试器尝试（未完成） |
| `pi32v2isa/` | 开源 pi32v2 反汇编器（MIT-0，含 `isa/pi32v2.toml`） |

---

## 11. 未解决问题 / 下一步建议

1. **`.fw` 的 tail 哈希算法**（最高优先级，决定 exe 路线是否可行）
   - 逆 `JL_PACKAGE_ZIP::makeTailInfo` / `jl_fw::package`；
   - 或动态调试：在写 tail 时下断点，观察哈希输入/输出；
   - 若能算出，用补丁 ufw 重新生成 tail，打包成合规 `.fw`，手动模式即可加载。
2. **打包版 exe 的“内嵌包校验”函数**
   - 找到启动时读取内嵌包、决定 Adaptor/手动模式的函数；
   - 强制其返回成功（或跳过 tail 校验），即可让 Adaptor 模式使用补丁固件。
3. **设备端校验**
   - 若最终能写入，设备仍可能校验 app_area_head/area CRC（已重算）或 tail 签名；
   - 失败应发生在写入前，不会变砖（官方流程本身有校验/回滚）。

---

## 12. 风险与回滚

- 本包内所有“补丁固件”均通过 CRC 自检，但**尚未在真实设备上刷入验证**。
- 刷写本身有通用风险（断电/USB 掉线）；官方升级器有校验，失败通常落在写入前。
- 原始文件均已保留：官方 exe（`Desktop\T3Pro-FW`）、原始 UFW/flash.bin。
- 回滚：用官方原版 exe 重新刷官方固件即可。

---

## 13. 关键常量速查

```
UFW 头/表 xcode seed        = 0xFFFF
app 区分块加密 seed0        = 0xA80F（seed_k = seed0 ^ (k*8)）
CRC                         = CRC-16/XMODEM (poly 0x1021, init 0)
flash.bin 内 app 区偏移     = 0x3020，长度 0x63E38
app.bin code_off            = 0xC0，长度 0x5B298
area_len                    = 0x5B6C8
休眠定时器                  = file 0x15F28（VA 0x1E15F28）
补丁点                      = 0x15F7E（600→1800）、0x1600E（600→1800）
exe overlay（打包版）       = 签名 0x515A28，zlib 流 0x516FA4，压缩长 1,621,867
exe overlay（脱壳版）       = 签名 0xC5F600，zlib 流 0xC60BA4
WinVerifyTrust thunk        = 0xB6D8A0（脱壳版），IAT 0xC8C684
包内 ufw CRC16 字段         = blob 0x862
```
