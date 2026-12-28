# nikonflow-lvp-bridge

面向 **Nikon Z30（C 1.20）** + 常驻底座 **Wonder Lantern Z30 `EG209020.BIN`（`resident v2.5`）** 的零侵入实况照片只读 + 白名单预设/快门音原子写入 PTP 叠加补丁工具。

- **不修改** `wonder-lantern-z30` 上游仓库（保持 `git status` 干净）
- **不修改** `EG209020.BIN` / `EG209020.json`，无需重刷机身固件
- **不修改** `live_photo.c` 或 `live_photo_payload.py`
- 仅在 `WL.PATCH` 尾部叠加 `lvp_ptp`（免 `WL.DEV`、严格白名单：`0x9FA0..0x9FA2` 实况照片读写探测、`0x9FA9` 实况照片白名单删除、`0x9FA3..0x9FA8` 白名单 LUT/NP3/快门音列表、`.TMP` 原子写入与耗时统计），通过 `DEBUG_STATE_CELL (0xC1832D40) + 0x60 (S_EXT_HANDLER)` 链式透传 `prev_ext_handler`，与作者未来任何新功能或 Core API (`0x9FFA`) 并行共存。

## 目录结构

- `lvp_ptp.py`：ARMv7 Thumb-2 汇编扩展（`0x9FA0 LvpCaps`、`0x9FA1 ReadLvp`、`0x9FA2 ProbeLvp`、`0x9FA3 AssetList`、`0x9FA4 AssetBeginWrite`、`0x9FA5 AssetWriteChunk`、`0x9FA6 AssetCommitWrite`、`0x9FA7 AssetAbortWrite`、`0x9FA8 AssetWriteStats`、`0x9FA9 DeleteLvp`，末尾附 `NFLOWLVPDEL1`、`NFLOWASSET1` 与 `NFLOWLVP1` 幂等标记；支持独立无源码汇编）
- **`inject_wl_patch.py` + `inject_patch.bat`（主推，零源码依赖）**：直接把作者 GUI 生成的任意 `WL.PATCH` 无损追加 `lvp_ptp` 并重算 CRC32
- `apply_and_build.py` + `build_patch.ps1`（备选）：从 `wonder-lantern-z30` 源码树执行 preflight 自检并叠加构建
- `tests/test_lvp_ptp_unicorn.py`：Unicorn 2.1.4 离线 12 场景仿真测试（含成品 `WL.PATCH` 无损注入往返、自动找卡 mock、文件管理器选文件/双模式菜单与 `0x9FA3..0x9FA7` 原子写入/异常回滚校验）

## 自定义 PTP 操作码（均免 `WL.DEV`）

### 1. 实况照片只读通道（`0x9FA0..0x9FA2`）

仅访问白名单路径：

```text
A:\DCIM\<folder>\LVP_<num>.JPG
  folder: ^[0-9]{3}[A-Z0-9_]{5}$   (例: 100NZ_30)
  num:    0..9999                  (格式化为 4 位十进制)
```

拒绝 `..`、`/`、`\`、小写字母、空字节、非 ASCII 及任意越界路径（返回 `0x201D INVALID_PARAMETER` 且零调用 `FS_OPEN`）。

| Opcode | 名称 | 参数 (u32 LE) | 数据阶段 (camera → host, LE) | 响应码 |
| --- | --- | --- | --- | --- |
| `0x9FA0` | `LvpCaps` | 无 | 16 B：`{magic=0x3150564C("LVP1"), version=1, flags=7, max_chunk}`（`bit 0`=LVP 读取/探测，`bit 1`=预设/快门音列表与原子写入，`bit 2`=LVP 白名单删除；`>=512 KiB` 按 `512 KiB` 对齐，原厂 `0x1FFFF8 → 0x180000`） | `0x2001` / `0x2007` / `0x2002` |
| `0x9FA1` | `ReadLvp` | `(folder_le0, folder_le1, num, offset, max_len)` | 最多 `min(max_len, DATA_CAPACITY(), remaining)` 字节原始文件切片；`offset >= size` 返回 0 B | `0x2001` / `0x2002` / `0x2007` / `0x201D` |
| `0x9FA2` | `ProbeLvp` | `(folder_le0, folder_le1, start_num, count)`（`1..64`） | `{u32 found_count, {u32 num, u32 size} * found_count}` | `0x2001` / `0x2002` / `0x2007` / `0x201D` |
| `0x9FA9` | `DeleteLvp` | `(folder_le0, folder_le1, num)` | 无（仅白名单 `LVP_nnnn.JPG`：先只读 `FS_OPEN` 确认存在，关闭后调 `FILE_DELETE`，再只读 `FS_OPEN` 确认已移除） | `0x2001` / `0x2009`（不存在）/ `0x2002`（仍在卡上或失败）/ `0x201D` |

### 2. 白名单预设与快门音列表/原子写入（`0x9FA3..0x9FA7`，`flags & 0x02`）

严格映射固定槽位路径（主机不传文件路径）：

- `kind=1`（照片 LUT）：`slot=1..16` → `A:\Z30\LUT\LUT01..16.YF4`（列表兼容旧名 `LUT1..9.YF4`），大小 `1..18 MiB`（`18,874,368` B）
- `kind=2`（云创色彩 NP3）：`slot=1..16` → `A:\Z30\NP3\B01..16.YF4`（列表兼容旧名 `B1..9.YF4`、`C1..9.YF4`），大小 `1..2 KiB`（`2,048` B）
- `kind=3`（快门声音）：`slot=0` → `A:\SHUTTER.WAV`，`slot=1..4` → `A:\SHUTTER\1..4.WAV`，大小 `46..17,324` B

| Opcode | 名称 | 参数 (u32 LE) | 数据阶段 | 响应码 |
| --- | --- | --- | --- | --- |
| `0x9FA3` | `AssetList` | `(kind)` | Camera → Host：`{u32 kind, u32 count}` + `count × 44 B {u32 slot, u32 present, u32 size, char name[32]}`（`count=16/16/5`） | `0x2001` / `0x2002` / `0x2007` / `0x201D` |
| `0x9FA4` | `AssetBeginWrite` | `(kind, slot, total_size, expected_crc32)` | 无（创建同目录 `.TMP` 文件，初始化 IEEE CRC-32） | `0x2001` / `0x2002` / `0x201D` |
| `0x9FA5` | `AssetWriteChunk` | `(offset)` | Host → Camera（`DATA_OUT`），须顺序追加 `offset == written` | `0x2001` / `0x2002` / `0x201D` |
| `0x9FA6` | `AssetCommitWrite` | 无 | 无（校验长度与 CRC-32，关 `.TMP`、删旧目标、原子 `FILE_RENAME`；失败清理 `.TMP`） | `0x2001` / `0x2002` |
| `0x9FA7` | `AssetAbortWrite` | 无 | 无（关闭并删除 `.TMP`，幂等返回 `0x2001`） | `0x2001` |

> **真机目录提示**：当前未挂接 `MKDIR`，若 SD 卡上尚不存在 `Z30\LUT\`、`Z30\NP3\` 或 `SHUTTER\` 目录，首次写入 `OBJ_OPEN(CREATE)` 会返回 `0x2002`。请预先在 SD 卡建好对应空目录（作者构建器导卡时会自动创建）。
> **`WL.PATCH` 远程更新**直接复用常驻底座 `EG209020.BIN` 已内置的 `0x9FF2..0x9FF5`（`target_id = 0` → `A:\Z30\WL.PATCH`），写入后重启相机生效。

说明：
- `folder_le0` / `folder_le1` 为 8 字节 ASCII 按小端拆分为两个 `u32`（例如 `"100NZ_30"` → `0x4E303031`, `0x30335F5A`）。
- 读文件前先执行 `CACHE_CI (0x10204B7C)` 防止脏缓存行覆盖 DMA 读入数据；`got > 0` 时读取后执行 `CACHE_CI` + `CACHE_CLEAN (0x10204B0C)` 再调用 `SEND_DATA`。
- `FS_SEEK (0x102C8A98)` 的返回值寄存器按 Z30 固件真实约定忽略，仅读取输出指针。
- 无论 `FS_SEEK` / `FS_READ` 成功或失败，每次成功的 `FS_OPEN` 均成对调用 `FS_CLOSE`。

## 方式 A（主推）：双击双模式 / 拖拽一键注入（零源码依赖）

不需要作者源码、不需要 `Z_30_0120.bin`、不需要重新编译作者工程（只需 Python 3 + Keystone）：

### A1. 双击选择模式（支持免插拔 SD 卡）
直接**双击 `inject_patch.bat`**，按提示选择：
- **`[1]` 自动检测已插 SD 卡/U 盘（`--auto-sd`）**：仅扫描 Windows 可移动驱动器（`DRIVE_REMOVABLE`，严格跳过固定硬盘与系统盘 `C:`），查找 `Z30\WL.PATCH`（兼查同目录 FAT32 短名 `WL.PAT`）；单卡直接展示详情、多卡编号选择；输入 **`Y`** 后自动备份为 `.bak`、校验 CRC-32 与 `card.parse()` 并原子替换。
- **`[2]` 打开文件管理器手动选择本地 `WL.PATCH`（`--pick`）**：无需拔 SD 卡，弹出系统文件选择框选定作者生成的 `WL.PATCH` 后，**不修改原文件**，直接打包输出至 `<repo>\output\Z30\WL.PATCH`（附 `inject-report.json` 与 `SHA256SUMS.txt`；若旧输出已存在会先询问 `Y/N` 并备份 `.bak`）；随后传到手机用 NikonFlow 设置页「更新相机 WL.PATCH」无线推送即可。

### A2. 拖拽任意 `WL.PATCH` 到图标上
1. 直接将作者 `WonderLanternZ30.exe` 输出的新 `WL.PATCH` 文件拖拽到 **`inject_patch.bat`** 图标上；
2. 同样会先展示文件信息、提醒输入 `Y/N` 确认、自动备份为 `.bak`，校验通过后原子替换（若已含 `NFLOWLVP1` 会提示无需重复注入并跳过）。

命令行调用示例：

```powershell
# 交互式模式选择（1=自动找卡，2=文件管理器选文件）
python <repo>\inject_wl_patch.py --interactive --verify-repo "<wonder-lantern-z30>"

# 直接打开文件管理器选择 WL.PATCH（输出到本项目 output\Z30\WL.PATCH）
python <repo>\inject_wl_patch.py --pick --verify-repo "<wonder-lantern-z30>"

# 自动找卡（仅预演不写入）
python <repo>\inject_wl_patch.py --auto-sd --dry-run

# 自动找卡（交互确认 + 备份 + 原子替换）
python <repo>\inject_wl_patch.py --auto-sd --verify-repo "<wonder-lantern-z30>"

# 指定输入并输出到本项目 output\ 目录（不修改原文件）
python <repo>\inject_wl_patch.py `
  "路径\到\作者新出的\WL.PATCH" `
  --out-dir "<repo>\output" `
  --verify-repo "<wonder-lantern-z30>" `
  --overwrite
```

## 方式 B（备选）：从源码树一键重打 `WL.PATCH`

```powershell
powershell -ExecutionPolicy Bypass -File <repo>\build_patch.ps1 -OverwritePatch
```

若上游目录或输出目录变化，可显式传参：

```powershell
powershell -ExecutionPolicy Bypass -File <repo>\build_patch.ps1 `
  -Repo "<wonder-lantern-z30>" `
  -Source "<path>\Z_30_0120.bin" `
  -EgDir "<path>\WonderLanternZ30\output\card" `
  -Out "<repo>\output" `
  -OverwritePatch
```

若上游改动了 `DEBUG_STATE_CELL`、`S_EXT_HANDLER`、`FS_*`、`DATA_*`、`LOOKUP_PROLOGUE`、`INFO_FIELDS` 或覆盖了 `0x102F8C74`，`apply_and_build.py` 会在 preflight 阶段立即报错中止，不会盲打补丁。

## 离线仿真测试

```powershell
python <repo>\tests\test_lvp_ptp_unicorn.py
```

## 放入 SD 卡与安全回退

1. 备份 SD 卡原有 `Z30\WL.PATCH`（若存在 `Z30\WL.PAT` 也一并备份）。
2. 将 `<repo>\output\Z30\WL.PATCH` 复制到 SD 卡 `Z30\WL.PATCH`（若 SD 卡是 FAT32，建议加 `-Fat32Compat` 参数同时生成相同内容的 `Z30\WL.PAT`）。
3. **不要**替换或重刷 `EG209020.BIN`。
4. 开机后检查 `Z30\WL.LOG`，首行必须包含 `WL.PATCH S=01`。
5. **应急回退（`WL.SKIP`）**：若出现任何异常，在 SD 卡 `Z30\` 目录创建空文件 `WL.SKIP` 即可跳过补丁加载并回到原厂状态（`WL.LOG` 记录 `S=0F`）；随后删回备份的旧 `WL.PATCH` 并删除 `WL.SKIP` 即可恢复。

## 真机实测清单

1. 插卡开机，确认状态页显示已加载且 `Z30\WL.LOG` 为 `S=01`。
2. 确认实况照片、预拍摄、Open Gate、LUT、菜单等既有功能工作正常。
3. 通过 **USB** 依次发送 `0x9FA0 LvpCaps`、`0x9FA2 ProbeLvp`（覆盖有/无 `LVP_nnnn.JPG` 及重号 `+20` 窗口）、`0x9FA1 ReadLvp`（分块下载并与读卡器取出的 `LVP_nnnn.JPG` 比对 SHA-256），同时验证非法 `folder` 返回 `0x201D`。
4. 通过 **Wi-Fi（PTP/IP TCP 15740）** 重复步骤 3，并确认普通照片与实时取景无断连或降速。
5. 将 `Z30\WL.LOG`、USB/Wi-Fi 响应码与下载文件 SHA-256 比对结果回传供下一阶段 Android 对接验收。

## 致谢上游项目

感谢以下开源项目与创作者：

- [WonderLantern/wonder-lantern-z30](https://github.com/WonderLantern/wonder-lantern-z30)（上游 `WL.PATCH` 构建与 `EG209020.BIN` 底座生态；MIT / MIT-NC / Community License）
- [WonderLantern/WonderLantern-z6](https://github.com/WonderLantern/WonderLantern-z6) & [WonderLantern/wonder-lantern-z5](https://github.com/WonderLantern/wonder-lantern-z5)（`.YF4` LUT / 自定义快门音与实况照片 LVP 格式契约参考）
- [keystone-engine/keystone](https://github.com/keystone-engine/keystone)（GPL-2.0，ARMv7 Thumb-2 汇编）
- [unicorn-engine/unicorn](https://github.com/unicorn-engine/unicorn)（离线仿真测试框架）
