# SlewBox Archive 回转排土试车匣离线编解码与台阶堆存验签系统

`SlewBox Archive` 面向无稳定外网的露天矿大型全回转排土机联调试车场景，提供车载闪存监测卡带的二进制归档编解码、畸形字节流有界重同步恢复、跨固件协议版本转写，以及 125 米回转扇区排料堆存与趟次封签离线验签能力。

## 核心架构与目录职责

- `src/types/contracts.ts`：定义 `SBR1`（`v1` 定长粗格网）与 `SBR2`（`v2` 位打包差分流）协议常量、五类监测记录帧数据契约、结构化故障码及 `CRC-16/MODBUS`、`CRC-32` 与 `SHA-256` 校验原语。
- `src/bitpack/`：实现位级游标 `BitReader` / `BitWriter` 与 `riceSectorCodec`，支持 72 扇区（每 5 度一格覆盖 360 度回转圆周）稀疏游程掩码和 `ZigZag + Golomb-Rice` 一阶差分编码，严格拦截一元编码商跑飞、扇区越界、重叠倒退游程、尾部非零脏填充比特及非法 UTF-8 标签。
- `src/capsule/`：实现双层校验信封编解码（`envelope.ts`）、支持任意切块输入与伪魔数前瞻边界确认的流式重同步扫描器（`streamScanner.ts`），以及带规范逻辑摘要核验和亚格网精度保护的离线跨版本转写器（`transcoder.ts`）。
- `src/bench/`：实现全回转排土运动学台账（`kinematicsLedger.ts`）与趟次封签审计器（`passAuditor.ts`），管理传感器标定基准、自移步进转场坐标原点切换、未封签趟次零点回溯订正、台阶扇区累计堆存与坡顶沉降阈值，并区分原流重放、跨版本等价重复与同序号载荷篡改冲突。
  - 回转排料帧支持**分通道在场掩码**（v2 `FLAG_PARTIAL_CHANNEL_EVIDENCE`）：排料、倾角、扭矩、坡顶沉降各自声明是否有测量证据。缺测通道的数值以零占位，但零值本身仍按真实测量解释；缺项可回溯到机组、趟次、排料序号、扇区及承载该帧的原件字节区间。
  - 审计按分项输出 `DISCHARGE_MASS` / `CREST_SETTLE` / `DRIVE_TORQUE` / 封签计数与扇区掩码。已证实的排料与沉降可闭合分项核查；扭矩缺测未补齐时状态为 `TORQUE_EVIDENCE_PENDING`，即便其他扇区实测峰值与封签一致也不放行。缺测落在排料/沉降通道时为 `EVIDENCE_PARTIAL_HOLD`。
  - 厂检站补测按整批原子受理（`submitTorqueSupplements`）：批内任一条指向原本已有效的通道、缺少目标、出处与目标帧不符、同批重复或与已受理补测实质冲突，整批拒绝，绝不把两份测量凑成一次补齐。补测可分批累积，全部缺项覆盖后方可放行。
- `src/cartridge/journalStore.ts`：提供基于原子文件替换与清单摘要校验的离线卡带持久化仓，支持崩溃遗留临时文件清理、进程重启确定性重放及绑定原始字节偏移切片的试车放行凭据签发与复验。补测提交随清单持久化并在重启后按原顺序重放；旧 `schemaVersion=1` 清单可无损升级。
- `src/cartridge/handoff.ts`：生成自包含交接件（`SBR-HANDOFF` gzip JSON，含去重出处表、缺项坐标、补测归属与分项结论），新读端凭该字节串即可核对，无需原工作库或原始卡带；同时生成旧监视台可完整表达的 SBR1 归档（部分有效排料整趟排除），并随附被排除趟次的缺测/补测关联资料（`SBR1-ASSOC`）。一千条排料、二十次扭矩缺测的合成卡带实测新台与旧台关联资料合计约 3 KiB，低于 12 KiB 预算。
- `src/fuzz/adversarialMutator.ts`：内置固定种子确定性畸形字节流变异、任意切块等价性比对与尾随合法哨兵帧恢复回归引擎，并提供 `buildSyntheticPartialTorquePass` 生成“排料/沉降可证实、扭矩部分缺测”的合成趟次。
- `src/cli/main.ts`：提供 `ingest`、`inspect`、`transcode`、`handoff`、`handoff-verify`、`partial-demo`、`fuzz-verify` 与 `demo` 命令行入口。

## 构建、测试与离线验收

使用 Node.js 22+ 与预装的 TypeScript 编译器在离线环境直接执行：

```bash
npm run build
npm test
npm run acceptance
```

命令行常见用法：

```bash
node dist/src/cli/main.js demo
node dist/src/cli/main.js fuzz-verify --seed 20261211 --iterations 48
node dist/src/cli/main.js ingest --store ./runtime-store --cartridge cart-01 --input ./sample.sbx
node dist/src/cli/main.js inspect --store ./runtime-store
node dist/src/cli/main.js transcode --input ./v1.sbx --output ./v2.sbx --to 2
node dist/src/cli/main.js partial-demo
node dist/src/cli/main.js handoff --store ./runtime-store --output ./handoff.gz
node dist/src/cli/main.js handoff-verify --input ./handoff.gz
```
