# StubVault Wire

StubVault Wire 是一套面向社区广场、商业街区与影院“第二观赛现场”离线服务台的二进制票根归档编解码、损坏重同步恢复与核销证据对账引擎。各现场临时服务台在离线状态下将票根登记（`ISSUE_STUB`）、联动商户权益核销（`REDEEM_PERK`）、备注订正（`AMEND_NOTE`）与批次封口（`CHECKPOINT_SEAL`）写入紧凑的 `SVAR` 二进制容器及 `STBF` v1/v2 同步帧流。赛后集中汇入各服务台导出的字节流时，引擎可在严格内存与膨胀比预算下抵御截断流、伪造超长帧头、内层比特流越界回引与脏字节干扰，完成前瞻重同步恢复、离线格式升级与保留原始字节证据的冲突核对。

仓库内所有二进制协议规范与 `fixtures/` 目录下的演练样本均为本地虚构合成数据，不依赖任何外部网络接口或在线服务。

## 目录与模块职责

- `src/protocol/constants.ts`：定义 `SVAR` 容器与 `STBF` v1/v2 帧二进制常量、错误分类码、解码资源预算（`DecodeBudget`）以及票根业务字段约束。
- `src/protocol/checksum.ts`：提供表驱动 `CRC16-CCITT`（帧头快速同步校验）、`CRC32C`（压缩帧体完整性校验）、`SHA-256` 原始切片摘要及跨版本规范逻辑摘要计算。
- `src/protocol/bitstream.ts`：实现位级读写游标、位宽受限的最小编码变长整数，以及带窗口边界与膨胀比硬门禁的滑动窗口 LZ-RLE 压缩与防御性解压。
- `src/wire/frameCodec.ts`：负责 `SVAR` 16 字节容器头与 `STBF` 24 字节帧头编解码、前置内存预算拦截、v1 位图紧凑载荷与 v2 复合 TLV 扩展段解析。
- `src/wire/tlvCodec.ts`：实现有界复合 TLV 编解码。支持可配置最大嵌套深度（`maxTlvDepth`，默认 4）与单帧节点总数预算（`maxTlvNodes`），全程显式栈迭代、零递归；每一层子容器严格闭合于直接父容器边界，同级标签不得重复，全部文本字段严格 UTF-8 校验；未知 critical 标签明确拒收，未知 ancillary 标签保留层级与原始字节。超深嵌套、子越父界走私、同级重复标签与 critical 标志位翻转都以明确错误码拒收。
- `src/wire/resyncScanner.ts`：对损坏或夹杂伪造 `STBF` 魔数的畸形字节流执行有界前瞻重同步扫描，隔离损坏字节区间并恢复后续合法记录帧。
- `src/wire/upgrader.ts`：将历史 `STBF` v1 或混合版本归档无损升级为统一 v2 压缩容器，逐帧核验升级前后规范逻辑摘要一致性，并输出损坏旁路清单；对声明受控兼容契约保护的 v1 归档，未核对契约时禁止静默升级。
- `src/wire/v1Compat.ts`：v2 → v1 受控兼容投影。默认严格模式阻断携带 critical 兑付限制的帧，杜绝“抹掉扩展变无限制票根”；显式开启受控导出后，输出纯净 v1 归档与逐帧强摘要绑定的契约清单（源帧规范逻辑摘要、critical 原文与 SHA-256），并支持 `rehydrate` 无损回升为 v2。
- `src/reconcile/evidenceLedger.ts`：维护多服务台票根生命周期与核销结算台账，区分完全相同字节重放（`EXACT_WIRE_DUP`）、跨版本重编码等价重复（`CROSS_VERSION_EQUIV_DUP`）与篡改冲突（`CONFLICTING_PAYLOAD_DUP`），完整保留每帧原始字节偏移和哈希证据链并冻结冲突票根。
- `src/adversarial/fuzzCampaign.ts`：基于确定性伪随机种子构造超长帧头炸弹、零偏移与越界回引、伪魔数拼接和篡改重放字节流，回归核验内存预算与尾随哨兵帧恢复能力。
- `src/cli/main.ts`：提供离线归档校验、诊断检查、格式升级与确定性对抗回归的终端入口。

## 构建、测试与运行方式

编译 TypeScript 生产代码：

```bash
npm run build
```

执行完整单元测试与对抗字节流回归测试：

```bash
npm test
```

使用本地合成演练夹具运行端到端损坏恢复、v1 至 v2 格式升级、重复与篡改对账及确定性回归验证：

```bash
node dist/cli/main.js fixture-verify --fixture fixtures/community-evening-spool.json
```

其他常用离线命令示例：

```bash
node dist/cli/main.js inspect --input archive.svar
node dist/cli/main.js upgrade --input legacy-v1.svar --output upgraded-v2.svar
node dist/cli/main.js fuzz-check --seed 20261210 --iterations 60
```

复合 TLV 与跨版本受控兼容导出相关命令：

```bash
# 严格模式导出 v1：存在 critical 兑付限制时直接阻断
node dist/cli/main.js export-v1 --input restricted-v2.svar --output compat-v1.svar
# 受控兼容导出：输出 v1 归档与 <output>.v1contract.json 契约清单
node dist/cli/main.js export-v1 --input restricted-v2.svar --output compat-v1.svar --allow-critical-contract
# 依据契约清单回升为 v2，并逐帧核验 critical 限制未被篡改
node dist/cli/main.js rehydrate-v1 --input compat-v1.svar --contract compat-v1.svar.v1contract.json --output restored-v2.svar
# 汇总每帧 TLV 深度、节点数、critical 分级
node dist/cli/main.js tlv-inspect --input restored-v2.svar
# 可配置 TLV 深度与节点预算的确定性对抗回归
node dist/cli/main.js fuzz-check --seed 20261210 --iterations 88 --max-depth 4 --max-nodes 128
```

## 复合 TLV 扩展分级

`STBF v2` 扩展段中的每个条目以类型标志字节区分线格式与 critical 分级：

| 位 | 含义 |
| --- | --- |
| bit7 | critical 标志：接收方必须理解，直接决定兑付资格 |
| bit0-6 | 线格式类型：1=utf8、2=uint32、3=bytes、4=有界复合容器 |

- 已知 critical 标签（如联营策略容器 `0x20`、有效时段窗口 `0x21`、商户限制编码 `0x22`、有效起止时刻 `0x24/0x25`）参与规范逻辑摘要；其层级结构与取值任一不同都会导致台账 `CONFLICTING_PAYLOAD_DUP` 冻结。
- 已知/未知 ancillary 标签（如终端审计 `0x23`、溯源标签 `0x10..0x1f`、未知透传标签）不参与语义摘要；同序号记录仅在这些标签上增减时判为 `CROSS_VERSION_EQUIV_DUP`，未知 ancillary 原始字节在重打包后零丢失。
- 未知标签若声明 critical，接收方无法安全解释其兑付语义，直接以 `PAYLOAD_TLV_UNKNOWN_CRITICAL` 拒收；已注册标签的 critical 位被翻转则以 `PAYLOAD_TLV_CRITICALITY_MISMATCH` 拒收。
