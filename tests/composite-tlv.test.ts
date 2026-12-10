import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  buildChildOverflowSmuggleSection,
  buildDeepNestingTlvSection,
  buildDuplicateSiblingTagSection,
  buildInnerPayloadWithRawTlvSection,
  buildCraftedFrameWithValidCrcs,
  canonicalLogicalDigest,
  countTlvNodes,
  decodeRecordFrameAt,
  decodeTlvSection,
  DEFAULT_DECODE_BUDGET,
  DeterministicPrng,
  encodeArchive,
  encodeContainerHeader,
  encodeRecordFrame,
  encodeTlvSection,
  EvidenceLedger,
  getKnownTlvTagSpec,
  hasCriticalExtensions,
  isCompositeTlvEntry,
  projectV2ArchiveToV1,
  rehydrateV1CompatArchive,
  resolveDecodeBudget,
  runAdversarialCampaign,
  scanArchiveStream,
  STBF_HEADER_BYTES,
  StubRecord,
  TLV_TAG_COOP_POLICY_CONTAINER,
  TLV_TAG_MERCHANT_LIMIT_CODE,
  TLV_TAG_OPERATOR_BADGE,
  TLV_TAG_TERMINAL_AUDIT,
  TLV_TAG_VALIDITY_WINDOW,
  TLV_TAG_VALID_FROM_SEC,
  TLV_TAG_VALID_UNTIL_SEC,
  TlvEntry,
  tlvTreeDepth,
  upgradeArchiveToV2,
  WireCodecError,
} from '../src/index';

function assertWireError(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof WireCodecError, `期望抛出 WireCodecError，实际为 ${String(err)}`);
    assert.equal(err.code, expectedCode, `错误码不符: ${String(err)}`);
    return true;
  });
}

const ISSUE_RECORD: StubRecord = {
  boothId: 'BOOTH-CINEMA-H1',
  recordSeq: 1,
  operation: 'ISSUE_STUB',
  stubSerial: 'STUB-COMPOSITE-001',
  eventTimestampSec: 1_765_390_000,
  seatZone: 'HALL-1-ROW-B',
};

function nestedPolicy(iter = 0): TlvEntry[] {
  return [{
    tag: TLV_TAG_COOP_POLICY_CONTAINER,
    critical: true,
    children: [{
      tag: TLV_TAG_VALIDITY_WINDOW,
      critical: true,
      children: [
        { tag: TLV_TAG_VALID_FROM_SEC, critical: true, data: { kind: 'uint32', value: 1_765_390_000 + iter } },
        { tag: TLV_TAG_VALID_UNTIL_SEC, critical: true, data: { kind: 'uint32', value: 1_765_400_000 + iter } },
      ],
    }, {
      tag: TLV_TAG_MERCHANT_LIMIT_CODE,
      critical: true,
      data: { kind: 'utf8', value: 'MERCHANT-LIMIT-7' },
    }],
  }];
}

function rawTlvFrame(sectionBytes: Uint8Array, opts?: { readonly recordSeq?: number; readonly stubSerial?: string }): Buffer {
  const payload = buildInnerPayloadWithRawTlvSection(
    'BOOTH-RAW-TLV',
    opts?.stubSerial ?? 'STUB-RAW-TLV-001',
    1_765_391_000,
    sectionBytes,
  );
  return buildCraftedFrameWithValidCrcs(payload, {
    frameVersion: 2,
    compressed: false,
    hasExtensions: true,
    recordSeq: opts?.recordSeq ?? 902,
    declaredCompressedLength: payload.byteLength,
    declaredUncompressedLength: payload.byteLength,
  });
}

describe('有界复合 TLV 编解码：层级嵌套、预算与严格闭合', () => {
  it('往返四层复合容器并保持层级结构与 critical 分级', () => {
    const record: StubRecord = {
      ...ISSUE_RECORD,
      extensions: [
        ...nestedPolicy(),
        { tag: TLV_TAG_TERMINAL_AUDIT, critical: false, data: { kind: 'utf8', value: 'AUDIT-TERMINAL-9' } },
      ],
    };
    const frame = encodeRecordFrame(record, { frameVersion: 2, compress: true });
    const decoded = decodeRecordFrameAt(frame, 0);
    assert.equal(tlvTreeDepth(decoded.record.extensions), 3);
    assert.equal(countTlvNodes(decoded.record.extensions), 6);
    assert.equal(hasCriticalExtensions(decoded.record), true);
    assert.equal(decoded.logicalDigest, canonicalLogicalDigest(record));

    const policy = decoded.record.extensions![0]!;
    assert.ok(isCompositeTlvEntry(policy));
    const window = policy.children[0]!;
    assert.ok(isCompositeTlvEntry(window));
    assert.deepEqual(window.children.map((c) => c.tag), [TLV_TAG_VALID_FROM_SEC, TLV_TAG_VALID_UNTIL_SEC]);
  });

  it('拒绝超过 4 层默认深度预算的编码，并允许按配置放宽', () => {
    const tooDeep: TlvEntry[] = [{
      tag: TLV_TAG_COOP_POLICY_CONTAINER,
      children: [{
        tag: TLV_TAG_VALIDITY_WINDOW,
        children: [{
          tag: TLV_TAG_COOP_POLICY_CONTAINER,
          children: [{
            tag: TLV_TAG_VALIDITY_WINDOW,
            children: [{ tag: TLV_TAG_VALID_FROM_SEC, data: { kind: 'uint32', value: 1 } }],
          }],
        }],
      }],
    }];
    assertWireError(() => encodeTlvSection(tooDeep, DEFAULT_DECODE_BUDGET), 'PAYLOAD_TLV_DEPTH_EXCEEDED');
    const relaxed = resolveDecodeBudget({ maxTlvDepth: 8 });
    const encoded = encodeTlvSection(tooDeep, relaxed);
    const parsed = decodeTlvSection(encoded, 0, encoded.byteLength, 0, relaxed);
    assert.equal(tlvTreeDepth(parsed.entries), 5);
  });

  it('在数千层嵌套炸弹输入上零栈溢出并以深度错误码拒收', () => {
    for (const depth of [1000, 5000]) {
      const section = buildDeepNestingTlvSection(depth);
      // 未压缩帧的 HTTPS 直接载荷通道：压缩与解压长度相等，但由 TLV 深度预算拦截。
      assert.ok(section.byteLength < DEFAULT_DECODE_BUDGET.maxFrameUncompressedBytes);
      const frame = rawTlvFrame(section);
      assertWireError(() => decodeRecordFrameAt(frame, 0), 'PAYLOAD_TLV_DEPTH_EXCEEDED');
    }

    // 超出单帧压缩长度预算的极深炸弹必须先在帧头预算处被拒收，同样零栈溢出。
    const oversized = buildDeepNestingTlvSection(7000);
    assert.ok(oversized.byteLength > DEFAULT_DECODE_BUDGET.maxFrameCompressedBytes);
    assert.ok(oversized.byteLength < DEFAULT_DECODE_BUDGET.maxFrameUncompressedBytes);
    assertWireError(() => decodeRecordFrameAt(rawTlvFrame(oversized), 0), 'BUDGET_COMPRESSED_SIZE_EXCEEDED');
  });

  it('单帧 TLV 节点总数超预算时以节点预算错误码拒收', () => {
    const children: TlvEntry[] = [];
    for (let i = 0; i < 12; i += 1) {
      children.push({ tag: TLV_TAG_OPERATOR_BADGE + i, data: { kind: 'utf8', value: `OP-${i}` } });
    }
    const wide: TlvEntry[] = [
      { tag: TLV_TAG_COOP_POLICY_CONTAINER, children },
      { tag: TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'audit' } },
    ];
    const tightBudget = resolveDecodeBudget({ maxTlvNodes: 6, maxTlvCount: 16 });
    assertWireError(() => encodeTlvSection(wide, tightBudget), 'PAYLOAD_TLV_NODE_BUDGET_EXCEEDED');
  });

  it('子 TLV 越过直接父容器尾界但仍在帧内时以走私错误码拒收', () => {
    const frame = rawTlvFrame(buildChildOverflowSmuggleSection());
    assertWireError(() => decodeRecordFrameAt(frame, 0), 'PAYLOAD_TLV_CHILD_OVERFLOW');
  });

  it('同级重复标签以重复标签错误码拒收', () => {
    const frame = rawTlvFrame(buildDuplicateSiblingTagSection());
    assertWireError(() => decodeRecordFrameAt(frame, 0), 'PAYLOAD_TLV_DUPLICATE_TAG');
  });

  it('未知 critical 标签明确拒收，未知 ancillary 标签逐字节原样透传', () => {
    const unknownCritical = Buffer.concat([
      Buffer.from([1]),
      Buffer.from([0x7a, 0x80 | 3, 0x00, 0x02]),
      Buffer.from([0xde, 0xad]),
    ]);
    assertWireError(() => decodeRecordFrameAt(rawTlvFrame(unknownCritical), 0), 'PAYLOAD_TLV_UNKNOWN_CRITICAL');

    const unknownAncillaryValue = Buffer.from([0x31, 0x7f, 0x00, 0x00]);
    const unknownAncillary = Buffer.concat([
      Buffer.from([1]),
      Buffer.from([0x7c, 0x03, 0x00, unknownAncillaryValue.byteLength]),
      unknownAncillaryValue,
    ]);

    const frame = rawTlvFrame(unknownAncillary);
    const decoded = decodeRecordFrameAt(frame, 0);
    const opaque = decoded.record.extensions![0]!;
    assert.ok('opaque' in opaque);
    assert.deepEqual(Buffer.from((opaque as { opaque: { value: Uint8Array } }).opaque.value), unknownAncillaryValue);

    // v2 重打包后未知 ancillary 原始字节与层级完全不变。
    const repacked = encodeRecordFrame(decoded.record, { frameVersion: 2, compress: false });
    const repackedDecoded = decodeRecordFrameAt(repacked, 0);
    const repackedOpaque = repackedDecoded.record.extensions![0]!;
    assert.deepEqual(
      Buffer.from((repackedOpaque as { opaque: { value: Uint8Array } }).opaque.value),
      unknownAncillaryValue,
    );
  });

  it('已注册标签的 critical 标志位翻转以分级不符错误码拒收', () => {
    const flipped = Buffer.concat([
      Buffer.from([1]),
      // 标签 0x21 注册为 critical 容器，这里清掉 critical 位并改为标量 UTF-8
      Buffer.from([TLV_TAG_VALIDITY_WINDOW, 0x01, 0x00, 0x03]),
      Buffer.from('abc', 'utf8'),
    ]);
    assertWireError(() => decodeRecordFrameAt(rawTlvFrame(flipped), 0), 'PAYLOAD_TLV_CRITICALITY_MISMATCH');

    // 已知 critical 标签不得编码为 ancillary。
    assertWireError(
      () => encodeTlvSection([{ tag: TLV_TAG_VALID_FROM_SEC, critical: false, data: { kind: 'uint32', value: 1 } }], DEFAULT_DECODE_BUDGET),
      'PAYLOAD_TLV_CRITICALITY_MISMATCH',
    );
  });

  it('严格 UTF-8：复合容器内文本字段含非法字节时拒收', () => {
    const badTextLeaf = Buffer.concat([
      Buffer.from([1]),
      Buffer.from([TLV_TAG_COOP_POLICY_CONTAINER, 0x80 | 4, 0x00, 0x07]),
      Buffer.from([1]),
      Buffer.from([TLV_TAG_MERCHANT_LIMIT_CODE, 0x80 | 1, 0x00, 0x02]),
      Buffer.from([0xff, 0xfe]),
    ]);
    assertWireError(() => decodeRecordFrameAt(rawTlvFrame(badTextLeaf), 0), 'PAYLOAD_INVALID_UTF8');
  });
});

describe('复合扩展的规范逻辑摘要：critical 必纳入、ancillary 忽略', () => {
  it('仅在 ancillary 追踪标签上增减不改变摘要；critical 结构或取值不同则摘要不同', () => {
    const base: StubRecord = { ...ISSUE_RECORD, extensions: nestedPolicy(0) };
    const withAncillary: StubRecord = {
      ...ISSUE_RECORD,
      extensions: [...nestedPolicy(0), { tag: TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'AUDIT-EXTRA' } }],
    };
    assert.equal(canonicalLogicalDigest(base), canonicalLogicalDigest(withAncillary));

    const changedCritical: StubRecord = { ...ISSUE_RECORD, extensions: nestedPolicy(1) };
    assert.notEqual(canonicalLogicalDigest(base), canonicalLogicalDigest(changedCritical));

    const flattened: StubRecord = {
      ...ISSUE_RECORD,
      extensions: [{
        tag: TLV_TAG_COOP_POLICY_CONTAINER,
        children: [
          { tag: TLV_TAG_VALID_FROM_SEC, data: { kind: 'uint32', value: 1_765_390_000 } },
          { tag: TLV_TAG_VALID_UNTIL_SEC, data: { kind: 'uint32', value: 1_765_400_000 } },
          { tag: TLV_TAG_MERCHANT_LIMIT_CODE, data: { kind: 'utf8', value: 'MERCHANT-LIMIT-7' } },
        ],
      }],
    };
    assert.notEqual(canonicalLogicalDigest(base), canonicalLogicalDigest(flattened));
  });
});

describe('v2 → v1 受控兼容投影与回升对账', () => {
  const records: readonly StubRecord[] = [
    { ...ISSUE_RECORD, recordSeq: 1, stubSerial: 'STUB-PROJ-1' },
    {
      boothId: 'BOOTH-CINEMA-H1', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-PROJ-1',
      eventTimestampSec: 1_765_391_000, perkCode: 'PERK-PROJ-500', discountCents: 500,
      extensions: [
        ...nestedPolicy(0),
        { tag: TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'AUDIT-ONLY' } },
      ],
    },
    {
      boothId: 'BOOTH-MALL-M9', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-PROJ-2',
      eventTimestampSec: 1_765_392_000, seatZone: 'MALL-ATRIUM-C',
      extensions: [{ tag: TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'ANCILLARY-ONLY' } }],
    },
  ];

  it('严格模式阻断 critical 帧，受控导出生成强摘要绑定契约并能无损回升', () => {
    const v2Archive = encodeArchive(records, { containerVersion: 2, frameVersion: 2, compress: true });
    assertWireError(() => projectV2ArchiveToV1(v2Archive), 'V1_EXPORT_CRITICAL_EXT_PRESENT');

    const projection = projectV2ArchiveToV1(v2Archive, { allowCriticalContractExport: true });
    assert.equal(projection.criticalFramesProjected, 1);
    assert.equal(projection.ancillaryOnlyFramesProjected, 2);
    assert.equal(projection.criticalRestrictionsPreserved, true);
    assert.ok(projection.contract);
    assert.equal(projection.contract!.bindings.length, 1);

    // 投影 v1 归档可被 v1 环境干净重扫，且主帧逻辑摘要与 v2 语义一致（无 TLV）。
    const v1Scan = scanArchiveStream(projection.projectedBuffer, { resyncOnCorruption: false });
    assert.equal(v1Scan.isClean, true);
    assert.equal(v1Scan.frames.length, 3);
    assert.ok(v1Scan.frames.every((frame) => frame.frameVersion === 1));
    assert.ok(v1Scan.frames.every((frame) => frame.record.extensions === undefined));

    const rehydrated = rehydrateV1CompatArchive(projection.projectedBuffer, projection.contract!);
    assert.equal(rehydrated.verifiedBindings, 1);
    assert.equal(rehydrated.criticalNodesRestored, 5);
    const restored = rehydrated.rehydratedScan.frames.find((f) => f.record.recordSeq === 2 && f.record.boothId === 'BOOTH-CINEMA-H1')!;
    assert.equal(tlvTreeDepth(restored.record.extensions), 3);
    assert.equal(restored.logicalDigest, v2ScanDigest(v2Archive, 'BOOTH-CINEMA-H1', 2));
  });

  it('仅含 ancillary 扩展的 v2 帧直接投影为逻辑等价纯净 v1 帧', () => {
    const ancillaryOnly = records.map((record) => ({ ...record, extensions: [{ tag: TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8' as const, value: 'TRACE' } }] }));
    const v2Archive = encodeArchive(ancillaryOnly, { containerVersion: 2, frameVersion: 2, compress: true });
    const projection = projectV2ArchiveToV1(v2Archive);
    assert.equal(projection.strictMode, true);
    assert.equal(projection.criticalFramesProjected, 0);
    assert.equal(projection.ancillaryOnlyFramesProjected, 3);
    const v1Scan = scanArchiveStream(projection.projectedBuffer, { resyncOnCorruption: false });
    assert.equal(v1Scan.frames.length, 3);
    assert.ok(v1Scan.frames.every((frame) => frame.logicalDigest === canonicalLogicalDigest(frame.record)));
  });

  it('回升时篡改 v1 主帧金额或调换契约摘要均被拒绝', () => {
    const v2Archive = encodeArchive(records, { containerVersion: 2, frameVersion: 2, compress: true });
    const projection = projectV2ArchiveToV1(v2Archive, { allowCriticalContractExport: true });

    const tamperedContract = JSON.parse(JSON.stringify(projection.contract));
    tamperedContract.bindings[0].sourceLogicalDigest = 'f'.repeat(64);
    assertWireError(() => rehydrateV1CompatArchive(projection.projectedBuffer, tamperedContract), 'V1_EXPORT_CONTRACT_MISMATCH');

    // 翻转契约封印字段。
    const resealed = JSON.parse(JSON.stringify(projection.contract));
    resealed.manifestSealSha256 = '0'.repeat(64);
    assertWireError(() => rehydrateV1CompatArchive(projection.projectedBuffer, resealed), 'V1_EXPORT_CONTRACT_MISMATCH');

    // 用不匹配的 v1 归档回升。
    const otherArchive = encodeArchive([ISSUE_RECORD], { containerVersion: 1, frameVersion: 1, compress: false });
    assertWireError(() => rehydrateV1CompatArchive(otherArchive, projection.contract!), 'V1_EXPORT_CONTRACT_MISMATCH');
  });

  it('回升 v2 与原 v2 流共同汇入台账时判为跨版本等价重复而非冲突', () => {
    const v2Archive = encodeArchive(records, { containerVersion: 2, frameVersion: 2, compress: true });
    const projection = projectV2ArchiveToV1(v2Archive, { allowCriticalContractExport: true });
    const rehydrated = rehydrateV1CompatArchive(projection.projectedBuffer, projection.contract!);
    const originalScan = scanArchiveStream(v2Archive, { resyncOnCorruption: false });

    const ledger = new EvidenceLedger();
    ledger.ingestScanResult(originalScan, 'v2-origin');
    const snap = ledger.ingestScanResult(rehydrated.rehydratedScan, 'v2-rehydrated');
    assert.equal(snap.summary.conflictingPayloadDuplicates, 0);
    assert.equal(snap.summary.frozenConflictStubs, 0);
    // 无扩展帧回升后与原帧逐字节一致（EXACT_WIRE_DUP），带扩展帧按规范摘要等价去重。
    assert.equal(
      snap.summary.crossVersionEquivDuplicates + snap.summary.exactWireDuplicates,
      records.length,
    );
    assert.ok(snap.summary.crossVersionEquivDuplicates >= 2);
    assert.ok(snap.stubs.every((stub) => stub.status !== 'FROZEN_CONFLICT'));
  });

  it('降级剥离无 critical 的伪造 v1 帧与受限 v2 帧同序号汇入时判为冲突', () => {
    const v2Archive = encodeArchive(records, { containerVersion: 2, frameVersion: 2, compress: true });
    const projection = projectV2ArchiveToV1(v2Archive, { allowCriticalContractExport: true });
    const rehydrated = rehydrateV1CompatArchive(projection.projectedBuffer, projection.contract!);
    const strippedScan = scanArchiveStream(projection.projectedBuffer, { resyncOnCorruption: false });

    const ledger = new EvidenceLedger();
    ledger.ingestScanResult(rehydrated.rehydratedScan, 'v2-rehydrated');
    const snap = ledger.ingestScanResult(strippedScan, 'v1-stripped');
    assert.equal(snap.summary.conflictingPayloadDuplicates, 1);
    assert.equal(snap.summary.frozenConflictStubs, 1);
    const frozen = snap.stubs.find((stub) => stub.stubSerial === 'STUB-PROJ-1')!;
    assert.equal(frozen.status, 'FROZEN_CONFLICT');
  });
});

function v2ScanDigest(archive: Uint8Array, boothId: string, recordSeq: number): string {
  const scan = scanArchiveStream(archive, { resyncOnCorruption: false });
  return scan.frames.find((f) => f.record.boothId === boothId && f.record.recordSeq === recordSeq)!.logicalDigest;
}

describe('跨版本台账等价去重：ancillary 增减幂等、critical 不一致冲突', () => {
  it('仅在 ancillary 上增减（含未知 ancillary 原文）判为 CROSS_VERSION_EQUIV_DUP', () => {
    const base: StubRecord = {
      ...ISSUE_RECORD,
      extensions: [{ tag: TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'TRACE-A' } }],
    };
    const withExtraAncillary: StubRecord = {
      ...ISSUE_RECORD,
      extensions: [
        { tag: TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'TRACE-A' } },
        { tag: 0x7e, critical: false, data: { kind: 'bytes', value: Uint8Array.from([0x01, 0x02, 0x03]) } },
      ],
    };
    const baseArchive = encodeArchive([base], { containerVersion: 2, frameVersion: 2, compress: true });
    const variantArchive = encodeArchive([withExtraAncillary], { containerVersion: 2, frameVersion: 2, compress: true });
    const ledger = new EvidenceLedger();
    ledger.ingestScanResult(scanArchiveStream(baseArchive), 'base');
    const snap = ledger.ingestScanResult(scanArchiveStream(variantArchive), 'variant');
    assert.equal(snap.summary.crossVersionEquivDuplicates, 1);
    assert.equal(snap.summary.conflictingPayloadDuplicates, 0);
    assert.equal(snap.summary.frozenConflictStubs, 0);
  });

  it('同序号一方带 critical 限制、另一方被剥离为无限制 v1 记录时判为冲突并冻结', () => {
    const restricted: StubRecord = { ...ISSUE_RECORD, extensions: nestedPolicy(0) };
    const stripped: StubRecord = { ...ISSUE_RECORD };
    const restrictedArchive = encodeArchive([restricted], { containerVersion: 2, frameVersion: 2, compress: true });
    const strippedV1Archive = encodeArchive([stripped], { containerVersion: 1, frameVersion: 1, compress: false });
    const ledger = new EvidenceLedger();
    ledger.ingestScanResult(scanArchiveStream(restrictedArchive), 'restricted-v2');
    const snap = ledger.ingestScanResult(scanArchiveStream(strippedV1Archive), 'stripped-v1');
    assert.equal(snap.summary.conflictingPayloadDuplicates, 1);
    assert.equal(snap.summary.frozenConflictStubs, 1);
    const frozen = snap.stubs.find((stub) => stub.stubSerial === ISSUE_RECORD.stubSerial)!;
    assert.equal(frozen.status, 'FROZEN_CONFLICT');
  });

  it('critical 权限提升（伪造额外 critical 限制）同样判为冲突', () => {
    const plain: StubRecord = { ...ISSUE_RECORD };
    const forgedCritical: StubRecord = { ...ISSUE_RECORD, extensions: nestedPolicy(0) };
    const plainArchive = encodeArchive([plain], { containerVersion: 1, frameVersion: 1, compress: false });
    const forgedArchive = encodeArchive([forgedCritical], { containerVersion: 2, frameVersion: 2, compress: true });
    const ledger = new EvidenceLedger();
    ledger.ingestScanResult(scanArchiveStream(plainArchive), 'plain-v1');
    const snap = ledger.ingestScanResult(scanArchiveStream(forgedArchive), 'forged-v2');
    assert.equal(snap.summary.conflictingPayloadDuplicates, 1);
    assert.equal(snap.summary.frozenConflictStubs, 1);
  });
});

describe('升级器对复合 TLV 的无损保留', () => {
  it('v2 复合 critical 扩展在升格重打包后层级、取值与摘要均保持等价', () => {
    const v2Archive = encodeArchive([{ ...ISSUE_RECORD, extensions: nestedPolicy(0) }], {
      containerVersion: 2, frameVersion: 2, compress: true,
    });
    const upgraded = upgradeArchiveToV2(v2Archive, { attachProvenanceTlv: true });
    assert.equal(upgraded.manifest.logicalEquivalenceVerified, true);
    const out = upgraded.verifiedOutputScan.frames[0]!;
    assert.equal(tlvTreeDepth(out.record.extensions), 3);
    assert.equal(collectCriticalCount(out.record.extensions), 5);
    assert.equal(out.logicalDigest, scanArchiveStream(v2Archive, { resyncOnCorruption: false }).frames[0]!.logicalDigest);
  });

  it('未知 ancillary 原始字节在 v2 重打包与升级输出中零丢失', () => {
    const opaqueValue = Buffer.from([0x00, 0xff, 0x10, 0x7e, 0x99]);
    const section = Buffer.concat([
      Buffer.from([2]),
      Buffer.from([TLV_TAG_TERMINAL_AUDIT, 0x01, 0x00, 0x05]),
      Buffer.from('AUDIT', 'utf8'),
      Buffer.from([0x7b, 0x03, 0x00, opaqueValue.byteLength]),
      opaqueValue,
    ]);
    const frame = rawTlvFrame(section);
    const first = decodeRecordFrameAt(frame, 0);
    const upgraded = upgradeArchiveToV2(
      Buffer.concat([encodeContainerHeader({ containerVersion: 2 }), frame]),
      { attachProvenanceTlv: false },
    );
    const out = upgraded.verifiedOutputScan.frames[0]!;
    const opaque = out.record.extensions!.find((entry) => entry.tag === 0x7b)!;
    assert.ok('opaque' in opaque);
    assert.deepEqual(Buffer.from((opaque as { opaque: { value: Uint8Array } }).opaque.value), opaqueValue);
    assert.equal(out.logicalDigest, first.logicalDigest);
  });

  it('声明受控契约的 v1 归档无契约清单时禁止静默升级为无限制 v2', () => {
    const v2Archive = encodeArchive([{ ...ISSUE_RECORD, extensions: nestedPolicy(0) }], {
      containerVersion: 2, frameVersion: 2, compress: true,
    });
    const projection = projectV2ArchiveToV1(v2Archive, { allowCriticalContractExport: true });
    assertWireError(() => upgradeArchiveToV2(projection.projectedBuffer), 'V1_EXPORT_CONTRACT_MISMATCH');
    // 显式确认由调用方负责契约对账后方可升级（调用方已知悉需要另行保存契约）。
    const acknowledged = upgradeArchiveToV2(projection.projectedBuffer, {
      acknowledgeUnverifiedV1CompatContract: true,
    });
    assert.equal(acknowledged.manifest.logicalEquivalenceVerified, true);
  });
});

function collectCriticalCount(entries: readonly TlvEntry[] | undefined): number {
  let count = 0;
  const stack: TlvEntry[][] = entries ? [entries as TlvEntry[]] : [];
  while (stack.length > 0) {
    for (const entry of stack.pop()!) {
      if (getKnownTlvTagSpec(entry.tag)?.critical) count += 1;
      if (isCompositeTlvElement(entry)) stack.push(entry.children as TlvEntry[]);
    }
  }
  return count;
}

function isCompositeTlvElement(entry: TlvEntry): entry is TlvEntry & { readonly children: readonly TlvEntry[] } {
  return isCompositeTlvEntry(entry);
}

describe('固定种子对抗回归：复合 TLV 向量全部纳入 88+ 轮', () => {
  it('80 轮固定种子回归在严格预算下零未捕获异常与哨兵 100% 恢复', () => {
    const report = runAdversarialCampaign({ seed: 0x5eed_2026, iterations: 88 });
    assert.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations));
    assert.equal(report.sentinelChecksAttempted, report.sentinelChecksPassed);
    assert.ok(report.sentinelChecksAttempted >= 80);
    assert.equal(report.vectorCounts.DEEP_TLV_NESTING_BOMB, 8);
    assert.equal(report.vectorCounts.TLV_CHILD_OVERFLOW_SMUGGLE, 8);
    assert.equal(report.vectorCounts.TLV_DUPLICATE_SIBLING_TAG, 8);
    assert.equal(report.vectorCounts.TLV_CRITICAL_FLAG_FLIP, 8);
    assert.equal(report.vectorCounts.V2_V1_PROJECTION_ROUNDTRIP, 8);
  });

  it('多个固定种子均保持不变量且预算内的单帧原始字节有界', () => {
    for (const seed of [1, 42, 20_261_210, 0xdead_beef]) {
      const report = runAdversarialCampaign({ seed, iterations: 88 });
      assert.equal(report.allInvariantsHeld, true, `seed=${seed}: ${JSON.stringify(report.violations)}`);
      assert.ok(report.maxObservedFrameBytes <= DEFAULT_DECODE_BUDGET.maxFrameCompressedBytes + STBF_HEADER_BYTES);
    }
  });
});

describe('终端命令：受控 v1 导出、回升与 TLV 检查闭环', () => {
  it('export-v1 严格模式返回非零，受控模式产出契约并可 rehydrate-v1 回升', async () => {
    const { writeFileSync, readFileSync } = await import('node:fs');
    const { runCli } = await import('../src/cli/main');
    const workDir = mkdtempSync(join(tmpdir(), 'stubvault-tlv-'));
    try {
      const v2Path = join(workDir, 'restricted-v2.svar');
      writeFileSync(v2Path, encodeArchive([{ ...ISSUE_RECORD, extensions: nestedPolicy(0) }], {
        containerVersion: 2, frameVersion: 2, compress: true,
      }));
      const strictOut = join(workDir, 'strict-v1.svar');
      assert.equal(runCli(['export-v1', '--input', v2Path, '--output', strictOut]), 1);

      const controlledOut = join(workDir, 'controlled-v1.svar');
      assert.equal(runCli(['export-v1', '--input', v2Path, '--output', controlledOut, '--allow-critical-contract']), 0);
      const contractPath = `${controlledOut}.v1contract.json`;
      const contract = JSON.parse(readFileSync(contractPath, 'utf8'));
      assert.equal(contract.bindings.length, 1);

      const rehydratedOut = join(workDir, 'rehydrated-v2.svar');
      assert.equal(runCli([
        'rehydrate-v1', '--input', controlledOut, '--contract', contractPath, '--output', rehydratedOut,
      ]), 0);

      const rehydratedScan = scanArchiveStream(readFileSync(rehydratedOut), { resyncOnCorruption: false });
      assert.equal(rehydratedScan.frames.length, 1);
      assert.equal(tlvTreeDepth(rehydratedScan.frames[0]!.record.extensions), 3);

      assert.equal(runCli(['tlv-inspect', '--input', rehydratedOut]), 0);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('fuzz-check 支持可配置深度预算参数', async () => {
    const { runCli } = await import('../src/cli/main');
    assert.equal(runCli(['fuzz-check', '--seed', '777', '--iterations', '22', '--max-depth', '6', '--max-nodes', '96']), 0);
    assert.equal(runCli(['fuzz-check', '--seed', '777', '--iterations', '22', '--max-depth', '0']), 2);
  });

  it('确定性伪随机生成器可复现复合 TLV 对抗字节流', () => {
    const a = new DeterministicPrng(4_242);
    const b = new DeterministicPrng(4_242);
    assert.deepEqual(a.nextBytes(64), b.nextBytes(64));
    const sectionA = buildDeepNestingTlvSection(1200 + a.nextInt(300));
    const sectionB = buildDeepNestingTlvSection(1200 + b.nextInt(300));
    assert.deepEqual(sectionA, sectionB);
    assert.equal(encodeContainerHeader({ venueEpoch: 5 }).byteLength, 16);
  });
});
