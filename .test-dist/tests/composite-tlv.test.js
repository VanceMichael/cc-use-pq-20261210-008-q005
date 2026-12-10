"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const strict_1 = __importDefault(require("node:assert/strict"));
const node_fs_1 = require("node:fs");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const node_test_1 = require("node:test");
const index_1 = require("../src/index");
function assertWireError(fn, expectedCode) {
    strict_1.default.throws(fn, (err) => {
        strict_1.default.ok(err instanceof index_1.WireCodecError, `期望抛出 WireCodecError，实际为 ${String(err)}`);
        strict_1.default.equal(err.code, expectedCode, `错误码不符: ${String(err)}`);
        return true;
    });
}
const ISSUE_RECORD = {
    boothId: 'BOOTH-CINEMA-H1',
    recordSeq: 1,
    operation: 'ISSUE_STUB',
    stubSerial: 'STUB-COMPOSITE-001',
    eventTimestampSec: 1_765_390_000,
    seatZone: 'HALL-1-ROW-B',
};
function nestedPolicy(iter = 0) {
    return [{
            tag: index_1.TLV_TAG_COOP_POLICY_CONTAINER,
            critical: true,
            children: [{
                    tag: index_1.TLV_TAG_VALIDITY_WINDOW,
                    critical: true,
                    children: [
                        { tag: index_1.TLV_TAG_VALID_FROM_SEC, critical: true, data: { kind: 'uint32', value: 1_765_390_000 + iter } },
                        { tag: index_1.TLV_TAG_VALID_UNTIL_SEC, critical: true, data: { kind: 'uint32', value: 1_765_400_000 + iter } },
                    ],
                }, {
                    tag: index_1.TLV_TAG_MERCHANT_LIMIT_CODE,
                    critical: true,
                    data: { kind: 'utf8', value: 'MERCHANT-LIMIT-7' },
                }],
        }];
}
function rawTlvFrame(sectionBytes, opts) {
    const payload = (0, index_1.buildInnerPayloadWithRawTlvSection)('BOOTH-RAW-TLV', opts?.stubSerial ?? 'STUB-RAW-TLV-001', 1_765_391_000, sectionBytes);
    return (0, index_1.buildCraftedFrameWithValidCrcs)(payload, {
        frameVersion: 2,
        compressed: false,
        hasExtensions: true,
        recordSeq: opts?.recordSeq ?? 902,
        declaredCompressedLength: payload.byteLength,
        declaredUncompressedLength: payload.byteLength,
    });
}
(0, node_test_1.describe)('有界复合 TLV 编解码：层级嵌套、预算与严格闭合', () => {
    (0, node_test_1.it)('往返四层复合容器并保持层级结构与 critical 分级', () => {
        const record = {
            ...ISSUE_RECORD,
            extensions: [
                ...nestedPolicy(),
                { tag: index_1.TLV_TAG_TERMINAL_AUDIT, critical: false, data: { kind: 'utf8', value: 'AUDIT-TERMINAL-9' } },
            ],
        };
        const frame = (0, index_1.encodeRecordFrame)(record, { frameVersion: 2, compress: true });
        const decoded = (0, index_1.decodeRecordFrameAt)(frame, 0);
        strict_1.default.equal((0, index_1.tlvTreeDepth)(decoded.record.extensions), 3);
        strict_1.default.equal((0, index_1.countTlvNodes)(decoded.record.extensions), 6);
        strict_1.default.equal((0, index_1.hasCriticalExtensions)(decoded.record), true);
        strict_1.default.equal(decoded.logicalDigest, (0, index_1.canonicalLogicalDigest)(record));
        const policy = decoded.record.extensions[0];
        strict_1.default.ok((0, index_1.isCompositeTlvEntry)(policy));
        const window = policy.children[0];
        strict_1.default.ok((0, index_1.isCompositeTlvEntry)(window));
        strict_1.default.deepEqual(window.children.map((c) => c.tag), [index_1.TLV_TAG_VALID_FROM_SEC, index_1.TLV_TAG_VALID_UNTIL_SEC]);
    });
    (0, node_test_1.it)('拒绝超过 4 层默认深度预算的编码，并允许按配置放宽', () => {
        const tooDeep = [{
                tag: index_1.TLV_TAG_COOP_POLICY_CONTAINER,
                children: [{
                        tag: index_1.TLV_TAG_VALIDITY_WINDOW,
                        children: [{
                                tag: index_1.TLV_TAG_COOP_POLICY_CONTAINER,
                                children: [{
                                        tag: index_1.TLV_TAG_VALIDITY_WINDOW,
                                        children: [{ tag: index_1.TLV_TAG_VALID_FROM_SEC, data: { kind: 'uint32', value: 1 } }],
                                    }],
                            }],
                    }],
            }];
        assertWireError(() => (0, index_1.encodeTlvSection)(tooDeep, index_1.DEFAULT_DECODE_BUDGET), 'PAYLOAD_TLV_DEPTH_EXCEEDED');
        const relaxed = (0, index_1.resolveDecodeBudget)({ maxTlvDepth: 8 });
        const encoded = (0, index_1.encodeTlvSection)(tooDeep, relaxed);
        const parsed = (0, index_1.decodeTlvSection)(encoded, 0, encoded.byteLength, 0, relaxed);
        strict_1.default.equal((0, index_1.tlvTreeDepth)(parsed.entries), 5);
    });
    (0, node_test_1.it)('在数千层嵌套炸弹输入上零栈溢出并以深度错误码拒收', () => {
        for (const depth of [1000, 5000]) {
            const section = (0, index_1.buildDeepNestingTlvSection)(depth);
            // 未压缩帧的 HTTPS 直接载荷通道：压缩与解压长度相等，但由 TLV 深度预算拦截。
            strict_1.default.ok(section.byteLength < index_1.DEFAULT_DECODE_BUDGET.maxFrameUncompressedBytes);
            const frame = rawTlvFrame(section);
            assertWireError(() => (0, index_1.decodeRecordFrameAt)(frame, 0), 'PAYLOAD_TLV_DEPTH_EXCEEDED');
        }
        // 超出单帧压缩长度预算的极深炸弹必须先在帧头预算处被拒收，同样零栈溢出。
        const oversized = (0, index_1.buildDeepNestingTlvSection)(7000);
        strict_1.default.ok(oversized.byteLength > index_1.DEFAULT_DECODE_BUDGET.maxFrameCompressedBytes);
        strict_1.default.ok(oversized.byteLength < index_1.DEFAULT_DECODE_BUDGET.maxFrameUncompressedBytes);
        assertWireError(() => (0, index_1.decodeRecordFrameAt)(rawTlvFrame(oversized), 0), 'BUDGET_COMPRESSED_SIZE_EXCEEDED');
    });
    (0, node_test_1.it)('单帧 TLV 节点总数超预算时以节点预算错误码拒收', () => {
        const children = [];
        for (let i = 0; i < 12; i += 1) {
            children.push({ tag: index_1.TLV_TAG_OPERATOR_BADGE + i, data: { kind: 'utf8', value: `OP-${i}` } });
        }
        const wide = [
            { tag: index_1.TLV_TAG_COOP_POLICY_CONTAINER, children },
            { tag: index_1.TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'audit' } },
        ];
        const tightBudget = (0, index_1.resolveDecodeBudget)({ maxTlvNodes: 6, maxTlvCount: 16 });
        assertWireError(() => (0, index_1.encodeTlvSection)(wide, tightBudget), 'PAYLOAD_TLV_NODE_BUDGET_EXCEEDED');
    });
    (0, node_test_1.it)('子 TLV 越过直接父容器尾界但仍在帧内时以走私错误码拒收', () => {
        const frame = rawTlvFrame((0, index_1.buildChildOverflowSmuggleSection)());
        assertWireError(() => (0, index_1.decodeRecordFrameAt)(frame, 0), 'PAYLOAD_TLV_CHILD_OVERFLOW');
    });
    (0, node_test_1.it)('同级重复标签以重复标签错误码拒收', () => {
        const frame = rawTlvFrame((0, index_1.buildDuplicateSiblingTagSection)());
        assertWireError(() => (0, index_1.decodeRecordFrameAt)(frame, 0), 'PAYLOAD_TLV_DUPLICATE_TAG');
    });
    (0, node_test_1.it)('未知 critical 标签明确拒收，未知 ancillary 标签逐字节原样透传', () => {
        const unknownCritical = Buffer.concat([
            Buffer.from([1]),
            Buffer.from([0x7a, 0x80 | 3, 0x00, 0x02]),
            Buffer.from([0xde, 0xad]),
        ]);
        assertWireError(() => (0, index_1.decodeRecordFrameAt)(rawTlvFrame(unknownCritical), 0), 'PAYLOAD_TLV_UNKNOWN_CRITICAL');
        const unknownAncillaryValue = Buffer.from([0x31, 0x7f, 0x00, 0x00]);
        const unknownAncillary = Buffer.concat([
            Buffer.from([1]),
            Buffer.from([0x7c, 0x03, 0x00, unknownAncillaryValue.byteLength]),
            unknownAncillaryValue,
        ]);
        const frame = rawTlvFrame(unknownAncillary);
        const decoded = (0, index_1.decodeRecordFrameAt)(frame, 0);
        const opaque = decoded.record.extensions[0];
        strict_1.default.ok('opaque' in opaque);
        strict_1.default.deepEqual(Buffer.from(opaque.opaque.value), unknownAncillaryValue);
        // v2 重打包后未知 ancillary 原始字节与层级完全不变。
        const repacked = (0, index_1.encodeRecordFrame)(decoded.record, { frameVersion: 2, compress: false });
        const repackedDecoded = (0, index_1.decodeRecordFrameAt)(repacked, 0);
        const repackedOpaque = repackedDecoded.record.extensions[0];
        strict_1.default.deepEqual(Buffer.from(repackedOpaque.opaque.value), unknownAncillaryValue);
    });
    (0, node_test_1.it)('已注册标签的 critical 标志位翻转以分级不符错误码拒收', () => {
        const flipped = Buffer.concat([
            Buffer.from([1]),
            // 标签 0x21 注册为 critical 容器，这里清掉 critical 位并改为标量 UTF-8
            Buffer.from([index_1.TLV_TAG_VALIDITY_WINDOW, 0x01, 0x00, 0x03]),
            Buffer.from('abc', 'utf8'),
        ]);
        assertWireError(() => (0, index_1.decodeRecordFrameAt)(rawTlvFrame(flipped), 0), 'PAYLOAD_TLV_CRITICALITY_MISMATCH');
        // 已知 critical 标签不得编码为 ancillary。
        assertWireError(() => (0, index_1.encodeTlvSection)([{ tag: index_1.TLV_TAG_VALID_FROM_SEC, critical: false, data: { kind: 'uint32', value: 1 } }], index_1.DEFAULT_DECODE_BUDGET), 'PAYLOAD_TLV_CRITICALITY_MISMATCH');
    });
    (0, node_test_1.it)('严格 UTF-8：复合容器内文本字段含非法字节时拒收', () => {
        const badTextLeaf = Buffer.concat([
            Buffer.from([1]),
            Buffer.from([index_1.TLV_TAG_COOP_POLICY_CONTAINER, 0x80 | 4, 0x00, 0x07]),
            Buffer.from([1]),
            Buffer.from([index_1.TLV_TAG_MERCHANT_LIMIT_CODE, 0x80 | 1, 0x00, 0x02]),
            Buffer.from([0xff, 0xfe]),
        ]);
        assertWireError(() => (0, index_1.decodeRecordFrameAt)(rawTlvFrame(badTextLeaf), 0), 'PAYLOAD_INVALID_UTF8');
    });
});
(0, node_test_1.describe)('复合扩展的规范逻辑摘要：critical 必纳入、ancillary 忽略', () => {
    (0, node_test_1.it)('仅在 ancillary 追踪标签上增减不改变摘要；critical 结构或取值不同则摘要不同', () => {
        const base = { ...ISSUE_RECORD, extensions: nestedPolicy(0) };
        const withAncillary = {
            ...ISSUE_RECORD,
            extensions: [...nestedPolicy(0), { tag: index_1.TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'AUDIT-EXTRA' } }],
        };
        strict_1.default.equal((0, index_1.canonicalLogicalDigest)(base), (0, index_1.canonicalLogicalDigest)(withAncillary));
        const changedCritical = { ...ISSUE_RECORD, extensions: nestedPolicy(1) };
        strict_1.default.notEqual((0, index_1.canonicalLogicalDigest)(base), (0, index_1.canonicalLogicalDigest)(changedCritical));
        const flattened = {
            ...ISSUE_RECORD,
            extensions: [{
                    tag: index_1.TLV_TAG_COOP_POLICY_CONTAINER,
                    children: [
                        { tag: index_1.TLV_TAG_VALID_FROM_SEC, data: { kind: 'uint32', value: 1_765_390_000 } },
                        { tag: index_1.TLV_TAG_VALID_UNTIL_SEC, data: { kind: 'uint32', value: 1_765_400_000 } },
                        { tag: index_1.TLV_TAG_MERCHANT_LIMIT_CODE, data: { kind: 'utf8', value: 'MERCHANT-LIMIT-7' } },
                    ],
                }],
        };
        strict_1.default.notEqual((0, index_1.canonicalLogicalDigest)(base), (0, index_1.canonicalLogicalDigest)(flattened));
    });
});
(0, node_test_1.describe)('v2 → v1 受控兼容投影与回升对账', () => {
    const records = [
        { ...ISSUE_RECORD, recordSeq: 1, stubSerial: 'STUB-PROJ-1' },
        {
            boothId: 'BOOTH-CINEMA-H1', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: 'STUB-PROJ-1',
            eventTimestampSec: 1_765_391_000, perkCode: 'PERK-PROJ-500', discountCents: 500,
            extensions: [
                ...nestedPolicy(0),
                { tag: index_1.TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'AUDIT-ONLY' } },
            ],
        },
        {
            boothId: 'BOOTH-MALL-M9', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-PROJ-2',
            eventTimestampSec: 1_765_392_000, seatZone: 'MALL-ATRIUM-C',
            extensions: [{ tag: index_1.TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'ANCILLARY-ONLY' } }],
        },
    ];
    (0, node_test_1.it)('严格模式阻断 critical 帧，受控导出生成强摘要绑定契约并能无损回升', () => {
        const v2Archive = (0, index_1.encodeArchive)(records, { containerVersion: 2, frameVersion: 2, compress: true });
        assertWireError(() => (0, index_1.projectV2ArchiveToV1)(v2Archive), 'V1_EXPORT_CRITICAL_EXT_PRESENT');
        const projection = (0, index_1.projectV2ArchiveToV1)(v2Archive, { allowCriticalContractExport: true });
        strict_1.default.equal(projection.criticalFramesProjected, 1);
        strict_1.default.equal(projection.ancillaryOnlyFramesProjected, 2);
        strict_1.default.equal(projection.criticalRestrictionsPreserved, true);
        strict_1.default.ok(projection.contract);
        strict_1.default.equal(projection.contract.bindings.length, 1);
        // 投影 v1 归档可被 v1 环境干净重扫，且主帧逻辑摘要与 v2 语义一致（无 TLV）。
        const v1Scan = (0, index_1.scanArchiveStream)(projection.projectedBuffer, { resyncOnCorruption: false });
        strict_1.default.equal(v1Scan.isClean, true);
        strict_1.default.equal(v1Scan.frames.length, 3);
        strict_1.default.ok(v1Scan.frames.every((frame) => frame.frameVersion === 1));
        strict_1.default.ok(v1Scan.frames.every((frame) => frame.record.extensions === undefined));
        const rehydrated = (0, index_1.rehydrateV1CompatArchive)(projection.projectedBuffer, projection.contract);
        strict_1.default.equal(rehydrated.verifiedBindings, 1);
        strict_1.default.equal(rehydrated.criticalNodesRestored, 5);
        const restored = rehydrated.rehydratedScan.frames.find((f) => f.record.recordSeq === 2 && f.record.boothId === 'BOOTH-CINEMA-H1');
        strict_1.default.equal((0, index_1.tlvTreeDepth)(restored.record.extensions), 3);
        strict_1.default.equal(restored.logicalDigest, v2ScanDigest(v2Archive, 'BOOTH-CINEMA-H1', 2));
    });
    (0, node_test_1.it)('仅含 ancillary 扩展的 v2 帧直接投影为逻辑等价纯净 v1 帧', () => {
        const ancillaryOnly = records.map((record) => ({ ...record, extensions: [{ tag: index_1.TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'TRACE' } }] }));
        const v2Archive = (0, index_1.encodeArchive)(ancillaryOnly, { containerVersion: 2, frameVersion: 2, compress: true });
        const projection = (0, index_1.projectV2ArchiveToV1)(v2Archive);
        strict_1.default.equal(projection.strictMode, true);
        strict_1.default.equal(projection.criticalFramesProjected, 0);
        strict_1.default.equal(projection.ancillaryOnlyFramesProjected, 3);
        const v1Scan = (0, index_1.scanArchiveStream)(projection.projectedBuffer, { resyncOnCorruption: false });
        strict_1.default.equal(v1Scan.frames.length, 3);
        strict_1.default.ok(v1Scan.frames.every((frame) => frame.logicalDigest === (0, index_1.canonicalLogicalDigest)(frame.record)));
    });
    (0, node_test_1.it)('回升时篡改 v1 主帧金额或调换契约摘要均被拒绝', () => {
        const v2Archive = (0, index_1.encodeArchive)(records, { containerVersion: 2, frameVersion: 2, compress: true });
        const projection = (0, index_1.projectV2ArchiveToV1)(v2Archive, { allowCriticalContractExport: true });
        const tamperedContract = JSON.parse(JSON.stringify(projection.contract));
        tamperedContract.bindings[0].sourceLogicalDigest = 'f'.repeat(64);
        assertWireError(() => (0, index_1.rehydrateV1CompatArchive)(projection.projectedBuffer, tamperedContract), 'V1_EXPORT_CONTRACT_MISMATCH');
        // 翻转契约封印字段。
        const resealed = JSON.parse(JSON.stringify(projection.contract));
        resealed.manifestSealSha256 = '0'.repeat(64);
        assertWireError(() => (0, index_1.rehydrateV1CompatArchive)(projection.projectedBuffer, resealed), 'V1_EXPORT_CONTRACT_MISMATCH');
        // 用不匹配的 v1 归档回升。
        const otherArchive = (0, index_1.encodeArchive)([ISSUE_RECORD], { containerVersion: 1, frameVersion: 1, compress: false });
        assertWireError(() => (0, index_1.rehydrateV1CompatArchive)(otherArchive, projection.contract), 'V1_EXPORT_CONTRACT_MISMATCH');
    });
    (0, node_test_1.it)('回升 v2 与原 v2 流共同汇入台账时判为跨版本等价重复而非冲突', () => {
        const v2Archive = (0, index_1.encodeArchive)(records, { containerVersion: 2, frameVersion: 2, compress: true });
        const projection = (0, index_1.projectV2ArchiveToV1)(v2Archive, { allowCriticalContractExport: true });
        const rehydrated = (0, index_1.rehydrateV1CompatArchive)(projection.projectedBuffer, projection.contract);
        const originalScan = (0, index_1.scanArchiveStream)(v2Archive, { resyncOnCorruption: false });
        const ledger = new index_1.EvidenceLedger();
        ledger.ingestScanResult(originalScan, 'v2-origin');
        const snap = ledger.ingestScanResult(rehydrated.rehydratedScan, 'v2-rehydrated');
        strict_1.default.equal(snap.summary.conflictingPayloadDuplicates, 0);
        strict_1.default.equal(snap.summary.frozenConflictStubs, 0);
        // 无扩展帧回升后与原帧逐字节一致（EXACT_WIRE_DUP），带扩展帧按规范摘要等价去重。
        strict_1.default.equal(snap.summary.crossVersionEquivDuplicates + snap.summary.exactWireDuplicates, records.length);
        strict_1.default.ok(snap.summary.crossVersionEquivDuplicates >= 2);
        strict_1.default.ok(snap.stubs.every((stub) => stub.status !== 'FROZEN_CONFLICT'));
    });
    (0, node_test_1.it)('降级剥离无 critical 的伪造 v1 帧与受限 v2 帧同序号汇入时判为冲突', () => {
        const v2Archive = (0, index_1.encodeArchive)(records, { containerVersion: 2, frameVersion: 2, compress: true });
        const projection = (0, index_1.projectV2ArchiveToV1)(v2Archive, { allowCriticalContractExport: true });
        const rehydrated = (0, index_1.rehydrateV1CompatArchive)(projection.projectedBuffer, projection.contract);
        const strippedScan = (0, index_1.scanArchiveStream)(projection.projectedBuffer, { resyncOnCorruption: false });
        const ledger = new index_1.EvidenceLedger();
        ledger.ingestScanResult(rehydrated.rehydratedScan, 'v2-rehydrated');
        const snap = ledger.ingestScanResult(strippedScan, 'v1-stripped');
        strict_1.default.equal(snap.summary.conflictingPayloadDuplicates, 1);
        strict_1.default.equal(snap.summary.frozenConflictStubs, 1);
        const frozen = snap.stubs.find((stub) => stub.stubSerial === 'STUB-PROJ-1');
        strict_1.default.equal(frozen.status, 'FROZEN_CONFLICT');
    });
});
function v2ScanDigest(archive, boothId, recordSeq) {
    const scan = (0, index_1.scanArchiveStream)(archive, { resyncOnCorruption: false });
    return scan.frames.find((f) => f.record.boothId === boothId && f.record.recordSeq === recordSeq).logicalDigest;
}
(0, node_test_1.describe)('跨版本台账等价去重：ancillary 增减幂等、critical 不一致冲突', () => {
    (0, node_test_1.it)('仅在 ancillary 上增减（含未知 ancillary 原文）判为 CROSS_VERSION_EQUIV_DUP', () => {
        const base = {
            ...ISSUE_RECORD,
            extensions: [{ tag: index_1.TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'TRACE-A' } }],
        };
        const withExtraAncillary = {
            ...ISSUE_RECORD,
            extensions: [
                { tag: index_1.TLV_TAG_TERMINAL_AUDIT, data: { kind: 'utf8', value: 'TRACE-A' } },
                { tag: 0x7e, critical: false, data: { kind: 'bytes', value: Uint8Array.from([0x01, 0x02, 0x03]) } },
            ],
        };
        const baseArchive = (0, index_1.encodeArchive)([base], { containerVersion: 2, frameVersion: 2, compress: true });
        const variantArchive = (0, index_1.encodeArchive)([withExtraAncillary], { containerVersion: 2, frameVersion: 2, compress: true });
        const ledger = new index_1.EvidenceLedger();
        ledger.ingestScanResult((0, index_1.scanArchiveStream)(baseArchive), 'base');
        const snap = ledger.ingestScanResult((0, index_1.scanArchiveStream)(variantArchive), 'variant');
        strict_1.default.equal(snap.summary.crossVersionEquivDuplicates, 1);
        strict_1.default.equal(snap.summary.conflictingPayloadDuplicates, 0);
        strict_1.default.equal(snap.summary.frozenConflictStubs, 0);
    });
    (0, node_test_1.it)('同序号一方带 critical 限制、另一方被剥离为无限制 v1 记录时判为冲突并冻结', () => {
        const restricted = { ...ISSUE_RECORD, extensions: nestedPolicy(0) };
        const stripped = { ...ISSUE_RECORD };
        const restrictedArchive = (0, index_1.encodeArchive)([restricted], { containerVersion: 2, frameVersion: 2, compress: true });
        const strippedV1Archive = (0, index_1.encodeArchive)([stripped], { containerVersion: 1, frameVersion: 1, compress: false });
        const ledger = new index_1.EvidenceLedger();
        ledger.ingestScanResult((0, index_1.scanArchiveStream)(restrictedArchive), 'restricted-v2');
        const snap = ledger.ingestScanResult((0, index_1.scanArchiveStream)(strippedV1Archive), 'stripped-v1');
        strict_1.default.equal(snap.summary.conflictingPayloadDuplicates, 1);
        strict_1.default.equal(snap.summary.frozenConflictStubs, 1);
        const frozen = snap.stubs.find((stub) => stub.stubSerial === ISSUE_RECORD.stubSerial);
        strict_1.default.equal(frozen.status, 'FROZEN_CONFLICT');
    });
    (0, node_test_1.it)('critical 权限提升（伪造额外 critical 限制）同样判为冲突', () => {
        const plain = { ...ISSUE_RECORD };
        const forgedCritical = { ...ISSUE_RECORD, extensions: nestedPolicy(0) };
        const plainArchive = (0, index_1.encodeArchive)([plain], { containerVersion: 1, frameVersion: 1, compress: false });
        const forgedArchive = (0, index_1.encodeArchive)([forgedCritical], { containerVersion: 2, frameVersion: 2, compress: true });
        const ledger = new index_1.EvidenceLedger();
        ledger.ingestScanResult((0, index_1.scanArchiveStream)(plainArchive), 'plain-v1');
        const snap = ledger.ingestScanResult((0, index_1.scanArchiveStream)(forgedArchive), 'forged-v2');
        strict_1.default.equal(snap.summary.conflictingPayloadDuplicates, 1);
        strict_1.default.equal(snap.summary.frozenConflictStubs, 1);
    });
});
(0, node_test_1.describe)('升级器对复合 TLV 的无损保留', () => {
    (0, node_test_1.it)('v2 复合 critical 扩展在升格重打包后层级、取值与摘要均保持等价', () => {
        const v2Archive = (0, index_1.encodeArchive)([{ ...ISSUE_RECORD, extensions: nestedPolicy(0) }], {
            containerVersion: 2, frameVersion: 2, compress: true,
        });
        const upgraded = (0, index_1.upgradeArchiveToV2)(v2Archive, { attachProvenanceTlv: true });
        strict_1.default.equal(upgraded.manifest.logicalEquivalenceVerified, true);
        const out = upgraded.verifiedOutputScan.frames[0];
        strict_1.default.equal((0, index_1.tlvTreeDepth)(out.record.extensions), 3);
        strict_1.default.equal(collectCriticalCount(out.record.extensions), 5);
        strict_1.default.equal(out.logicalDigest, (0, index_1.scanArchiveStream)(v2Archive, { resyncOnCorruption: false }).frames[0].logicalDigest);
    });
    (0, node_test_1.it)('未知 ancillary 原始字节在 v2 重打包与升级输出中零丢失', () => {
        const opaqueValue = Buffer.from([0x00, 0xff, 0x10, 0x7e, 0x99]);
        const section = Buffer.concat([
            Buffer.from([2]),
            Buffer.from([index_1.TLV_TAG_TERMINAL_AUDIT, 0x01, 0x00, 0x05]),
            Buffer.from('AUDIT', 'utf8'),
            Buffer.from([0x7b, 0x03, 0x00, opaqueValue.byteLength]),
            opaqueValue,
        ]);
        const frame = rawTlvFrame(section);
        const first = (0, index_1.decodeRecordFrameAt)(frame, 0);
        const upgraded = (0, index_1.upgradeArchiveToV2)(Buffer.concat([(0, index_1.encodeContainerHeader)({ containerVersion: 2 }), frame]), { attachProvenanceTlv: false });
        const out = upgraded.verifiedOutputScan.frames[0];
        const opaque = out.record.extensions.find((entry) => entry.tag === 0x7b);
        strict_1.default.ok('opaque' in opaque);
        strict_1.default.deepEqual(Buffer.from(opaque.opaque.value), opaqueValue);
        strict_1.default.equal(out.logicalDigest, first.logicalDigest);
    });
    (0, node_test_1.it)('声明受控契约的 v1 归档无契约清单时禁止静默升级为无限制 v2', () => {
        const v2Archive = (0, index_1.encodeArchive)([{ ...ISSUE_RECORD, extensions: nestedPolicy(0) }], {
            containerVersion: 2, frameVersion: 2, compress: true,
        });
        const projection = (0, index_1.projectV2ArchiveToV1)(v2Archive, { allowCriticalContractExport: true });
        assertWireError(() => (0, index_1.upgradeArchiveToV2)(projection.projectedBuffer), 'V1_EXPORT_CONTRACT_MISMATCH');
        // 显式确认由调用方负责契约对账后方可升级（调用方已知悉需要另行保存契约）。
        const acknowledged = (0, index_1.upgradeArchiveToV2)(projection.projectedBuffer, {
            acknowledgeUnverifiedV1CompatContract: true,
        });
        strict_1.default.equal(acknowledged.manifest.logicalEquivalenceVerified, true);
    });
});
function collectCriticalCount(entries) {
    let count = 0;
    const stack = entries ? [entries] : [];
    while (stack.length > 0) {
        for (const entry of stack.pop()) {
            if ((0, index_1.getKnownTlvTagSpec)(entry.tag)?.critical)
                count += 1;
            if (isCompositeTlvElement(entry))
                stack.push(entry.children);
        }
    }
    return count;
}
function isCompositeTlvElement(entry) {
    return (0, index_1.isCompositeTlvEntry)(entry);
}
(0, node_test_1.describe)('固定种子对抗回归：复合 TLV 向量全部纳入 88+ 轮', () => {
    (0, node_test_1.it)('80 轮固定种子回归在严格预算下零未捕获异常与哨兵 100% 恢复', () => {
        const report = (0, index_1.runAdversarialCampaign)({ seed: 0x5eed_2026, iterations: 88 });
        strict_1.default.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations));
        strict_1.default.equal(report.sentinelChecksAttempted, report.sentinelChecksPassed);
        strict_1.default.ok(report.sentinelChecksAttempted >= 80);
        strict_1.default.equal(report.vectorCounts.DEEP_TLV_NESTING_BOMB, 8);
        strict_1.default.equal(report.vectorCounts.TLV_CHILD_OVERFLOW_SMUGGLE, 8);
        strict_1.default.equal(report.vectorCounts.TLV_DUPLICATE_SIBLING_TAG, 8);
        strict_1.default.equal(report.vectorCounts.TLV_CRITICAL_FLAG_FLIP, 8);
        strict_1.default.equal(report.vectorCounts.V2_V1_PROJECTION_ROUNDTRIP, 8);
    });
    (0, node_test_1.it)('多个固定种子均保持不变量且预算内的单帧原始字节有界', () => {
        for (const seed of [1, 42, 20_261_210, 0xdead_beef]) {
            const report = (0, index_1.runAdversarialCampaign)({ seed, iterations: 88 });
            strict_1.default.equal(report.allInvariantsHeld, true, `seed=${seed}: ${JSON.stringify(report.violations)}`);
            strict_1.default.ok(report.maxObservedFrameBytes <= index_1.DEFAULT_DECODE_BUDGET.maxFrameCompressedBytes + index_1.STBF_HEADER_BYTES);
        }
    });
});
(0, node_test_1.describe)('终端命令：受控 v1 导出、回升与 TLV 检查闭环', () => {
    (0, node_test_1.it)('export-v1 严格模式返回非零，受控模式产出契约并可 rehydrate-v1 回升', async () => {
        const { writeFileSync, readFileSync } = await Promise.resolve().then(() => __importStar(require('node:fs')));
        const { runCli } = await Promise.resolve().then(() => __importStar(require('../src/cli/main')));
        const workDir = (0, node_fs_1.mkdtempSync)((0, node_path_1.join)((0, node_os_1.tmpdir)(), 'stubvault-tlv-'));
        try {
            const v2Path = (0, node_path_1.join)(workDir, 'restricted-v2.svar');
            writeFileSync(v2Path, (0, index_1.encodeArchive)([{ ...ISSUE_RECORD, extensions: nestedPolicy(0) }], {
                containerVersion: 2, frameVersion: 2, compress: true,
            }));
            const strictOut = (0, node_path_1.join)(workDir, 'strict-v1.svar');
            strict_1.default.equal(runCli(['export-v1', '--input', v2Path, '--output', strictOut]), 1);
            const controlledOut = (0, node_path_1.join)(workDir, 'controlled-v1.svar');
            strict_1.default.equal(runCli(['export-v1', '--input', v2Path, '--output', controlledOut, '--allow-critical-contract']), 0);
            const contractPath = `${controlledOut}.v1contract.json`;
            const contract = JSON.parse(readFileSync(contractPath, 'utf8'));
            strict_1.default.equal(contract.bindings.length, 1);
            const rehydratedOut = (0, node_path_1.join)(workDir, 'rehydrated-v2.svar');
            strict_1.default.equal(runCli([
                'rehydrate-v1', '--input', controlledOut, '--contract', contractPath, '--output', rehydratedOut,
            ]), 0);
            const rehydratedScan = (0, index_1.scanArchiveStream)(readFileSync(rehydratedOut), { resyncOnCorruption: false });
            strict_1.default.equal(rehydratedScan.frames.length, 1);
            strict_1.default.equal((0, index_1.tlvTreeDepth)(rehydratedScan.frames[0].record.extensions), 3);
            strict_1.default.equal(runCli(['tlv-inspect', '--input', rehydratedOut]), 0);
        }
        finally {
            (0, node_fs_1.rmSync)(workDir, { recursive: true, force: true });
        }
    });
    (0, node_test_1.it)('fuzz-check 支持可配置深度预算参数', async () => {
        const { runCli } = await Promise.resolve().then(() => __importStar(require('../src/cli/main')));
        strict_1.default.equal(runCli(['fuzz-check', '--seed', '777', '--iterations', '22', '--max-depth', '6', '--max-nodes', '96']), 0);
        strict_1.default.equal(runCli(['fuzz-check', '--seed', '777', '--iterations', '22', '--max-depth', '0']), 2);
    });
    (0, node_test_1.it)('确定性伪随机生成器可复现复合 TLV 对抗字节流', () => {
        const a = new index_1.DeterministicPrng(4_242);
        const b = new index_1.DeterministicPrng(4_242);
        strict_1.default.deepEqual(a.nextBytes(64), b.nextBytes(64));
        const sectionA = (0, index_1.buildDeepNestingTlvSection)(1200 + a.nextInt(300));
        const sectionB = (0, index_1.buildDeepNestingTlvSection)(1200 + b.nextInt(300));
        strict_1.default.deepEqual(sectionA, sectionB);
        strict_1.default.equal((0, index_1.encodeContainerHeader)({ venueEpoch: 5 }).byteLength, 16);
    });
});
