"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DeterministicPrng = void 0;
exports.buildCraftedFrameWithValidCrcs = buildCraftedFrameWithValidCrcs;
exports.buildInnerPayloadWithRawTlvSection = buildInnerPayloadWithRawTlvSection;
exports.buildDeepNestingTlvSection = buildDeepNestingTlvSection;
exports.buildChildOverflowSmuggleSection = buildChildOverflowSmuggleSection;
exports.buildDuplicateSiblingTagSection = buildDuplicateSiblingTagSection;
exports.runAdversarialCampaign = runAdversarialCampaign;
const bitstream_1 = require("../protocol/bitstream");
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
const evidenceLedger_1 = require("../reconcile/evidenceLedger");
const frameCodec_1 = require("../wire/frameCodec");
const resyncScanner_1 = require("../wire/resyncScanner");
const tlvCodec_1 = require("../wire/tlvCodec");
const upgrader_1 = require("../wire/upgrader");
const v1Compat_1 = require("../wire/v1Compat");
const ALL_VECTOR_KINDS = [
    'HEADER_LENGTH_BOMB', 'BITSTREAM_BACKREF_OOB', 'DECOY_STBF_GARBAGE_SPLICE',
    'CONTAINER_AND_PAYLOAD_BITFLIP', 'MID_FRAME_TRUNCATION', 'DUPLICATE_AND_TAMPER_INJECTION',
    'DEEP_TLV_NESTING_BOMB', 'TLV_CHILD_OVERFLOW_SMUGGLE', 'TLV_DUPLICATE_SIBLING_TAG',
    'TLV_CRITICAL_FLAG_FLIP', 'V2_V1_PROJECTION_ROUNDTRIP',
];
function rotl32(x, k) {
    return ((x << k) | (x >>> (32 - k))) >>> 0;
}
class DeterministicPrng {
    s0;
    s1;
    s2;
    s3;
    constructor(seed) {
        let state = seed >>> 0;
        const nextSplitMix = () => {
            state = (state + 0x9e3779b9) >>> 0;
            let z = Math.imul(state ^ (state >>> 16), 0x85ebca6b) >>> 0;
            z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
            return (z ^ (z >>> 16)) >>> 0;
        };
        this.s0 = nextSplitMix();
        this.s1 = nextSplitMix();
        this.s2 = nextSplitMix();
        this.s3 = nextSplitMix();
        if ((this.s0 | this.s1 | this.s2 | this.s3) === 0)
            this.s0 = 1;
    }
    nextUint32() {
        const result = Math.imul(rotl32(Math.imul(this.s1, 5) >>> 0, 7), 9) >>> 0;
        const t = (this.s1 << 9) >>> 0;
        this.s2 = (this.s2 ^ this.s0) >>> 0;
        this.s3 = (this.s3 ^ this.s1) >>> 0;
        this.s1 = (this.s1 ^ this.s2) >>> 0;
        this.s0 = (this.s0 ^ this.s3) >>> 0;
        this.s2 = (this.s2 ^ t) >>> 0;
        this.s3 = rotl32(this.s3, 11);
        return result;
    }
    nextInt(maxExclusive) {
        return maxExclusive <= 1 ? 0 : this.nextUint32() % maxExclusive;
    }
    nextBytes(length) {
        const out = Buffer.alloc(length);
        for (let i = 0; i < length; i += 4) {
            const word = this.nextUint32();
            out[i] = word & 0xff;
            if (i + 1 < length)
                out[i + 1] = (word >>> 8) & 0xff;
            if (i + 2 < length)
                out[i + 2] = (word >>> 16) & 0xff;
            if (i + 3 < length)
                out[i + 3] = (word >>> 24) & 0xff;
        }
        return out;
    }
}
exports.DeterministicPrng = DeterministicPrng;
function buildCraftedFrameWithValidCrcs(bodyBytes, options) {
    const opAndFlags = (options.operation ?? constants_1.OPERATION_TO_CODE.ISSUE_STUB)
        | ((options.compressed ?? true) ? constants_1.FRAME_FLAG_COMPRESSED : 0)
        | (options.hasExtensions ? constants_1.FRAME_FLAG_HAS_EXT : 0);
    const header = Buffer.alloc(constants_1.STBF_HEADER_BYTES);
    constants_1.STBF_MAGIC_BYTES.copy(header, 0);
    header.writeUInt8(options.frameVersion ?? 2, 4);
    header.writeUInt8(opAndFlags, 5);
    header.writeUInt32BE((options.recordSeq ?? 900) >>> 0, 6);
    header.writeUInt32BE((options.declaredCompressedLength ?? bodyBytes.byteLength) >>> 0, 10);
    header.writeUInt32BE((options.declaredUncompressedLength ?? 64) >>> 0, 14);
    header.writeUInt32BE((0, checksum_1.crc32c)(bodyBytes) >>> 0, 18);
    header.writeUInt16BE((0, checksum_1.crc16Ccitt)(header, 0, 22), 22);
    return Buffer.concat([header, Buffer.from(bodyBytes)]);
}
/** 构造承载给定 TLV 扩展区段原文的 v2 未压缩记录载荷。 */
function buildInnerPayloadWithRawTlvSection(boothId, stubSerial, eventTimestampSec, tlvSectionBytes) {
    const booth = Buffer.from(boothId, 'utf8');
    const serial = Buffer.from(stubSerial, 'utf8');
    const fixed = Buffer.alloc(5);
    fixed.writeUInt32BE(eventTimestampSec >>> 0, 0);
    fixed.writeUInt8(0, 4);
    return Buffer.concat([
        Buffer.from([booth.byteLength]), booth,
        Buffer.from([serial.byteLength]), serial,
        fixed,
        Buffer.from(tlvSectionBytes),
    ]);
}
function tlvHeader(tag, critical, wireType, valueLen) {
    const header = Buffer.alloc(4);
    header.writeUInt8(tag, 0);
    header.writeUInt8((critical ? constants_1.TLV_CRITICAL_FLAG : 0) | (wireType & constants_1.TLV_WIRE_TYPE_MASK), 1);
    header.writeUInt16BE(valueLen, 2);
    return header;
}
/** 构造数千层嵌套的复合 TLV 区段（原始字节，不依赖任何递归编码器）。 */
function buildDeepNestingTlvSection(depth) {
    const levels = Math.max(1, Math.trunc(depth));
    // 布局：[顶层计数=1] 反复 { 容器头 + 子计数=1 } 直到叶子。
    const bytesPerLevel = 5;
    const leafLength = 4 + 4;
    const total = 1 + levels * bytesPerLevel + leafLength;
    if (total - 4 > 0xffff) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `深度 ${levels} 的嵌套骨架超出单个 u16 容器长度上限`);
    }
    const out = Buffer.alloc(total);
    let cursor = 0;
    out[cursor++] = 1;
    for (let level = 0; level < levels; level += 1) {
        const valueLen = total - cursor - 4;
        out[cursor] = constants_1.TLV_TAG_COOP_POLICY_CONTAINER;
        out[cursor + 1] = constants_1.TLV_CRITICAL_FLAG | constants_1.TLV_WIRE_CONTAINER;
        out.writeUInt16BE(valueLen, cursor + 2);
        cursor += 4;
        out[cursor++] = 1;
    }
    out[cursor] = constants_1.TLV_TAG_VALID_FROM_SEC;
    out[cursor + 1] = constants_1.TLV_CRITICAL_FLAG | constants_1.TLV_WIRE_UINT32;
    out.writeUInt16BE(4, cursor + 2);
    cursor += 4;
    out.writeUInt32BE(1_765_360_000, cursor);
    return out;
}
/** 子 TLV 声明长度越过直接父容器尾界、却仍落在帧尾之内的走私区段。 */
function buildChildOverflowSmuggleSection() {
    // 父容器值 = [子计数=1][子头(标签 0x21 容器, 声明长度 40)]，父容器仅分配 7 字节。
    const smuggledChild = Buffer.concat([
        tlvHeader(constants_1.TLV_TAG_VALIDITY_WINDOW, true, constants_1.TLV_WIRE_CONTAINER, 40),
        Buffer.from([0]),
    ]);
    const parentValue = Buffer.concat([Buffer.from([1]), smuggledChild]);
    const parent = Buffer.concat([
        tlvHeader(constants_1.TLV_TAG_COOP_POLICY_CONTAINER, true, constants_1.TLV_WIRE_CONTAINER, parentValue.byteLength),
        parentValue,
    ]);
    // 尾部填充合法标量使整个区段仍落在帧内，模拟“子越父界但未越帧界”。
    const fillerValue = Buffer.alloc(24, 0x41);
    const filler = Buffer.concat([tlvHeader(constants_1.TLV_TAG_TERMINAL_AUDIT, false, constants_1.TLV_WIRE_BYTES, fillerValue.byteLength), fillerValue]);
    return Buffer.concat([Buffer.from([2]), parent, filler]);
}
/** 同级重复标签区段。 */
function buildDuplicateSiblingTagSection() {
    const first = Buffer.concat([tlvHeader(constants_1.TLV_TAG_OPERATOR_BADGE, false, constants_1.TLV_WIRE_UTF8, 4), Buffer.from('OP-A', 'utf8')]);
    const second = Buffer.concat([tlvHeader(constants_1.TLV_TAG_OPERATOR_BADGE, false, constants_1.TLV_WIRE_UTF8, 4), Buffer.from('OP-B', 'utf8')]);
    return Buffer.concat([Buffer.from([2]), first, second]);
}
function craftAdversarialBitstreamBody(variant) {
    if (variant === 0) {
        const writer = new bitstream_1.BitWriter();
        writer.writeBits(constants_1.LZ_STREAM_MAGIC_BYTE, 8);
        writer.writeBoundedVarint(16);
        writer.writeBits(0, 2);
        writer.writeBoundedVarint(2);
        writer.writeBits(0x41, 8);
        writer.writeBits(0x42, 8);
        writer.writeBits(2, 2);
        writer.writeBoundedVarint(0);
        writer.writeBoundedVarint(6);
        return writer.finish();
    }
    if (variant === 1) {
        const writer = new bitstream_1.BitWriter();
        writer.writeBits(constants_1.LZ_STREAM_MAGIC_BYTE, 8);
        writer.writeBoundedVarint(24);
        writer.writeBits(0, 2);
        writer.writeBoundedVarint(3);
        writer.writeBits(0x53, 8);
        writer.writeBits(0x54, 8);
        writer.writeBits(0x42, 8);
        writer.writeBits(2, 2);
        writer.writeBoundedVarint(48);
        writer.writeBoundedVarint(8);
        return writer.finish();
    }
    if (variant === 2)
        return Buffer.from([constants_1.LZ_STREAM_MAGIC_BYTE, 0x80, 0x00, 0xc0]);
    return Buffer.from([constants_1.LZ_STREAM_MAGIC_BYTE, 0xff, 0xff, 0xff, 0xff, 0x7f]);
}
function defaultSeedRecords() {
    return [
        {
            boothId: 'BOOTH-PLAZA-E1', recordSeq: 1, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-20261210-1001', eventTimestampSec: 1_765_362_010,
            seatZone: 'SQUARE-SCREEN-A', noteText: '街区北侧观赛区领票',
        },
        {
            boothId: 'BOOTH-PLAZA-E1', recordSeq: 2, operation: 'REDEEM_PERK',
            stubSerial: 'STUB-20261210-1001', eventTimestampSec: 1_765_363_200,
            perkCode: 'PERK-TEA-15OFF', discountCents: 1500,
        },
        {
            boothId: 'BOOTH-CINEMA-W2', recordSeq: 1, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-20261210-2001', eventTimestampSec: 1_765_362_300,
            seatZone: 'HALL-3-ROW-F',
        },
    ];
}
function runAdversarialCampaign(config) {
    const budget = (0, constants_1.resolveDecodeBudget)(config.budget);
    const prng = new DeterministicPrng(config.seed);
    const baseRecords = config.corpusRecords && config.corpusRecords.length > 0 ? config.corpusRecords : defaultSeedRecords();
    const vectorCounts = {
        HEADER_LENGTH_BOMB: 0, BITSTREAM_BACKREF_OOB: 0, DECOY_STBF_GARBAGE_SPLICE: 0,
        CONTAINER_AND_PAYLOAD_BITFLIP: 0, MID_FRAME_TRUNCATION: 0, DUPLICATE_AND_TAMPER_INJECTION: 0,
        DEEP_TLV_NESTING_BOMB: 0, TLV_CHILD_OVERFLOW_SMUGGLE: 0, TLV_DUPLICATE_SIBLING_TAG: 0,
        TLV_CRITICAL_FLAG_FLIP: 0, V2_V1_PROJECTION_ROUNDTRIP: 0,
    };
    const violations = [];
    let totalResyncRecoveries = 0;
    let totalDecoysRejected = 0;
    let sentinelChecksAttempted = 0;
    let sentinelChecksPassed = 0;
    let maxObservedFrameBytes = 0;
    for (let iter = 0; iter < config.iterations; iter += 1) {
        const vectorKind = ALL_VECTOR_KINDS[iter % ALL_VECTOR_KINDS.length];
        vectorCounts[vectorKind] += 1;
        const sentinelSerial = `STUB-SENTINEL-${config.seed >>> 0}-${iter}`;
        const sentinelRecord = {
            boothId: 'BOOTH-SENTINEL-Z9', recordSeq: 10_000 + iter, operation: 'ISSUE_STUB',
            stubSerial: sentinelSerial, eventTimestampSec: 1_765_370_000 + iter, seatZone: 'SENTINEL-ZONE',
        };
        const containerHeader = (0, frameCodec_1.encodeContainerHeader)({ containerVersion: iter % 2 === 0 ? 1 : 2, venueEpoch: 12 });
        const prefixFrames = baseRecords.map((rec, idx) => (0, frameCodec_1.encodeRecordFrame)(rec, { frameVersion: (idx + iter) % 2 === 0 ? 1 : 2, compress: (idx + iter) % 3 !== 0, budget }));
        const sentinelFrame = (0, frameCodec_1.encodeRecordFrame)(sentinelRecord, { frameVersion: 2, compress: true, budget });
        const restrictedTargetIndex = Math.min(1, baseRecords.length - 1);
        const restrictedRecords = baseRecords.map((rec, idx) => idx === restrictedTargetIndex
            ? {
                ...rec,
                extensions: [{
                        tag: constants_1.TLV_TAG_COOP_POLICY_CONTAINER,
                        critical: true,
                        children: [
                            {
                                tag: constants_1.TLV_TAG_VALIDITY_WINDOW,
                                critical: true,
                                children: [
                                    { tag: constants_1.TLV_TAG_VALID_FROM_SEC, critical: true, data: { kind: 'uint32', value: 1_765_360_000 + iter } },
                                    { tag: 0x25, critical: true, data: { kind: 'uint32', value: 1_765_400_000 } },
                                ],
                            },
                        ],
                    }, { tag: 0x7e, critical: false, data: { kind: 'bytes', value: Uint8Array.from([iter & 0xff, 0x5a, 0xa5]) } }],
            }
            : rec);
        let mutatedStream = Buffer.alloc(0);
        let expectSentinelRecovered = true;
        let expectedHostileCode = null;
        if (vectorKind === 'HEADER_LENGTH_BOMB') {
            const tinyBody = prng.nextBytes(20);
            const bombMode = prng.nextInt(3);
            const bombFrame = bombMode === 0
                ? buildCraftedFrameWithValidCrcs(tinyBody, { declaredCompressedLength: budget.maxFrameCompressedBytes + 2048, declaredUncompressedLength: 128 })
                : bombMode === 1
                    ? buildCraftedFrameWithValidCrcs(tinyBody, { declaredCompressedLength: tinyBody.byteLength, declaredUncompressedLength: budget.maxFrameUncompressedBytes + 4096 })
                    : buildCraftedFrameWithValidCrcs(tinyBody, {
                        declaredCompressedLength: tinyBody.byteLength,
                        declaredUncompressedLength: tinyBody.byteLength * (budget.maxExpansionRatio + 4) + budget.expansionGraceBytes,
                    });
            mutatedStream = Buffer.concat([containerHeader, ...prefixFrames, bombFrame, sentinelFrame]);
        }
        else if (vectorKind === 'BITSTREAM_BACKREF_OOB') {
            const badBody = craftAdversarialBitstreamBody(prng.nextInt(4));
            const badFrame = buildCraftedFrameWithValidCrcs(badBody, { compressed: true, declaredCompressedLength: badBody.byteLength, declaredUncompressedLength: 32 });
            mutatedStream = Buffer.concat([containerHeader, prefixFrames[0], badFrame, ...prefixFrames.slice(1), sentinelFrame]);
        }
        else if (vectorKind === 'DECOY_STBF_GARBAGE_SPLICE') {
            const noise = prng.nextBytes(32 + prng.nextInt(96));
            constants_1.STBF_MAGIC_BYTES.copy(noise, 4);
            const decoyWithHeaderCrc = buildCraftedFrameWithValidCrcs(prng.nextBytes(18), {
                declaredCompressedLength: 18, declaredUncompressedLength: 18, compressed: false,
            });
            decoyWithHeaderCrc[constants_1.STBF_HEADER_BYTES + 2] = (decoyWithHeaderCrc[constants_1.STBF_HEADER_BYTES + 2] ^ 0xff) & 0xff;
            mutatedStream = Buffer.concat([containerHeader, prefixFrames[0], noise, decoyWithHeaderCrc, ...prefixFrames.slice(1), sentinelFrame]);
        }
        else if (vectorKind === 'CONTAINER_AND_PAYLOAD_BITFLIP') {
            const badContainer = Buffer.from(containerHeader);
            badContainer[prng.nextInt(constants_1.SVAR_HEADER_BYTES)] ^= 1 << prng.nextInt(8);
            const damagedMiddle = Buffer.from(prefixFrames[1] ?? prefixFrames[0]);
            const flipPos = constants_1.STBF_HEADER_BYTES + prng.nextInt(Math.max(1, damagedMiddle.byteLength - constants_1.STBF_HEADER_BYTES));
            if (flipPos < damagedMiddle.byteLength)
                damagedMiddle[flipPos] ^= 0x5a;
            mutatedStream = Buffer.concat([badContainer, prefixFrames[0], damagedMiddle, sentinelFrame]);
        }
        else if (vectorKind === 'MID_FRAME_TRUNCATION') {
            expectSentinelRecovered = false;
            const full = Buffer.concat([containerHeader, ...prefixFrames, sentinelFrame]);
            const cutAt = constants_1.SVAR_HEADER_BYTES + prefixFrames[0].byteLength + 4 + prng.nextInt(Math.max(1, sentinelFrame.byteLength - 5));
            mutatedStream = full.subarray(0, Math.min(full.byteLength - 1, cutAt));
        }
        else {
            const exactDup = Buffer.from(prefixFrames[0]);
            const v2Equiv = (0, frameCodec_1.encodeRecordFrame)(baseRecords[0], { frameVersion: 2, compress: true, budget });
            const tamperedRedeem = (0, frameCodec_1.encodeRecordFrame)({
                boothId: baseRecords[1].boothId, recordSeq: baseRecords[1].recordSeq, operation: 'REDEEM_PERK',
                stubSerial: baseRecords[1].stubSerial, eventTimestampSec: baseRecords[1].eventTimestampSec,
                perkCode: 'PERK-FORGED-MAX', discountCents: 99_900,
            }, { frameVersion: 2, compress: true, budget });
            mutatedStream = Buffer.concat([containerHeader, ...prefixFrames, exactDup, v2Equiv, tamperedRedeem, sentinelFrame]);
        }
        if (vectorKind === 'DEEP_TLV_NESTING_BOMB') {
            // 深度 1200..2000 层：骨架控制在 maxRecoveryScanBytes 窗口内，
            // 以便验证解析器拒收后仍能越过整帧恢复尾随合法哨兵。
            const depth = 1200 + prng.nextInt(800);
            const section = buildDeepNestingTlvSection(depth);
            const payload = buildInnerPayloadWithRawTlvSection('BOOTH-DEEP-D1', `STUB-DEEP-${iter}`, 1_765_380_000, section);
            const frame = buildCraftedFrameWithValidCrcs(payload, {
                frameVersion: 2, compressed: false, hasExtensions: true,
                declaredCompressedLength: payload.byteLength, declaredUncompressedLength: payload.byteLength,
            });
            mutatedStream = Buffer.concat([containerHeader, prefixFrames[0], frame, sentinelFrame]);
            expectedHostileCode = 'PAYLOAD_TLV_DEPTH_EXCEEDED';
        }
        else if (vectorKind === 'TLV_CHILD_OVERFLOW_SMUGGLE') {
            const section = buildChildOverflowSmuggleSection();
            const payload = buildInnerPayloadWithRawTlvSection('BOOTH-SMUGGLE-S1', `STUB-SMUG-${iter}`, 1_765_381_000, section);
            const frame = buildCraftedFrameWithValidCrcs(payload, {
                frameVersion: 2, compressed: false, hasExtensions: true,
                declaredCompressedLength: payload.byteLength, declaredUncompressedLength: payload.byteLength,
            });
            mutatedStream = Buffer.concat([containerHeader, prefixFrames[0], frame, sentinelFrame]);
            expectedHostileCode = 'PAYLOAD_TLV_CHILD_OVERFLOW';
        }
        else if (vectorKind === 'TLV_DUPLICATE_SIBLING_TAG') {
            const section = buildDuplicateSiblingTagSection();
            const payload = buildInnerPayloadWithRawTlvSection('BOOTH-DUPSIB-S1', `STUB-DUPSIB-${iter}`, 1_765_382_000, section);
            const frame = buildCraftedFrameWithValidCrcs(payload, {
                frameVersion: 2, compressed: false, hasExtensions: true,
                declaredCompressedLength: payload.byteLength, declaredUncompressedLength: payload.byteLength,
            });
            mutatedStream = Buffer.concat([containerHeader, prefixFrames[0], frame, sentinelFrame]);
            expectedHostileCode = 'PAYLOAD_TLV_DUPLICATE_TAG';
        }
        else if (vectorKind === 'TLV_CRITICAL_FLAG_FLIP') {
            // 将已注册 critical 容器在线上标志位翻转为 ancillary，模拟降级剥离攻击。
            const tree = restrictedRecords[restrictedTargetIndex];
            const goodFrame = Buffer.from((0, frameCodec_1.encodeRecordFrame)(tree, { frameVersion: 2, compress: false, budget }));
            const payloadLen = goodFrame.readUInt32BE(14);
            const sectionLen = (0, tlvCodec_1.encodeTlvSection)(tree.extensions, budget).byteLength;
            const sectionStart = constants_1.STBF_HEADER_BYTES + payloadLen - sectionLen;
            // 区段布局：[条目数][标签][类型标志]...，顶层第一个条目即 critical 容器。
            const typeBytePos = sectionStart + 2;
            const flipped = Buffer.from(goodFrame);
            if (typeBytePos > sectionStart && typeBytePos < flipped.byteLength) {
                flipped[typeBytePos] = flipped[typeBytePos] & constants_1.TLV_WIRE_TYPE_MASK;
            }
            const bodyView = flipped.subarray(constants_1.STBF_HEADER_BYTES);
            flipped.writeUInt32BE((0, checksum_1.crc32c)(bodyView) >>> 0, 18);
            flipped.writeUInt16BE((0, checksum_1.crc16Ccitt)(flipped, 0, 22), 22);
            mutatedStream = Buffer.concat([containerHeader, prefixFrames[0], flipped, sentinelFrame]);
            expectedHostileCode = 'PAYLOAD_TLV_CRITICALITY_MISMATCH';
        }
        else if (vectorKind === 'V2_V1_PROJECTION_ROUNDTRIP') {
            try {
                const v2Archive = (0, frameCodec_1.encodeArchive)(restrictedRecords, { containerVersion: 2, frameVersion: 2, compress: true, budget });
                let strictCode = '';
                try {
                    (0, v1Compat_1.projectV2ArchiveToV1)(v2Archive, { budget });
                }
                catch (err) {
                    strictCode = err instanceof constants_1.WireCodecError ? err.code : 'UNEXPECTED';
                }
                if (strictCode !== 'V1_EXPORT_CRITICAL_EXT_PRESENT') {
                    throw new constants_1.WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '严格模式未阻断含 critical 扩展的 v2 → v1 有损剥离');
                }
                const projection = (0, v1Compat_1.projectV2ArchiveToV1)(v2Archive, { allowCriticalContractExport: true, budget });
                if (!projection.contract || projection.criticalFramesProjected < 1) {
                    throw new constants_1.WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '受控兼容投影未生成 critical 兑付限制契约');
                }
                const rehydrated = (0, v1Compat_1.rehydrateV1CompatArchive)(projection.projectedBuffer, projection.contract, { budget });
                const rehydratedBySeq = new Map(rehydrated.rehydratedScan.frames.map((f) => [
                    `${f.record.boothId}#${f.record.recordSeq}`, f.logicalDigest,
                ]));
                for (const sourceFrame of (0, resyncScanner_1.scanArchiveStream)(v2Archive, { resyncOnCorruption: false, budget }).frames) {
                    const key = `${sourceFrame.record.boothId}#${sourceFrame.record.recordSeq}`;
                    if (rehydratedBySeq.get(key) !== sourceFrame.logicalDigest) {
                        throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `投影往返后帧 ${key} 逻辑摘要不一致`);
                    }
                }
            }
            catch (err) {
                violations.push({
                    iteration: iter, vectorKind,
                    reason: `v2/v1 受控投影往返失败: ${err instanceof Error ? err.message : String(err)}`,
                });
            }
            mutatedStream = Buffer.concat([containerHeader, ...prefixFrames, sentinelFrame]);
        }
        try {
            const scan = (0, resyncScanner_1.scanArchiveStream)(mutatedStream, { resyncOnCorruption: true, budget });
            totalResyncRecoveries += scan.resyncCount;
            totalDecoysRejected += scan.decoyCandidatesRejected;
            for (const frame of scan.frames) {
                const rawLen = frame.endOffset - frame.startOffset;
                if (rawLen > maxObservedFrameBytes)
                    maxObservedFrameBytes = rawLen;
                if (rawLen > budget.maxFrameCompressedBytes + constants_1.STBF_HEADER_BYTES) {
                    violations.push({ iteration: iter, vectorKind, reason: `单帧原始长度 ${rawLen} 超出预算上限` });
                }
            }
            if (expectSentinelRecovered) {
                sentinelChecksAttempted += 1;
                if (scan.frames.some((f) => f.record.stubSerial === sentinelSerial))
                    sentinelChecksPassed += 1;
                else
                    violations.push({ iteration: iter, vectorKind, reason: `未能恢复尾随哨兵帧 ${sentinelSerial}` });
            }
            if (expectedHostileCode !== null && !scan.corruptSpans.some((span) => span.primaryErrorCode === expectedHostileCode)) {
                violations.push({
                    iteration: iter, vectorKind,
                    reason: `畸形扩展帧未以预期错误码 ${expectedHostileCode} 隔离（实际 ${scan.corruptSpans.map((s) => s.primaryErrorCode).join(',')}）`,
                });
            }
            const upgraded = (0, upgrader_1.upgradeArchiveToV2)(mutatedStream, { allowBypassCorruptSpans: true, budget });
            if (!upgraded.manifest.logicalEquivalenceVerified) {
                violations.push({ iteration: iter, vectorKind, reason: '升级归档未能保持逻辑摘要等价' });
            }
            const snapshot = new evidenceLedger_1.EvidenceLedger().ingestScanResult(scan, `fuzz-iter-${iter}`);
            if (vectorKind === 'DUPLICATE_AND_TAMPER_INJECTION' && snapshot.summary.frozenConflictStubs < 1) {
                violations.push({ iteration: iter, vectorKind, reason: '篡改重放注入未触发冲突票根冻结' });
            }
        }
        catch (err) {
            violations.push({ iteration: iter, vectorKind, reason: `未捕获异常: ${err instanceof Error ? err.message : String(err)}` });
        }
    }
    return {
        seed: config.seed >>> 0, iterations: config.iterations, vectorCounts,
        totalResyncRecoveries, totalDecoysRejected, sentinelChecksAttempted,
        sentinelChecksPassed, maxObservedFrameBytes,
        allInvariantsHeld: violations.length === 0, violations,
    };
}
