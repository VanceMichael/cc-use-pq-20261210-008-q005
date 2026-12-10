"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DEFAULT_DECODE_BUDGET = exports.WireCodecError = exports.CODE_TO_OPERATION = exports.OPERATION_TO_CODE = exports.KNOWN_TLV_TAG_SPECS = exports.TLV_TAG_VALID_UNTIL_SEC = exports.TLV_TAG_VALID_FROM_SEC = exports.TLV_TAG_TERMINAL_AUDIT = exports.TLV_TAG_MERCHANT_LIMIT_CODE = exports.TLV_TAG_VALIDITY_WINDOW = exports.TLV_TAG_COOP_POLICY_CONTAINER = exports.TLV_TAG_SOURCE_OFFSET = exports.TLV_TAG_UPGRADED_FROM_V1 = exports.TLV_TAG_TERMINAL_REV = exports.TLV_TAG_MERCHANT_CODE = exports.TLV_TAG_OPERATOR_BADGE = exports.TLV_WIRE_TYPE_MASK = exports.TLV_CRITICAL_FLAG = exports.TLV_WIRE_CONTAINER = exports.TLV_WIRE_BYTES = exports.TLV_WIRE_UINT32 = exports.TLV_WIRE_UTF8 = exports.V1_BITMAP_KNOWN_MASK = exports.V1_BITMAP_SEALED_COUNT = exports.V1_BITMAP_NOTE_TEXT = exports.V1_BITMAP_DISCOUNT_CENTS = exports.V1_BITMAP_PERK_CODE = exports.V1_BITMAP_SEAT_ZONE = exports.SVAR_KNOWN_FLAGS_MASK = exports.SVAR_FLAG_V1_COMPAT_CONTRACT = exports.FRAME_KNOWN_BITS_MASK = exports.FRAME_FLAG_HAS_EXT = exports.FRAME_FLAG_COMPRESSED = exports.FRAME_OP_MASK = exports.LZ_STREAM_MAGIC_BYTE = exports.STBF_HEADER_BYTES = exports.STBF_MAGIC_U32 = exports.STBF_MAGIC_BYTES = exports.SVAR_HEADER_BYTES = exports.SVAR_MAGIC_U32 = exports.SVAR_MAGIC_BYTES = void 0;
exports.getKnownTlvTagSpec = getKnownTlvTagSpec;
exports.resolveDecodeBudget = resolveDecodeBudget;
exports.isCompositeTlvEntry = isCompositeTlvEntry;
exports.isOpaqueTlvEntry = isOpaqueTlvEntry;
exports.tlvEntryCriticality = tlvEntryCriticality;
exports.countTlvNodes = countTlvNodes;
exports.tlvTreeDepth = tlvTreeDepth;
exports.collectCriticalTlvNodes = collectCriticalTlvNodes;
exports.hasCriticalExtensions = hasCriticalExtensions;
exports.decodeStrictUtf8 = decodeStrictUtf8;
exports.isTransportProvenanceTag = isTransportProvenanceTag;
exports.validateTlvCriticality = validateTlvCriticality;
exports.validateStubRecordDomain = validateStubRecordDomain;
const node_util_1 = require("node:util");
exports.SVAR_MAGIC_BYTES = Buffer.from([0x53, 0x56, 0x41, 0x52]);
exports.SVAR_MAGIC_U32 = 0x53564152;
exports.SVAR_HEADER_BYTES = 16;
exports.STBF_MAGIC_BYTES = Buffer.from([0x53, 0x54, 0x42, 0x46]);
exports.STBF_MAGIC_U32 = 0x53544246;
exports.STBF_HEADER_BYTES = 24;
exports.LZ_STREAM_MAGIC_BYTE = 0xa5;
exports.FRAME_OP_MASK = 0x0f;
exports.FRAME_FLAG_COMPRESSED = 0x10;
exports.FRAME_FLAG_HAS_EXT = 0x20;
exports.FRAME_KNOWN_BITS_MASK = 0x3f;
/**
 * SVAR 容器头 flags 低位：归档中存在受 v1 兼容契约保护的受限票根。
 * 未携带契约文件时，升级器禁止将此归档静默重组为无限制 v2 记录。
 */
exports.SVAR_FLAG_V1_COMPAT_CONTRACT = 0x01;
exports.SVAR_KNOWN_FLAGS_MASK = 0x0f;
exports.V1_BITMAP_SEAT_ZONE = 0x01;
exports.V1_BITMAP_PERK_CODE = 0x02;
exports.V1_BITMAP_DISCOUNT_CENTS = 0x04;
exports.V1_BITMAP_NOTE_TEXT = 0x08;
exports.V1_BITMAP_SEALED_COUNT = 0x10;
exports.V1_BITMAP_KNOWN_MASK = 0x1f;
exports.TLV_WIRE_UTF8 = 1;
exports.TLV_WIRE_UINT32 = 2;
exports.TLV_WIRE_BYTES = 3;
exports.TLV_WIRE_CONTAINER = 4;
/** 复合 TLV 头部的类型字节高位置位表示“接收方必须理解的 critical 扩展”。 */
exports.TLV_CRITICAL_FLAG = 0x80;
exports.TLV_WIRE_TYPE_MASK = 0x7f;
exports.TLV_TAG_OPERATOR_BADGE = 0x01;
exports.TLV_TAG_MERCHANT_CODE = 0x02;
exports.TLV_TAG_TERMINAL_REV = 0x03;
exports.TLV_TAG_UPGRADED_FROM_V1 = 0x10;
exports.TLV_TAG_SOURCE_OFFSET = 0x11;
// 影院观赛厅 / 商业综合体联合结算的语义扩展标签。
exports.TLV_TAG_COOP_POLICY_CONTAINER = 0x20;
exports.TLV_TAG_VALIDITY_WINDOW = 0x21;
exports.TLV_TAG_MERCHANT_LIMIT_CODE = 0x22;
exports.TLV_TAG_TERMINAL_AUDIT = 0x23;
exports.TLV_TAG_VALID_FROM_SEC = 0x24;
exports.TLV_TAG_VALID_UNTIL_SEC = 0x25;
/**
 * 已知扩展标签注册表。只有注册表中的标签才允许携带 critical 标志；
 * 未注册标签若声明 critical 必须由接收方明确拒收，未注册且为 ancillary 时原样透传。
 */
exports.KNOWN_TLV_TAG_SPECS = {
    [exports.TLV_TAG_OPERATOR_BADGE]: { tag: exports.TLV_TAG_OPERATOR_BADGE, name: 'OPERATOR_BADGE', critical: false, wireType: exports.TLV_WIRE_UTF8 },
    [exports.TLV_TAG_MERCHANT_CODE]: { tag: exports.TLV_TAG_MERCHANT_CODE, name: 'MERCHANT_CODE', critical: false, wireType: exports.TLV_WIRE_UINT32 },
    [exports.TLV_TAG_TERMINAL_REV]: { tag: exports.TLV_TAG_TERMINAL_REV, name: 'TERMINAL_REV', critical: false, wireType: exports.TLV_WIRE_UTF8 },
    [exports.TLV_TAG_UPGRADED_FROM_V1]: { tag: exports.TLV_TAG_UPGRADED_FROM_V1, name: 'UPGRADED_FROM_V1', critical: false, wireType: exports.TLV_WIRE_UINT32, transportProvenance: true },
    [exports.TLV_TAG_SOURCE_OFFSET]: { tag: exports.TLV_TAG_SOURCE_OFFSET, name: 'SOURCE_OFFSET', critical: false, wireType: exports.TLV_WIRE_UINT32, transportProvenance: true },
    [exports.TLV_TAG_COOP_POLICY_CONTAINER]: { tag: exports.TLV_TAG_COOP_POLICY_CONTAINER, name: 'COOP_POLICY_CONTAINER', critical: true, wireType: exports.TLV_WIRE_CONTAINER },
    [exports.TLV_TAG_VALIDITY_WINDOW]: { tag: exports.TLV_TAG_VALIDITY_WINDOW, name: 'VALIDITY_WINDOW', critical: true, wireType: exports.TLV_WIRE_CONTAINER },
    [exports.TLV_TAG_MERCHANT_LIMIT_CODE]: { tag: exports.TLV_TAG_MERCHANT_LIMIT_CODE, name: 'MERCHANT_LIMIT_CODE', critical: true, wireType: exports.TLV_WIRE_UTF8 },
    [exports.TLV_TAG_TERMINAL_AUDIT]: { tag: exports.TLV_TAG_TERMINAL_AUDIT, name: 'TERMINAL_AUDIT', critical: false, wireType: exports.TLV_WIRE_UTF8 },
    [exports.TLV_TAG_VALID_FROM_SEC]: { tag: exports.TLV_TAG_VALID_FROM_SEC, name: 'VALID_FROM_SEC', critical: true, wireType: exports.TLV_WIRE_UINT32 },
    [exports.TLV_TAG_VALID_UNTIL_SEC]: { tag: exports.TLV_TAG_VALID_UNTIL_SEC, name: 'VALID_UNTIL_SEC', critical: true, wireType: exports.TLV_WIRE_UINT32 },
};
function getKnownTlvTagSpec(tag) {
    return exports.KNOWN_TLV_TAG_SPECS[tag];
}
exports.OPERATION_TO_CODE = {
    ISSUE_STUB: 1,
    REDEEM_PERK: 2,
    AMEND_NOTE: 3,
    CHECKPOINT_SEAL: 4,
};
exports.CODE_TO_OPERATION = {
    1: 'ISSUE_STUB',
    2: 'REDEEM_PERK',
    3: 'AMEND_NOTE',
    4: 'CHECKPOINT_SEAL',
};
class WireCodecError extends Error {
    code;
    byteOffset;
    constructor(code, message, byteOffset = 0) {
        super(`[${code}@${byteOffset}] ${message}`);
        this.name = 'WireCodecError';
        this.code = code;
        this.byteOffset = byteOffset;
    }
}
exports.WireCodecError = WireCodecError;
exports.DEFAULT_DECODE_BUDGET = {
    maxArchiveBytes: 4 * 1024 * 1024,
    maxFrameCompressedBytes: 32 * 1024,
    maxFrameUncompressedBytes: 64 * 1024,
    maxExpansionRatio: 16,
    expansionGraceBytes: 96,
    maxVarintBits: 28,
    maxSlidingWindowBytes: 8 * 1024,
    maxRecoveryScanBytes: 16 * 1024,
    maxFramesPerArchive: 10_000,
    maxTlvCount: 16,
    maxStringFieldBytes: 512,
    maxTlvDepth: 4,
    maxTlvNodes: 128,
};
function resolveDecodeBudget(overrides) {
    return overrides ? { ...exports.DEFAULT_DECODE_BUDGET, ...overrides } : exports.DEFAULT_DECODE_BUDGET;
}
function isCompositeTlvEntry(entry) {
    return Array.isArray(entry.children);
}
function isOpaqueTlvEntry(entry) {
    return entry.opaque !== undefined;
}
function tlvEntryCriticality(entry) {
    const spec = getKnownTlvTagSpec(entry.tag);
    if (spec)
        return spec.critical;
    return entry.critical ?? false;
}
function countTlvNodes(entries) {
    if (!entries)
        return 0;
    let total = 0;
    const stack = [entries];
    while (stack.length > 0) {
        const level = stack.pop();
        for (const entry of level) {
            total += 1;
            if (isCompositeTlvEntry(entry))
                stack.push(entry.children);
        }
    }
    return total;
}
function tlvTreeDepth(entries) {
    if (!entries || entries.length === 0)
        return 0;
    let maxDepth = 0;
    const stack = [{ entries, depth: 1 }];
    while (stack.length > 0) {
        const current = stack.pop();
        if (current.depth > maxDepth)
            maxDepth = current.depth;
        for (const entry of current.entries) {
            if (isCompositeTlvEntry(entry) && entry.children.length > 0) {
                stack.push({ entries: entry.children, depth: current.depth + 1 });
            }
        }
    }
    return maxDepth;
}
function collectCriticalTlvNodes(entries) {
    if (!entries)
        return 0;
    let count = 0;
    const stack = [entries];
    while (stack.length > 0) {
        const level = stack.pop();
        for (const entry of level) {
            if (tlvEntryCriticality(entry))
                count += 1;
            if (isCompositeTlvEntry(entry))
                stack.push(entry.children);
        }
    }
    return count;
}
function hasCriticalExtensions(record) {
    return collectCriticalTlvNodes(record.extensions) > 0;
}
const STRICT_UTF8_DECODER = new node_util_1.TextDecoder('utf-8', { fatal: true });
const ASCII_IDENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{1,63}$/;
const MAX_DISCOUNT_CENTS = 5_000_000;
function decodeStrictUtf8(source, byteOffset, maxBytes) {
    if (source.byteLength > maxBytes) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `文本长度 ${source.byteLength} 超出上限 ${maxBytes}`, byteOffset);
    }
    try {
        const decoded = STRICT_UTF8_DECODER.decode(source);
        if (decoded.includes('\u0000')) {
            throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '文本字段禁止包含空字符 NUL', byteOffset);
        }
        return decoded;
    }
    catch (err) {
        if (err instanceof WireCodecError)
            throw err;
        throw new WireCodecError('PAYLOAD_INVALID_UTF8', '检测到非法 UTF-8 字节序列', byteOffset);
    }
}
function isTransportProvenanceTag(tag) {
    const spec = getKnownTlvTagSpec(tag);
    if (spec?.transportProvenance)
        return true;
    return tag >= 0x10 && tag <= 0x1f;
}
/**
 * 验证扩展树的每个层级都通过预算校验，并将任意未知 critical 标签明确拒收。
 * 编码路径与重打包路径共用此入口，确保 critical 分级在处理全程一致。
 */
function validateTlvCriticality(entries, byteOffset = 0) {
    if (!entries)
        return;
    const stack = [entries];
    while (stack.length > 0) {
        for (const entry of stack.pop()) {
            const spec = getKnownTlvTagSpec(entry.tag);
            if (!spec && (entry.critical ?? false)) {
                throw new WireCodecError('PAYLOAD_TLV_UNKNOWN_CRITICAL', `未知 critical 扩展标签 0x${entry.tag.toString(16)} 无法安全解释`, byteOffset);
            }
            if (spec && (entry.critical ?? spec.critical) !== spec.critical) {
                throw new WireCodecError('PAYLOAD_TLV_CRITICALITY_MISMATCH', `标签 0x${entry.tag.toString(16)} 的 critical 分级被翻转`, byteOffset);
            }
            if (isCompositeTlvEntry(entry))
                stack.push(entry.children);
        }
    }
}
function validateStubRecordDomain(record, budget, byteOffset = 0) {
    if (!ASCII_IDENT_PATTERN.test(record.boothId)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法服务台标识: ${record.boothId}`, byteOffset);
    }
    if (!Number.isInteger(record.recordSeq) || record.recordSeq < 1 || record.recordSeq > 0xffffffff) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法帧内序号: ${record.recordSeq}`, byteOffset);
    }
    if (!ASCII_IDENT_PATTERN.test(record.stubSerial)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法票根序列号: ${record.stubSerial}`, byteOffset);
    }
    if (!Number.isInteger(record.eventTimestampSec) || record.eventTimestampSec < 0 || record.eventTimestampSec > 0xffffffff) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法事件时间戳: ${record.eventTimestampSec}`, byteOffset);
    }
    if (record.operation === 'REDEEM_PERK') {
        if (!record.perkCode || !ASCII_IDENT_PATTERN.test(record.perkCode)) {
            throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '权益核销记录必须包含合法 perkCode', byteOffset);
        }
        if (record.discountCents === undefined || !Number.isInteger(record.discountCents) || record.discountCents <= 0 || record.discountCents > MAX_DISCOUNT_CENTS) {
            throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '权益核销记录必须包含正整数优惠分值且不超过上限', byteOffset);
        }
    }
    if (record.discountCents !== undefined && (!Number.isInteger(record.discountCents) || record.discountCents < 0 || record.discountCents > MAX_DISCOUNT_CENTS)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `优惠金额越界: ${record.discountCents}`, byteOffset);
    }
    if (record.operation === 'AMEND_NOTE' && (!record.noteText || record.noteText.trim().length === 0)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '备注订正记录必须提供非空备注内容', byteOffset);
    }
    if (record.operation === 'CHECKPOINT_SEAL' && (record.sealedCount === undefined || !Number.isInteger(record.sealedCount) || record.sealedCount < 1 || record.sealedCount > budget.maxFramesPerArchive)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '批次封口记录必须包含合法的已封口计数', byteOffset);
    }
    if (record.noteText !== undefined && Buffer.byteLength(record.noteText, 'utf8') > budget.maxStringFieldBytes) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '备注文本字节长度超出预算上限', byteOffset);
    }
    if (record.seatZone !== undefined && (record.seatZone.length === 0 || Buffer.byteLength(record.seatZone, 'utf8') > budget.maxStringFieldBytes)) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '观赛分区字段为空或超出长度预算', byteOffset);
    }
    if (record.extensions) {
        if (record.extensions.length > budget.maxTlvCount) {
            throw new WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `扩展 TLV 数量 ${record.extensions.length} 超出上限 ${budget.maxTlvCount}`, byteOffset);
        }
        if (tlvTreeDepth(record.extensions) > budget.maxTlvDepth) {
            throw new WireCodecError('PAYLOAD_TLV_DEPTH_EXCEEDED', `扩展 TLV 嵌套深度超出上限 ${budget.maxTlvDepth}`, byteOffset);
        }
        if (countTlvNodes(record.extensions) > budget.maxTlvNodes) {
            throw new WireCodecError('PAYLOAD_TLV_NODE_BUDGET_EXCEEDED', `扩展 TLV 节点总数超出上限 ${budget.maxTlvNodes}`, byteOffset);
        }
        validateTlvCriticality(record.extensions, byteOffset);
    }
}
