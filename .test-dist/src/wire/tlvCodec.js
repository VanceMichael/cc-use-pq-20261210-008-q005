"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.decodeTlvSection = decodeTlvSection;
exports.validateTlvEntries = validateTlvEntries;
exports.encodeTlvSection = encodeTlvSection;
exports.filterCriticalEntries = filterCriticalEntries;
const constants_1 = require("../protocol/constants");
/**
 * 有界复合 TLV 编解码器。
 *
 * 线格式（与既有单层标量扩展字节完全兼容）：
 *   区段 := 条目数:u8 条目*
 *   条目 := 标签:u8 类型标志:u8 值长度:u16BE 值
 *   类型标志 := critical标志:1 | 线格式类型:7
 *   容器值 := 子条目数:u8 子条目*
 *
 * 解码器全程使用显式栈迭代，不递归样板；任何超过深度预算、单帧节点预算、
 * 直接父容器尾界或同级重复标签的输入都会以明确错误码拒收。
 */
const MAX_TAG = 0xff;
function isKnownCriticalWireType(wireType) {
    return wireType === constants_1.TLV_WIRE_UTF8 || wireType === constants_1.TLV_WIRE_UINT32
        || wireType === constants_1.TLV_WIRE_BYTES || wireType === constants_1.TLV_WIRE_CONTAINER;
}
function assertTagAndFlags(tag, declaredCritical, wireType, offset) {
    if (!Number.isInteger(tag) || tag < 1 || tag > MAX_TAG) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `非法 TLV 标签号 ${tag}`, offset);
    }
    if (!isKnownCriticalWireType(wireType)) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `未知 TLV 线格式类型 ${wireType}`, offset);
    }
    const spec = (0, constants_1.getKnownTlvTagSpec)(tag);
    if (!spec) {
        if (declaredCritical) {
            // 未知 critical 扩展接收方无法安全解释其兑付语义，必须拒收。
            throw new constants_1.WireCodecError('PAYLOAD_TLV_UNKNOWN_CRITICAL', `未知 critical 扩展标签 0x${tag.toString(16)} 无法安全解释`, offset);
        }
        return;
    }
    if (spec.critical !== declaredCritical) {
        // 已注册标签的 critical 分级不可被线上标志位翻转（防降级剥离）。
        throw new constants_1.WireCodecError('PAYLOAD_TLV_CRITICALITY_MISMATCH', `标签 0x${tag.toString(16)} 的 critical 分级与注册表不一致`, offset);
    }
    if (spec.wireType !== wireType) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_WIRE_TYPE_MISMATCH', `标签 0x${tag.toString(16)} 的线格式类型 ${wireType} 与注册表 ${spec.wireType} 不一致`, offset);
    }
}
function readEntryHeader(payload, cursor, boundaryEnd, isSection, baseByteOffset) {
    if (cursor + 4 > boundaryEnd) {
        throw new constants_1.WireCodecError(isSection ? 'PAYLOAD_TLV_TRUNCATED' : 'PAYLOAD_TLV_CHILD_OVERFLOW', isSection ? 'TLV 头部在帧边界前截断' : '子 TLV 头部越过直接父容器尾界', baseByteOffset + cursor);
    }
    const tag = payload[cursor];
    const typeFlags = payload[cursor + 1];
    const valueLen = (payload[cursor + 2] << 8) | payload[cursor + 3];
    const itemOffset = baseByteOffset + cursor;
    const declaredCritical = (typeFlags & constants_1.TLV_CRITICAL_FLAG) !== 0;
    const wireType = typeFlags & constants_1.TLV_WIRE_TYPE_MASK;
    if (tag === 0)
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 标签不得为 0', itemOffset);
    const valueStart = cursor + 4;
    if (valueStart + valueLen > boundaryEnd) {
        // 子条目即使恰好落在帧尾以内，只要越过直接父容器尾界都视为越界走私。
        throw new constants_1.WireCodecError(isSection ? 'PAYLOAD_TLV_TRUNCATED' : 'PAYLOAD_TLV_CHILD_OVERFLOW', isSection
            ? `TLV 声明长度 ${valueLen} 越出帧尾边界`
            : `子 TLV 声明长度 ${valueLen} 越过直接父容器尾界`, itemOffset);
    }
    if (wireType === constants_1.TLV_WIRE_CONTAINER && valueLen < 1) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_TRUNCATED', '复合容器缺少子条目计数头', itemOffset);
    }
    return { tag, declaredCritical, wireType, valueLen, itemOffset, valueStart };
}
function decodeScalarValue(payload, header, baseByteOffset, budget) {
    const { tag, valueLen, valueStart, itemOffset, wireType, declaredCritical } = header;
    const slice = payload.subarray(valueStart, valueStart + valueLen);
    const spec = (0, constants_1.getKnownTlvTagSpec)(tag);
    if (!spec) {
        // 未知 ancillary：保留原始线格式字节，升级或重打包后逐字节不变；
        // 文本类未知扩展仍须通过严格 UTF-8 校验，避免把非法字节当作可透传文本。
        if (wireType === constants_1.TLV_WIRE_UTF8) {
            (0, constants_1.decodeStrictUtf8)(slice, baseByteOffset + valueStart, budget.maxStringFieldBytes);
        }
        else if (wireType === constants_1.TLV_WIRE_BYTES && valueLen > budget.maxStringFieldBytes) {
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '二进制 TLV 超出单字段预算', itemOffset);
        }
        return {
            tag,
            critical: false,
            opaque: { wireType, value: Uint8Array.from(slice) },
        };
    }
    if (wireType === constants_1.TLV_WIRE_UTF8) {
        const data = { kind: 'utf8', value: (0, constants_1.decodeStrictUtf8)(slice, baseByteOffset + valueStart, budget.maxStringFieldBytes) };
        return { tag, critical: declaredCritical, data };
    }
    if (wireType === constants_1.TLV_WIRE_UINT32) {
        if (valueLen !== 4)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'uint32 TLV 长度必须为 4', itemOffset);
        const view = Buffer.from(payload.buffer, payload.byteOffset + valueStart, 4);
        return { tag, critical: declaredCritical, data: { kind: 'uint32', value: view.readUInt32BE(0) } };
    }
    if (wireType === constants_1.TLV_WIRE_BYTES) {
        if (valueLen > budget.maxStringFieldBytes) {
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '二进制 TLV 超出单字段预算', itemOffset);
        }
        return { tag, critical: declaredCritical, data: { kind: 'bytes', value: Uint8Array.from(slice) } };
    }
    throw new constants_1.WireCodecError('PAYLOAD_TLV_WIRE_TYPE_MISMATCH', `标量标签 0x${tag.toString(16)} 不得使用容器线格式`, itemOffset);
}
/**
 * 迭代解析一个 TLV 区段。`sectionEnd` 为整个区段可用的硬边界（帧尾）。
 * 返回消耗到的游标与节点总数，调用方负责确认区段外无残留字节。
 */
function decodeTlvSection(payload, cursorStart, sectionEnd, baseByteOffset, budget) {
    if (cursorStart >= sectionEnd) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_TRUNCATED', '已置位扩展标志但缺少 TLV 计数头', baseByteOffset + cursorStart);
    }
    const topCount = payload[cursorStart];
    if (topCount === 0 || topCount > budget.maxTlvCount) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `非法 TLV 条目计数 ${topCount}`, baseByteOffset + cursorStart);
    }
    if (budget.maxTlvDepth < 1) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_DEPTH_EXCEEDED', `复合 TLV 深度预算 ${budget.maxTlvDepth} 非法`, baseByteOffset + cursorStart);
    }
    const rootEntries = [];
    const stack = [{
            entries: rootEntries,
            seenTags: new Set(),
            end: sectionEnd,
            depth: 1,
            isSection: true,
            containerTag: 0,
            containerCritical: false,
            cursor: cursorStart + 1,
            remaining: topCount,
        }];
    let nodeCount = 0;
    let depthReached = 1;
    while (stack.length > 0) {
        const level = stack[stack.length - 1];
        if (level.depth > depthReached)
            depthReached = level.depth;
        if (level.remaining === 0) {
            if (level.isSection) {
                return { entries: rootEntries, nextCursor: level.cursor, nodeCount, depthReached };
            }
            if (level.cursor !== level.end) {
                throw new constants_1.WireCodecError('PAYLOAD_TLV_CHILD_OVERFLOW', `容器 0x${level.containerTag.toString(16)} 未能严格闭合，残留 ${level.end - level.cursor} 字节`, baseByteOffset + level.cursor);
            }
            stack.pop();
            const parent = stack[stack.length - 1];
            parent.entries.push({
                tag: level.containerTag,
                critical: level.containerCritical,
                children: level.entries,
            });
            continue;
        }
        const header = readEntryHeader(payload, level.cursor, level.end, level.isSection, baseByteOffset);
        nodeCount += 1;
        if (nodeCount > budget.maxTlvNodes) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_NODE_BUDGET_EXCEEDED', `单帧 TLV 节点总数 ${nodeCount} 超出预算 ${budget.maxTlvNodes}`, header.itemOffset);
        }
        assertTagAndFlags(header.tag, header.declaredCritical, header.wireType, header.itemOffset);
        const levelTags = level.seenTags;
        if (levelTags.has(header.tag)) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_DUPLICATE_TAG', `同级重复 TLV 标签 0x${header.tag.toString(16)}`, header.itemOffset);
        }
        levelTags.add(header.tag);
        const valueEnd = header.valueStart + header.valueLen;
        level.cursor = valueEnd;
        level.remaining -= 1;
        if (header.wireType === constants_1.TLV_WIRE_CONTAINER) {
            const childCount = payload[header.valueStart];
            if (childCount > budget.maxTlvCount) {
                throw new constants_1.WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `容器 0x${header.tag.toString(16)} 子条目计数 ${childCount} 超出上限 ${budget.maxTlvCount}`, header.itemOffset);
            }
            if (childCount > 0 && level.depth + 1 > budget.maxTlvDepth) {
                throw new constants_1.WireCodecError('PAYLOAD_TLV_DEPTH_EXCEEDED', `复合 TLV 嵌套深度 ${level.depth + 1} 超出预算上限 ${budget.maxTlvDepth}`, header.itemOffset);
            }
            if (childCount > 0 && header.valueLen < 2) {
                throw new constants_1.WireCodecError('PAYLOAD_TLV_TRUNCATED', '复合容器声明子条目但值区不足', header.itemOffset);
            }
            stack.push({
                entries: [],
                seenTags: new Set(),
                end: valueEnd,
                depth: level.depth + 1,
                isSection: false,
                containerTag: header.tag,
                containerCritical: header.declaredCritical,
                cursor: header.valueStart + 1,
                remaining: childCount,
            });
            continue;
        }
        level.entries.push(decodeScalarValue(payload, header, baseByteOffset, budget));
    }
    return { entries: rootEntries, nextCursor: 0, nodeCount, depthReached };
}
function computeValueLengths(entries, budget, byteOffset) {
    const sizes = new Map();
    const stack = [{ entries, index: 0 }];
    while (stack.length > 0) {
        const frame = stack[stack.length - 1];
        if (frame.index >= frame.entries.length) {
            stack.pop();
            if (stack.length > 0) {
                const parent = stack[stack.length - 1];
                const container = parent.entries[parent.index - 1];
                let total = 1;
                for (const child of container.children)
                    total += 4 + (sizes.get(child) ?? 0);
                sizes.set(container, total);
            }
            continue;
        }
        const entry = frame.entries[frame.index];
        frame.index += 1;
        if ((0, constants_1.isCompositeTlvEntry)(entry)) {
            stack.push({ entries: entry.children, index: 0 });
        }
        else if ('opaque' in entry) {
            sizes.set(entry, entry.opaque.value.byteLength);
        }
        else {
            sizes.set(entry, scalarValueLength(entry, budget, byteOffset));
        }
    }
    return sizes;
}
function scalarValueLength(entry, budget, byteOffset) {
    if (entry.data.kind === 'utf8') {
        const length = Buffer.byteLength(entry.data.value, 'utf8');
        if (length > budget.maxStringFieldBytes) {
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 文本值超出长度预算', byteOffset);
        }
        return length;
    }
    if (entry.data.kind === 'uint32') {
        if (!Number.isInteger(entry.data.value) || entry.data.value < 0 || entry.data.value > 0xffffffff) {
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV uint32 数值越界', byteOffset);
        }
        return 4;
    }
    const length = entry.data.value.byteLength;
    if (length > budget.maxStringFieldBytes) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 字节数组超出长度预算', byteOffset);
    }
    return length;
}
function entryCriticalFlag(entry, byteOffset) {
    const spec = (0, constants_1.getKnownTlvTagSpec)(entry.tag);
    const declared = entry.critical ?? spec?.critical ?? false;
    if (!spec) {
        if (declared) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_UNKNOWN_CRITICAL', `未知 critical 扩展标签 0x${entry.tag.toString(16)} 禁止编码`, byteOffset);
        }
        return false;
    }
    if (spec.critical !== declared) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_CRITICALITY_MISMATCH', `标签 0x${entry.tag.toString(16)} 的 critical 声明与注册表不一致`, byteOffset);
    }
    return declared;
}
function validateTlvEntries(entries, budget, byteOffset = 0) {
    if (entries.length > budget.maxTlvCount) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `TLV 条目数 ${entries.length} 超出上限 ${budget.maxTlvCount}`, byteOffset);
    }
    let nodeCount = 0;
    const stack = [{ entries, depth: 1 }];
    while (stack.length > 0) {
        const level = stack.pop();
        if (level.entries.length > budget.maxTlvCount) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `同级 TLV 条目数 ${level.entries.length} 超出上限`, byteOffset);
        }
        const seen = new Set();
        for (const entry of level.entries) {
            if (!Number.isInteger(entry.tag) || entry.tag < 1 || entry.tag > MAX_TAG) {
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `非法 TLV 标签号 ${entry.tag}`, byteOffset);
            }
            if (seen.has(entry.tag)) {
                throw new constants_1.WireCodecError('PAYLOAD_TLV_DUPLICATE_TAG', `重复的同级 TLV 标签 0x${entry.tag.toString(16)}`, byteOffset);
            }
            seen.add(entry.tag);
            entryCriticalFlag(entry, byteOffset);
            nodeCount += 1;
            if (nodeCount > budget.maxTlvNodes) {
                throw new constants_1.WireCodecError('PAYLOAD_TLV_NODE_BUDGET_EXCEEDED', `TLV 节点总数超出上限 ${budget.maxTlvNodes}`, byteOffset);
            }
            if ((0, constants_1.isCompositeTlvEntry)(entry)) {
                if (level.depth + 1 > budget.maxTlvDepth && entry.children.length > 0) {
                    throw new constants_1.WireCodecError('PAYLOAD_TLV_DEPTH_EXCEEDED', `复合 TLV 嵌套深度超出上限 ${budget.maxTlvDepth}`, byteOffset);
                }
                const spec = (0, constants_1.getKnownTlvTagSpec)(entry.tag);
                if (spec && spec.wireType !== constants_1.TLV_WIRE_CONTAINER) {
                    throw new constants_1.WireCodecError('PAYLOAD_TLV_WIRE_TYPE_MISMATCH', `标签 0x${entry.tag.toString(16)} 不得编码为复合容器`, byteOffset);
                }
                stack.push({ entries: entry.children, depth: level.depth + 1 });
            }
            else if ('opaque' in entry) {
                const wireType = entry.opaque.wireType;
                if ((0, constants_1.getKnownTlvTagSpec)(entry.tag)) {
                    throw new constants_1.WireCodecError('PAYLOAD_TLV_WIRE_TYPE_MISMATCH', '已注册标签禁止以不透明原文编码', byteOffset);
                }
                if (!isKnownCriticalWireType(wireType)) {
                    throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `未知 TLV 线格式类型 ${wireType}`, byteOffset);
                }
                if (entry.opaque.value.byteLength > 0xffff) {
                    throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '不透明 TLV 原文超出 u16 长度上限', byteOffset);
                }
            }
        }
    }
}
function writeEntryHeader(out, tag, critical, wireType, valueLength) {
    if (valueLength > 0xffff) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 值长度超出 u16 上限');
    }
    const header = Buffer.alloc(4);
    header.writeUInt8(tag, 0);
    header.writeUInt8((critical ? constants_1.TLV_CRITICAL_FLAG : 0) | (wireType & constants_1.TLV_WIRE_TYPE_MASK), 1);
    header.writeUInt16BE(valueLength, 2);
    out.push(header);
}
function encodeScalarValue(entry, out) {
    if ('opaque' in entry) {
        out.push(Buffer.from(entry.opaque.value));
        return entry.opaque.wireType;
    }
    if (entry.data.kind === 'utf8') {
        const bytes = Buffer.from(entry.data.value, 'utf8');
        out.push(bytes);
        return constants_1.TLV_WIRE_UTF8;
    }
    if (entry.data.kind === 'uint32') {
        const buf = Buffer.alloc(4);
        buf.writeUInt32BE(entry.data.value >>> 0, 0);
        out.push(buf);
        return constants_1.TLV_WIRE_UINT32;
    }
    out.push(Buffer.from(entry.data.value));
    return constants_1.TLV_WIRE_BYTES;
}
/** 迭代编码 TLV 区段；不依赖调用栈深度，因此可安全处理任意已通过预算校验的树。 */
function encodeTlvSection(entries, budget, byteOffset = 0) {
    if (entries.length === 0) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', '扩展 TLV 区段不得为空', byteOffset);
    }
    validateTlvEntries(entries, budget, byteOffset);
    const sizes = computeValueLengths(entries, budget, byteOffset);
    const out = [Buffer.from([entries.length])];
    const stack = [{ entries, index: 0 }];
    while (stack.length > 0) {
        const frame = stack[stack.length - 1];
        if (frame.index >= frame.entries.length) {
            stack.pop();
            continue;
        }
        const entry = frame.entries[frame.index];
        frame.index += 1;
        if ((0, constants_1.isCompositeTlvEntry)(entry)) {
            const critical = entryCriticalFlag(entry, byteOffset);
            const valueLength = sizes.get(entry);
            writeEntryHeader(out, entry.tag, critical, constants_1.TLV_WIRE_CONTAINER, valueLength);
            out.push(Buffer.from([entry.children.length]));
            // 逆序压栈无效：这里统一使用索引帧，自然保持原顺序。
            stack.push({ entries: entry.children, index: 0 });
            continue;
        }
        const scalar = entry;
        const critical = entryCriticalFlag(scalar, byteOffset);
        const wireType = 'opaque' in scalar ? scalar.opaque.wireType : undefined;
        const valueLength = sizes.get(scalar);
        const valueChunks = [];
        const actualWireType = encodeScalarValue(scalar, valueChunks);
        writeEntryHeader(out, scalar.tag, critical, wireType ?? actualWireType, valueLength);
        out.push(...valueChunks);
    }
    return Buffer.concat(out);
}
/** 仅保留 critical 语义节点的 TLV 区段，供受控 v1 兼容导出契约携带兑付限制凭证。 */
function filterCriticalEntries(entries) {
    const root = [];
    const stack = [{ source: entries, out: root, index: 0 }];
    while (stack.length > 0) {
        const frame = stack[stack.length - 1];
        if (frame.index >= frame.source.length) {
            stack.pop();
            continue;
        }
        const entry = frame.source[frame.index];
        frame.index += 1;
        if (!(0, constants_1.tlvEntryCriticality)(entry))
            continue;
        if (!(0, constants_1.isCompositeTlvEntry)(entry)) {
            frame.out.push(entry);
            continue;
        }
        const childOut = [];
        frame.out.push({ tag: entry.tag, critical: true, children: childOut });
        stack.push({ source: entry.children, out: childOut, index: 0 });
    }
    return root;
}
