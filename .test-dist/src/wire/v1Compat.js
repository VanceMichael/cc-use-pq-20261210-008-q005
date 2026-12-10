"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.V1_COMPAT_CONTRACT_VERSION = void 0;
exports.extractCriticalExtensionTree = extractCriticalExtensionTree;
exports.countAncillaryExtensionNodes = countAncillaryExtensionNodes;
exports.projectV2ArchiveToV1 = projectV2ArchiveToV1;
exports.rehydrateV1CompatArchive = rehydrateV1CompatArchive;
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
const frameCodec_1 = require("./frameCodec");
const resyncScanner_1 = require("./resyncScanner");
const tlvCodec_1 = require("./tlvCodec");
/**
 * v2 → v1 受控兼容投影。
 *
 * 默认严格模式下，任何携带 critical 兑付限制的 v2 帧都会被阻断，禁止“抹掉扩展即变成无限制票根”。
 * 显式开启受控兼容导出后，输出一份纯净 v1 归档加一份逐帧强摘要绑定的契约清单：
 *   - v1 归档主帧只承载 v1 可表达的基础字段，绝不含任何 TLV；
 *   - 契约清单为每个受限帧保存 boothId/recordSeq/stubSerial、源帧规范逻辑摘要、
 *     critical 节点数、critical 扩展原始字节（Base64）以及整份契约的重放摘要；
 *   - 契约文件自校验通过后才允许与 v1 归档共同分发。
 * 将 v1 归档 + 契约清单一起回升到 v2 时，critical 子树被原样恢复且逐帧摘要必须逐位一致。
 */
exports.V1_COMPAT_CONTRACT_VERSION = 1;
/** 仅保留 critical 语义的扩展子树；未知 ancillary 与纯追踪标签均被显式剥离。 */
function extractCriticalExtensionTree(extensions) {
    if (!extensions)
        return [];
    return (0, tlvCodec_1.filterCriticalEntries)(extensions);
}
function countAncillaryExtensionNodes(extensions) {
    return countAllNodes(extensions) - (0, constants_1.collectCriticalTlvNodes)(extensions);
}
function countAllNodes(extensions) {
    if (!extensions)
        return 0;
    let count = 0;
    const stack = [extensions];
    while (stack.length > 0) {
        for (const entry of stack.pop()) {
            count += 1;
            if ((0, constants_1.isCompositeTlvEntry)(entry))
                stack.push(entry.children);
        }
    }
    return count;
}
function withoutExtensions(record) {
    return {
        boothId: record.boothId,
        recordSeq: record.recordSeq,
        operation: record.operation,
        stubSerial: record.stubSerial,
        eventTimestampSec: record.eventTimestampSec,
        ...(record.seatZone !== undefined ? { seatZone: record.seatZone } : {}),
        ...(record.perkCode !== undefined ? { perkCode: record.perkCode } : {}),
        ...(record.discountCents !== undefined ? { discountCents: record.discountCents } : {}),
        ...(record.noteText !== undefined ? { noteText: record.noteText } : {}),
        ...(record.sealedCount !== undefined ? { sealedCount: record.sealedCount } : {}),
    };
}
function bindingFingerprint(bindings) {
    const canonical = bindings.map((binding) => [
        binding.frameIndex,
        binding.boothId,
        binding.recordSeq,
        binding.stubSerial,
        binding.sourceLogicalDigest,
        binding.criticalNodeCount,
        binding.criticalExtensionSha256,
        binding.projectedPrimaryDigest,
    ].join('\u0001')).join('\u0002');
    return (0, checksum_1.sha256Hex)(Buffer.from(canonical, 'utf8'));
}
function manifestSeal(core) {
    return (0, checksum_1.sha256Hex)(Buffer.from([
        String(core.contractVersion),
        core.sourceArchiveSha256,
        core.projectedArchiveSha256,
        String(core.criticalFramesProjected),
        String(core.ancillaryOnlyFramesProjected),
        bindingFingerprint(core.bindings),
    ].join('\u0003'), 'utf8'));
}
/**
 * 将 v2 归档投影为 v1 兼容归档。
 *
 * 严格模式（默认）遇到 critical 帧立即以 V1_EXPORT_CRITICAL_EXT_PRESENT 阻断；
 * 仅含 ancillary 的帧正常投影为逻辑等价的纯净 v1 帧。
 */
function projectV2ArchiveToV1(input, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    const strictMode = !(options?.allowCriticalContractExport ?? false);
    const sourceScan = (0, resyncScanner_1.scanArchiveStream)(input, { resyncOnCorruption: false, budget });
    if (!sourceScan.isClean) {
        throw new constants_1.WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '待降级导出的 v2 归档必须完整通过干净重扫，禁止携带损坏区间导出');
    }
    if (sourceScan.frames.some((frame) => frame.frameVersion !== 2)) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', 'v2 → v1 兼容投影的输入必须是纯 v2 帧流');
    }
    const primaryRecords = [];
    const bindings = [];
    const diagnostics = [];
    let criticalFramesProjected = 0;
    let ancillaryOnlyFramesProjected = 0;
    for (const frame of sourceScan.frames) {
        const criticalNodes = (0, constants_1.collectCriticalTlvNodes)(frame.record.extensions);
        if (criticalNodes === 0) {
            primaryRecords.push(withoutExtensions(frame.record));
            ancillaryOnlyFramesProjected += 1;
            continue;
        }
        if (strictMode) {
            throw new constants_1.WireCodecError('V1_EXPORT_CRITICAL_EXT_PRESENT', `帧 #${frame.frameIndex} (${frame.record.boothId}#${frame.record.recordSeq}) 携带 ${criticalNodes} 个 critical 扩展，`
                + '严格模式禁止有损静默剥离；请显式开启受控兼容导出', frame.startOffset);
        }
        criticalFramesProjected += 1;
        const pristinePrimary = withoutExtensions(frame.record);
        const criticalTree = extractCriticalExtensionTree(frame.record.extensions);
        const criticalSection = (0, tlvCodec_1.encodeTlvSection)(criticalTree, budget);
        bindings.push({
            frameIndex: frame.frameIndex,
            boothId: frame.record.boothId,
            recordSeq: frame.record.recordSeq,
            stubSerial: frame.record.stubSerial,
            sourceFrameVersion: 2,
            sourceLogicalDigest: frame.logicalDigest,
            criticalNodeCount: criticalNodes,
            criticalExtensionSectionB64: criticalSection.toString('base64'),
            criticalExtensionSha256: (0, checksum_1.sha256Hex)(criticalSection),
            projectedPrimaryDigest: (0, checksum_1.canonicalLogicalDigest)(pristinePrimary),
        });
        primaryRecords.push(pristinePrimary);
        diagnostics.push(`帧 #${frame.frameIndex} (${frame.record.boothId}#${frame.record.recordSeq}) 的 ${criticalNodes} 个 critical 节点`
            + '已绑定到受控兼容契约，兑付限制不丢失');
    }
    const projectedBuffer = (0, frameCodec_1.encodeArchive)(primaryRecords, {
        containerVersion: 1,
        frameVersion: 1,
        compress: false,
        flags: bindings.length > 0 ? constants_1.SVAR_FLAG_V1_COMPAT_CONTRACT : 0,
        venueEpoch: options?.venueEpoch ?? sourceScan.containerHeader?.venueEpoch ?? 1,
        createdAtSec: options?.createdAtSec ?? sourceScan.containerHeader?.createdAtSec ?? 1_765_360_000,
        budget,
    });
    const contractCore = {
        contractVersion: exports.V1_COMPAT_CONTRACT_VERSION,
        sourceArchiveSha256: sourceScan.archiveSha256,
        projectedArchiveSha256: (0, checksum_1.sha256Hex)(projectedBuffer),
        criticalFramesProjected,
        ancillaryOnlyFramesProjected,
        bindings,
    };
    const contract = bindings.length > 0
        ? { ...contractCore, manifestSealSha256: manifestSeal(contractCore) }
        : null;
    return {
        projectedBuffer,
        contract,
        strictMode,
        primaryFrameCount: primaryRecords.length,
        criticalFramesProjected,
        ancillaryOnlyFramesProjected,
        criticalRestrictionsPreserved: criticalFramesProjected === bindings.length,
        diagnostics,
    };
}
function parseContractManifest(raw) {
    const manifest = typeof raw === 'string' ? JSON.parse(raw) : raw;
    if (manifest.contractVersion !== exports.V1_COMPAT_CONTRACT_VERSION) {
        throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `未知兼容契约版本 ${String(manifest.contractVersion)}`);
    }
    const core = {
        contractVersion: manifest.contractVersion,
        sourceArchiveSha256: manifest.sourceArchiveSha256,
        projectedArchiveSha256: manifest.projectedArchiveSha256,
        criticalFramesProjected: manifest.criticalFramesProjected,
        ancillaryOnlyFramesProjected: manifest.ancillaryOnlyFramesProjected,
        bindings: manifest.bindings,
    };
    if (manifestSeal(core) !== manifest.manifestSealSha256) {
        throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', '兼容契约清单封印校验失败，契约可能被篡改');
    }
    return manifest;
}
/**
 * 将投影后的 v1 归档与受控兼容契约回升为 v2 归档。
 * 每一帧都必须与契约绑定逐位对齐：主帧摘要、序号、票根号与 critical 原文摘要全部核验。
 */
function rehydrateV1CompatArchive(v1Archive, rawContract, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    const contract = parseContractManifest(rawContract);
    if ((0, checksum_1.sha256Hex)(v1Archive) !== contract.projectedArchiveSha256) {
        throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', 'v1 归档整体摘要与兼容契约签发时不一致');
    }
    const projectionScan = (0, resyncScanner_1.scanArchiveStream)(v1Archive, { resyncOnCorruption: false, budget });
    if (!projectionScan.isClean) {
        throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', '待回升的 v1 归档未通过干净重扫');
    }
    if (projectionScan.frames.length !== contract.criticalFramesProjected + contract.ancillaryOnlyFramesProjected) {
        throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', 'v1 归档帧数量与契约声明的投影帧数不一致');
    }
    for (const binding of contract.bindings) {
        if (!Number.isInteger(binding.frameIndex) || binding.frameIndex < 0 || binding.frameIndex >= projectionScan.frames.length) {
            throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `契约绑定引用了不存在的帧索引 ${binding.frameIndex}`);
        }
    }
    return finalizeRehydration(projectionScan, contract, budget, options?.compress ?? true);
}
function finalizeRehydration(projectionScan, contract, budget, compress) {
    const bindingByFrame = new Map();
    for (const binding of contract.bindings)
        bindingByFrame.set(binding.frameIndex, binding);
    let verifiedBindings = 0;
    let criticalNodesRestored = 0;
    const rehydratedRecords = [];
    for (let index = 0; index < projectionScan.frames.length; index += 1) {
        const frame = projectionScan.frames[index];
        if (frame.frameVersion !== 1) {
            throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `第 ${index} 帧不是 v1 帧，拒绝混版回升`);
        }
        const binding = bindingByFrame.get(index);
        if (!binding) {
            rehydratedRecords.push(frame.record);
            continue;
        }
        if (binding.boothId !== frame.record.boothId
            || binding.recordSeq !== frame.record.recordSeq
            || binding.stubSerial !== frame.record.stubSerial
            || binding.projectedPrimaryDigest !== frame.logicalDigest) {
            throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `第 ${index} 帧与契约绑定的序号/票根/摘要不匹配`, frame.startOffset);
        }
        const criticalSection = Buffer.from(binding.criticalExtensionSectionB64, 'base64');
        if ((0, checksum_1.sha256Hex)(criticalSection) !== binding.criticalExtensionSha256) {
            throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `第 ${index} 帧 critical 原文摘要与契约不符`, frame.startOffset);
        }
        const decoded = (0, tlvCodec_1.decodeTlvSection)(criticalSection, 0, criticalSection.byteLength, frame.startOffset, budget);
        if (decoded.nextCursor !== criticalSection.byteLength) {
            throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `第 ${index} 帧 critical 区段存在残留字节`, frame.startOffset);
        }
        const restored = {
            ...frame.record,
            ...(decoded.entries.length > 0 ? { extensions: decoded.entries } : {}),
        };
        if ((0, checksum_1.canonicalLogicalDigest)(restored) !== binding.sourceLogicalDigest) {
            throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `第 ${index} 帧回升后逻辑摘要与源 v2 帧不一致，兑付限制可能被篡改`, frame.startOffset);
        }
        verifiedBindings += 1;
        criticalNodesRestored += (0, constants_1.collectCriticalTlvNodes)(decoded.entries);
        rehydratedRecords.push(restored);
    }
    if (verifiedBindings !== contract.criticalFramesProjected) {
        throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `核验通过的绑定数 ${verifiedBindings} 与契约声明 ${contract.criticalFramesProjected} 不符`);
    }
    const rehydratedBuffer = (0, frameCodec_1.encodeArchive)(rehydratedRecords, {
        containerVersion: 2,
        frameVersion: 2,
        compress,
        budget,
    });
    const rehydratedScan = (0, resyncScanner_1.scanArchiveStream)(rehydratedBuffer, { resyncOnCorruption: false, budget });
    if (!rehydratedScan.isClean) {
        throw new constants_1.WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', '回升产物自检失败：输出 v2 归档未通过干净重扫');
    }
    return { rehydratedBuffer, rehydratedScan, verifiedBindings, criticalNodesRestored };
}
