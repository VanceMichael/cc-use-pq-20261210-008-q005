import { canonicalLogicalDigest, sha256Hex } from '../protocol/checksum';
import {
  collectCriticalTlvNodes, DecodeBudget, isCompositeTlvEntry, resolveDecodeBudget, StubRecord,
  SVAR_FLAG_V1_COMPAT_CONTRACT, TlvEntry, WireCodecError, WireFrameEnvelope,
} from '../protocol/constants';
import { encodeArchive } from './frameCodec';
import { scanArchiveStream } from './resyncScanner';
import { decodeTlvSection, encodeTlvSection, filterCriticalEntries } from './tlvCodec';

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

export const V1_COMPAT_CONTRACT_VERSION = 1;

export interface V1CompatContractBinding {
  readonly frameIndex: number;
  readonly boothId: string;
  readonly recordSeq: number;
  readonly stubSerial: string;
  readonly sourceFrameVersion: 2;
  /** 源 v2 帧规范逻辑摘要，含全部 critical 层级结构与取值。 */
  readonly sourceLogicalDigest: string;
  readonly criticalNodeCount: number;
  /** critical 扩展子树的完整 TLV 区段（含深度结构），Base64 编码。 */
  readonly criticalExtensionSectionB64: string;
  /** critical 扩展区段的 SHA-256，用于逐帧强摘要绑定。 */
  readonly criticalExtensionSha256: string;
  /** 主帧（纯净 v1 帧）规范逻辑摘要，供台账侧与 v1 帧直接对齐。 */
  readonly projectedPrimaryDigest: string;
}

export interface V1CompatContractManifest {
  readonly contractVersion: typeof V1_COMPAT_CONTRACT_VERSION;
  readonly sourceArchiveSha256: string;
  readonly projectedArchiveSha256: string;
  readonly criticalFramesProjected: number;
  readonly ancillaryOnlyFramesProjected: number;
  readonly bindings: readonly V1CompatContractBinding[];
  readonly manifestSealSha256: string;
}

export interface V1CompatProjectionOptions {
  readonly allowCriticalContractExport?: boolean;
  readonly venueEpoch?: number;
  readonly createdAtSec?: number;
  readonly budget?: Partial<DecodeBudget>;
}

export interface V1CompatProjectionResult {
  readonly projectedBuffer: Buffer;
  readonly contract: V1CompatContractManifest | null;
  readonly strictMode: boolean;
  readonly primaryFrameCount: number;
  readonly criticalFramesProjected: number;
  readonly ancillaryOnlyFramesProjected: number;
  readonly criticalRestrictionsPreserved: boolean;
  readonly diagnostics: readonly string[];
}

export interface V1RehydrationResult {
  readonly rehydratedBuffer: Buffer;
  readonly rehydratedScan: ReturnType<typeof scanArchiveStream>;
  readonly verifiedBindings: number;
  readonly criticalNodesRestored: number;
}

/** 仅保留 critical 语义的扩展子树；未知 ancillary 与纯追踪标签均被显式剥离。 */
export function extractCriticalExtensionTree(extensions: readonly TlvEntry[] | undefined): TlvEntry[] {
  if (!extensions) return [];
  return filterCriticalEntries(extensions);
}

export function countAncillaryExtensionNodes(extensions: readonly TlvEntry[] | undefined): number {
  return countAllNodes(extensions) - collectCriticalTlvNodes(extensions);
}

function countAllNodes(extensions: readonly TlvEntry[] | undefined): number {
  if (!extensions) return 0;
  let count = 0;
  const stack: TlvEntry[][] = [extensions as TlvEntry[]];
  while (stack.length > 0) {
    for (const entry of stack.pop()!) {
      count += 1;
      if (isCompositeTlvEntry(entry)) stack.push(entry.children as TlvEntry[]);
    }
  }
  return count;
}

function withoutExtensions(record: StubRecord): StubRecord {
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

function bindingFingerprint(bindings: readonly V1CompatContractBinding[]): string {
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
  return sha256Hex(Buffer.from(canonical, 'utf8'));
}

function manifestSeal(core: Omit<V1CompatContractManifest, 'manifestSealSha256'>): string {
  return sha256Hex(Buffer.from([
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
export function projectV2ArchiveToV1(input: Uint8Array, options?: V1CompatProjectionOptions): V1CompatProjectionResult {
  const budget = resolveDecodeBudget(options?.budget);
  const strictMode = !(options?.allowCriticalContractExport ?? false);
  const sourceScan = scanArchiveStream(input, { resyncOnCorruption: false, budget });
  if (!sourceScan.isClean) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '待降级导出的 v2 归档必须完整通过干净重扫，禁止携带损坏区间导出');
  }
  if (sourceScan.frames.some((frame) => frame.frameVersion !== 2)) {
    throw new WireCodecError('FRAME_INVALID_FLAGS', 'v2 → v1 兼容投影的输入必须是纯 v2 帧流');
  }

  const primaryRecords: StubRecord[] = [];
  const bindings: V1CompatContractBinding[] = [];
  const diagnostics: string[] = [];
  let criticalFramesProjected = 0;
  let ancillaryOnlyFramesProjected = 0;

  for (const frame of sourceScan.frames) {
    const criticalNodes = collectCriticalTlvNodes(frame.record.extensions);
    if (criticalNodes === 0) {
      primaryRecords.push(withoutExtensions(frame.record));
      ancillaryOnlyFramesProjected += 1;
      continue;
    }

    if (strictMode) {
      throw new WireCodecError(
        'V1_EXPORT_CRITICAL_EXT_PRESENT',
        `帧 #${frame.frameIndex} (${frame.record.boothId}#${frame.record.recordSeq}) 携带 ${criticalNodes} 个 critical 扩展，`
        + '严格模式禁止有损静默剥离；请显式开启受控兼容导出',
        frame.startOffset,
      );
    }

    criticalFramesProjected += 1;
    const pristinePrimary = withoutExtensions(frame.record);
    const criticalTree = extractCriticalExtensionTree(frame.record.extensions);
    const criticalSection = encodeTlvSection(criticalTree, budget);
    bindings.push({
      frameIndex: frame.frameIndex,
      boothId: frame.record.boothId,
      recordSeq: frame.record.recordSeq,
      stubSerial: frame.record.stubSerial,
      sourceFrameVersion: 2,
      sourceLogicalDigest: frame.logicalDigest,
      criticalNodeCount: criticalNodes,
      criticalExtensionSectionB64: criticalSection.toString('base64'),
      criticalExtensionSha256: sha256Hex(criticalSection),
      projectedPrimaryDigest: canonicalLogicalDigest(pristinePrimary),
    });
    primaryRecords.push(pristinePrimary);
    diagnostics.push(
      `帧 #${frame.frameIndex} (${frame.record.boothId}#${frame.record.recordSeq}) 的 ${criticalNodes} 个 critical 节点`
      + '已绑定到受控兼容契约，兑付限制不丢失',
    );
  }

  const projectedBuffer = encodeArchive(primaryRecords, {
    containerVersion: 1,
    frameVersion: 1,
    compress: false,
    flags: bindings.length > 0 ? SVAR_FLAG_V1_COMPAT_CONTRACT : 0,
    venueEpoch: options?.venueEpoch ?? sourceScan.containerHeader?.venueEpoch ?? 1,
    createdAtSec: options?.createdAtSec ?? sourceScan.containerHeader?.createdAtSec ?? 1_765_360_000,
    budget,
  });

  const contractCore: Omit<V1CompatContractManifest, 'manifestSealSha256'> = {
    contractVersion: V1_COMPAT_CONTRACT_VERSION,
    sourceArchiveSha256: sourceScan.archiveSha256,
    projectedArchiveSha256: sha256Hex(projectedBuffer),
    criticalFramesProjected,
    ancillaryOnlyFramesProjected,
    bindings,
  };
  const contract: V1CompatContractManifest | null = bindings.length > 0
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

function parseContractManifest(raw: string | V1CompatContractManifest): V1CompatContractManifest {
  const manifest = typeof raw === 'string' ? JSON.parse(raw) as V1CompatContractManifest : raw;
  if (manifest.contractVersion !== V1_COMPAT_CONTRACT_VERSION) {
    throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `未知兼容契约版本 ${String(manifest.contractVersion)}`);
  }
  const core: Omit<V1CompatContractManifest, 'manifestSealSha256'> = {
    contractVersion: manifest.contractVersion,
    sourceArchiveSha256: manifest.sourceArchiveSha256,
    projectedArchiveSha256: manifest.projectedArchiveSha256,
    criticalFramesProjected: manifest.criticalFramesProjected,
    ancillaryOnlyFramesProjected: manifest.ancillaryOnlyFramesProjected,
    bindings: manifest.bindings,
  };
  if (manifestSeal(core) !== manifest.manifestSealSha256) {
    throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', '兼容契约清单封印校验失败，契约可能被篡改');
  }
  return manifest;
}

/**
 * 将投影后的 v1 归档与受控兼容契约回升为 v2 归档。
 * 每一帧都必须与契约绑定逐位对齐：主帧摘要、序号、票根号与 critical 原文摘要全部核验。
 */
export function rehydrateV1CompatArchive(
  v1Archive: Uint8Array,
  rawContract: string | V1CompatContractManifest,
  options?: { readonly budget?: Partial<DecodeBudget>; readonly compress?: boolean },
): V1RehydrationResult {
  const budget = resolveDecodeBudget(options?.budget);
  const contract = parseContractManifest(rawContract);
  if (sha256Hex(v1Archive) !== contract.projectedArchiveSha256) {
    throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', 'v1 归档整体摘要与兼容契约签发时不一致');
  }
  const projectionScan = scanArchiveStream(v1Archive, { resyncOnCorruption: false, budget });
  if (!projectionScan.isClean) {
    throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', '待回升的 v1 归档未通过干净重扫');
  }
  if (projectionScan.frames.length !== contract.criticalFramesProjected + contract.ancillaryOnlyFramesProjected) {
    throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', 'v1 归档帧数量与契约声明的投影帧数不一致');
  }
  for (const binding of contract.bindings) {
    if (!Number.isInteger(binding.frameIndex) || binding.frameIndex < 0 || binding.frameIndex >= projectionScan.frames.length) {
      throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `契约绑定引用了不存在的帧索引 ${binding.frameIndex}`);
    }
  }
  return finalizeRehydration(projectionScan, contract, budget, options?.compress ?? true);
}

function finalizeRehydration(
  projectionScan: ReturnType<typeof scanArchiveStream>,
  contract: V1CompatContractManifest,
  budget: DecodeBudget,
  compress: boolean,
): V1RehydrationResult {
  const bindingByFrame = new Map<number, V1CompatContractBinding>();
  for (const binding of contract.bindings) bindingByFrame.set(binding.frameIndex, binding);

  let verifiedBindings = 0;
  let criticalNodesRestored = 0;
  const rehydratedRecords: StubRecord[] = [];

  for (let index = 0; index < projectionScan.frames.length; index += 1) {
    const frame: WireFrameEnvelope = projectionScan.frames[index]!;
    if (frame.frameVersion !== 1) {
      throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `第 ${index} 帧不是 v1 帧，拒绝混版回升`);
    }
    const binding = bindingByFrame.get(index);
    if (!binding) {
      rehydratedRecords.push(frame.record);
      continue;
    }
    if (
      binding.boothId !== frame.record.boothId
      || binding.recordSeq !== frame.record.recordSeq
      || binding.stubSerial !== frame.record.stubSerial
      || binding.projectedPrimaryDigest !== frame.logicalDigest
    ) {
      throw new WireCodecError(
        'V1_EXPORT_CONTRACT_MISMATCH',
        `第 ${index} 帧与契约绑定的序号/票根/摘要不匹配`,
        frame.startOffset,
      );
    }
    const criticalSection = Buffer.from(binding.criticalExtensionSectionB64, 'base64');
    if (sha256Hex(criticalSection) !== binding.criticalExtensionSha256) {
      throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `第 ${index} 帧 critical 原文摘要与契约不符`, frame.startOffset);
    }
    const decoded = decodeTlvSection(criticalSection, 0, criticalSection.byteLength, frame.startOffset, budget);
    if (decoded.nextCursor !== criticalSection.byteLength) {
      throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `第 ${index} 帧 critical 区段存在残留字节`, frame.startOffset);
    }
    const restored: StubRecord = {
      ...frame.record,
      ...(decoded.entries.length > 0 ? { extensions: decoded.entries } : {}),
    };
    if (canonicalLogicalDigest(restored) !== binding.sourceLogicalDigest) {
      throw new WireCodecError(
        'V1_EXPORT_CONTRACT_MISMATCH',
        `第 ${index} 帧回升后逻辑摘要与源 v2 帧不一致，兑付限制可能被篡改`,
        frame.startOffset,
      );
    }
    verifiedBindings += 1;
    criticalNodesRestored += collectCriticalTlvNodes(decoded.entries);
    rehydratedRecords.push(restored);
  }

  if (verifiedBindings !== contract.criticalFramesProjected) {
    throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', `核验通过的绑定数 ${verifiedBindings} 与契约声明 ${contract.criticalFramesProjected} 不符`);
  }

  const rehydratedBuffer = encodeArchive(rehydratedRecords, {
    containerVersion: 2,
    frameVersion: 2,
    compress,
    budget,
  });
  const rehydratedScan = scanArchiveStream(rehydratedBuffer, { resyncOnCorruption: false, budget });
  if (!rehydratedScan.isClean) {
    throw new WireCodecError('V1_EXPORT_CONTRACT_MISMATCH', '回升产物自检失败：输出 v2 归档未通过干净重扫');
  }
  return { rehydratedBuffer, rehydratedScan, verifiedBindings, criticalNodesRestored };
}
