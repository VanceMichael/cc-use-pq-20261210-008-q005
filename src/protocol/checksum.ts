import { createHash } from 'node:crypto';
import {
  isCompositeTlvEntry, StubRecord, TlvEntry, tlvEntryCriticality,
} from './constants';

const CRC16_TABLE = buildCrc16CcittTable();
const CRC32C_TABLE = buildCrc32cTable();

function buildCrc16CcittTable(): Uint16Array {
  const table = new Uint16Array(256);
  for (let i = 0; i < 256; i += 1) {
    let crc = (i << 8) & 0xffff;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc & 0x8000) !== 0 ? (((crc << 1) ^ 0x1021) & 0xffff) : ((crc << 1) & 0xffff);
    }
    table[i] = crc;
  }
  return table;
}

function buildCrc32cTable(): Uint32Array {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let crc = i;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc & 1) !== 0 ? ((crc >>> 1) ^ 0x82f63b78) : (crc >>> 1);
    }
    table[i] = crc >>> 0;
  }
  return table;
}

export function normalizeSliceBounds(length: number, start = 0, end = length): { readonly start: number; readonly end: number } {
  const clampedStart = Math.max(0, Math.min(length, Math.trunc(start)));
  const clampedEnd = Math.max(clampedStart, Math.min(length, Math.trunc(end)));
  return { start: clampedStart, end: clampedEnd };
}

export class Crc16Accumulator {
  private state = 0xffff;

  public update(source: Uint8Array, start = 0, end = source.byteLength): this {
    const bounds = normalizeSliceBounds(source.byteLength, start, end);
    let crc = this.state;
    for (let idx = bounds.start; idx < bounds.end; idx += 1) {
      crc = (((crc << 8) & 0xffff) ^ CRC16_TABLE[((crc >>> 8) ^ source[idx]!) & 0xff]!) & 0xffff;
    }
    this.state = crc;
    return this;
  }

  public digest(): number {
    return this.state & 0xffff;
  }

  public reset(): void {
    this.state = 0xffff;
  }
}

export class Crc32cAccumulator {
  private state = 0xffffffff;

  public update(source: Uint8Array, start = 0, end = source.byteLength): this {
    const bounds = normalizeSliceBounds(source.byteLength, start, end);
    let crc = this.state >>> 0;
    for (let idx = bounds.start; idx < bounds.end; idx += 1) {
      crc = (crc >>> 8) ^ CRC32C_TABLE[(crc ^ source[idx]!) & 0xff]!;
    }
    this.state = crc >>> 0;
    return this;
  }

  public digest(): number {
    return (this.state ^ 0xffffffff) >>> 0;
  }

  public reset(): void {
    this.state = 0xffffffff;
  }
}

export function crc16Ccitt(source: Uint8Array, start = 0, end = source.byteLength): number {
  return new Crc16Accumulator().update(source, start, end).digest();
}

export function crc32c(source: Uint8Array, start = 0, end = source.byteLength): number {
  return new Crc32cAccumulator().update(source, start, end).digest();
}

export function sha256Hex(source: Uint8Array, start = 0, end = source.byteLength): string {
  const bounds = normalizeSliceBounds(source.byteLength, start, end);
  return createHash('sha256').update(source.subarray(bounds.start, bounds.end)).digest('hex');
}

/**
 * 规范化语义扩展序列化。
 *
 * - 传输溯源标签（0x10..0x1f）与非关键 ancillary 扩展不参与摘要，
 *   因此仅在追踪标签上增减的帧仍被判为跨版本等价重复。
 * - 其余（含全部 critical）扩展按标签升序展开，容器层级以显式括号保留，
 *   层级结构与取值共同决定摘要；未知 ancillary 原文同样按原始字节纳入。
 */
function serializeSemanticExtensions(extensions: readonly TlvEntry[] | undefined): string {
  if (!extensions || extensions.length === 0) return '';
  const out: string[] = [];
  const stack: Array<{ readonly entries: readonly TlvEntry[]; index: number }> = [{ entries: extensions, index: 0 }];
  while (stack.length > 0) {
    const frame = stack[stack.length - 1]!;
    if (frame.index >= frame.entries.length) {
      stack.pop();
      if (stack.length > 0) out.push(')');
      continue;
    }
    const entry = frame.entries[frame.index]!;
    frame.index += 1;
    const semantic = tlvEntryCriticality(entry);
    if (!semantic) continue;

    if (isCompositeTlvEntry(entry)) {
      out.push(`${entry.tag}{`);
      stack.push({ entries: entry.children as TlvEntry[], index: 0 });
      continue;
    }
    if ('opaque' in entry) {
      out.push(`${entry.tag}:o:${entry.opaque.wireType}:${Buffer.from(entry.opaque.value).toString('hex')}`);
      continue;
    }
    if (entry.data.kind === 'utf8') out.push(`${entry.tag}:u:${Buffer.from(entry.data.value, 'utf8').toString('hex')}`);
    else if (entry.data.kind === 'uint32') out.push(`${entry.tag}:n:${entry.data.value >>> 0}`);
    else out.push(`${entry.tag}:b:${Buffer.from(entry.data.value).toString('hex')}`);
  }
  return out.join('|');
}

export function canonicalLogicalRepresentation(record: StubRecord): string {
  const fields: readonly [string, string][] = [
    ['boothId', record.boothId],
    ['recordSeq', String(record.recordSeq >>> 0)],
    ['operation', record.operation],
    ['stubSerial', record.stubSerial],
    ['eventTimestampSec', String(record.eventTimestampSec >>> 0)],
    ['seatZone', record.seatZone ?? ''],
    ['perkCode', record.perkCode ?? ''],
    ['discountCents', record.discountCents !== undefined ? String(record.discountCents) : ''],
    ['noteText', record.noteText ?? ''],
    ['sealedCount', record.sealedCount !== undefined ? String(record.sealedCount) : ''],
    ['semanticExt', serializeSemanticExtensions(record.extensions)],
  ];
  return fields.map(([key, val]) => `${key}=${Buffer.from(val, 'utf8').toString('hex')}`).join('&');
}

export function canonicalLogicalDigest(record: StubRecord): string {
  return createHash('sha256').update(canonicalLogicalRepresentation(record), 'utf8').digest('hex');
}

export function hexSlicePreview(source: Uint8Array, start = 0, end = source.byteLength, maxPreviewBytes = 24): string {
  const bounds = normalizeSliceBounds(source.byteLength, start, end);
  if (bounds.end === bounds.start) return '';
  const previewEnd = Math.min(bounds.end, bounds.start + Math.max(1, maxPreviewBytes));
  const hex = Buffer.from(source.subarray(bounds.start, previewEnd)).toString('hex');
  return previewEnd < bounds.end ? `${hex}...(+${bounds.end - previewEnd}B)` : hex;
}
