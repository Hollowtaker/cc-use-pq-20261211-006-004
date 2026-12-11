import { gunzipSync, gzipSync } from "node:zlib";
import {
  AcceptedTorqueSupplement, BenchKinematicsLedger,
} from "../bench/kinematicsLedger.js";
import {
  CommissioningAuditReport, PassAuditVerdict, PassItemCheck, PassVerdictStatus,
} from "../bench/passAuditor.js";
import { encodeTelemetryFrame } from "../capsule/envelope.js";
import { RecordKind, sha256Hex } from "../types/contracts.js";

/**
 * 交接件（SBR-HANDOFF v1）：
 * - 自包含：新读端无需原工作库或原始卡带即可核对分项结果与补测归属；
 * - 交付使用 gzip 规范 JSON；缺测与补测关联资料共用去重后的原件出处表；
 * - 旧监视台 SBR1 只接收其定长格网能完整表达的核查范围，部分有效排料一律排除，
 *   但被排除趟次的缺测/补测关联资料会随旧台交付一并交接。
 */

export type EvidenceChannelCode = "D" | "I" | "T" | "S";

export interface HandoffProvenance {
  /** 原件卡带标识。 */
  readonly c: string;
  /** 原始帧起止字节偏移。 */
  readonly s: number; readonly e: number;
  /** 原始帧 SHA-256。 */
  readonly h: string;
}

export interface HandoffItemCheck {
  readonly item: PassItemCheck["item"]; readonly status: PassItemCheck["status"];
}

/** [排料序号, 扇区号, 通道码, 出处表索引] */
export type HandoffGapTuple = readonly [number, number, EvidenceChannelCode, number];
/** [补测提交号, 排料序号, 扇区号, 扭矩Nm, 出处表索引] */
export type HandoffSupplementTuple = readonly [string, number, number, number, number];

export interface HandoffPass {
  readonly rig: number; readonly pass: number; readonly stride: number;
  readonly status: PassVerdictStatus; readonly sweepCount: number; readonly massKg: number; readonly peakTorqueNm: number;
  readonly missing: readonly number[]; readonly checks: readonly HandoffItemCheck[];
  readonly gaps: readonly HandoffGapTuple[]; readonly supplements: readonly HandoffSupplementTuple[];
}

export interface HandoffTotals {
  readonly releasedMassKg: number; readonly pendingEvidenceMassKg: number;
  readonly gapCount: number; readonly supplementCount: number;
}

export interface HandoffPayload {
  readonly format: "SBR-HANDOFF"; readonly version: 1;
  readonly provenance: readonly HandoffProvenance[];
  readonly passes: readonly HandoffPass[];
  readonly totals: HandoffTotals;
  readonly bodySha256: string;
}

export interface HandoffArtifact {
  /** 规范 JSON 主体（未压缩），供直接检视。 */
  readonly json: Buffer;
  /** 交接交付物（gzip），新读端只需此字节串。 */
  readonly gzip: Buffer;
  readonly gzipSha256: string;
  readonly payload: HandoffPayload;
}

const CHANNEL_CODE: Readonly<Record<string, EvidenceChannelCode>> = {
  RAW_DISCHARGE: "D", INCLINATION: "I", DRIVE_TORQUE: "T", CREST_SETTLE: "S",
};
const CODE_CHANNEL: Readonly<Record<EvidenceChannelCode, string>> = {
  D: "RAW_DISCHARGE", I: "INCLINATION", T: "DRIVE_TORQUE", S: "CREST_SETTLE",
};

class ProvenanceTable {
  private readonly entries: HandoffProvenance[] = [];
  private readonly indexByKey = new Map<string, number>();
  public intern(cartridge: string, start: number, end: number, sha256: string): number {
    const key = `${cartridge}\u0000${start}\u0000${end}\u0000${sha256}`;
    const existing = this.indexByKey.get(key);
    if (existing !== undefined) return existing;
    const idx = this.entries.length;
    this.entries.push({ c: cartridge, s: start, e: end, h: sha256 });
    this.indexByKey.set(key, idx);
    return idx;
  }
  public snapshot(): readonly HandoffProvenance[] { return [...this.entries]; }
}

function buildPass(verdict: PassAuditVerdict, provenance: ProvenanceTable): HandoffPass {
  return {
    rig: verdict.rigId, pass: verdict.passId, stride: verdict.strideIndex,
    status: verdict.status, sweepCount: verdict.observedSweepCount,
    massKg: verdict.calibratedMassKg, peakTorqueNm: verdict.peakTorqueNm,
    missing: verdict.missingSequences,
    checks: verdict.itemChecks.map((c) => ({ item: c.item, status: c.status })),
    gaps: verdict.evidenceGaps.map((g) => [
      g.sweepSeq, g.sectorIndex, CHANNEL_CODE[g.channel] ?? "T",
      provenance.intern(g.sourceCartridgeId, g.sourceStartOffset, g.sourceEndOffset, g.sourceRawSha256),
    ] as HandoffGapTuple),
    supplements: verdict.supplements.map((s: AcceptedTorqueSupplement) => [
      s.submissionId, s.sweepSeq, s.sectorIndex, s.driveTorqueNm,
      provenance.intern(s.sourceCartridgeId, s.sourceStartOffset, s.sourceEndOffset, s.sourceRawSha256),
    ] as HandoffSupplementTuple),
  };
}

function computeBodyDigest(provenance: readonly HandoffProvenance[], passes: readonly HandoffPass[], totals: HandoffTotals): string {
  return sha256Hex(JSON.stringify({ format: "SBR-HANDOFF", version: 1, provenance, passes, totals }));
}

export function buildHandoffPayload(report: CommissioningAuditReport): HandoffPayload {
  const provenance = new ProvenanceTable();
  const passes = report.passes.map((p) => buildPass(p, provenance));
  let gapCount = 0, supplementCount = 0;
  for (const p of passes) { gapCount += p.gaps.length; supplementCount += p.supplements.length; }
  const totals: HandoffTotals = {
    releasedMassKg: report.certifiedReleasedMassKg, pendingEvidenceMassKg: report.pendingEvidenceMassKg,
    gapCount, supplementCount,
  };
  const provenanceEntries = provenance.snapshot();
  return {
    format: "SBR-HANDOFF", version: 1, provenance: provenanceEntries, passes, totals,
    bodySha256: computeBodyDigest(provenanceEntries, passes, totals),
  };
}

export function exportHandoffArtifact(report: CommissioningAuditReport): HandoffArtifact {
  const payload = buildHandoffPayload(report);
  const json = Buffer.from(JSON.stringify(payload));
  const gzip = gzipSync(json, { level: 9 });
  return { json, gzip, gzipSha256: sha256Hex(gzip), payload };
}

export interface HandoffVerificationResult {
  readonly valid: boolean;
  readonly passCount: number;
  readonly gapCount: number;
  readonly supplementCount: number;
  readonly supplementsAttachedToGaps: number;
  readonly failureReason?: string;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;

/**
 * 新读端离线核对：不依赖原工作库，仅凭交接字节串重算摘要，
 * 校验每个补测都锚定到本趟的扭矩缺项坐标、缺项计数与分项结论自洽。
 */
export function verifyHandoffArtifact(gzipBytes: Uint8Array): HandoffVerificationResult {
  let payload: HandoffPayload;
  try {
    payload = JSON.parse(gunzipSync(gzipBytes).toString("utf8")) as HandoffPayload;
  } catch (err) {
    return { valid: false, passCount: 0, gapCount: 0, supplementCount: 0, supplementsAttachedToGaps: 0, failureReason: `交接件无法解压/解析: ${String(err)}` };
  }
  if (payload.format !== "SBR-HANDOFF" || payload.version !== 1
    || !Array.isArray(payload.provenance) || !Array.isArray(payload.passes)) {
    return { valid: false, passCount: 0, gapCount: 0, supplementCount: 0, supplementsAttachedToGaps: 0, failureReason: "交接件结构版本非法" };
  }
  if (computeBodyDigest(payload.provenance, payload.passes, payload.totals) !== payload.bodySha256) {
    return { valid: false, passCount: payload.passes.length, gapCount: 0, supplementCount: 0, supplementsAttachedToGaps: 0, failureReason: "交接件主体摘要不匹配" };
  }
  const provenanceValid = (idx: number): boolean => {
    const p = payload.provenance[idx];
    return p !== undefined && typeof p.c === "string" && p.c.length > 0
      && Number.isInteger(p.s) && Number.isInteger(p.e) && p.s >= 0 && p.e > p.s && SHA256_HEX.test(p.h);
  };
  let gapCount = 0, supplementCount = 0, attached = 0;
  for (const p of payload.passes) {
    const torqueGaps = new Set<string>();
    for (const g of p.gaps) {
      gapCount += 1;
      if (!Array.isArray(g) || g.length !== 4 || CODE_CHANNEL[g[2] as EvidenceChannelCode] === undefined) {
        return { valid: false, passCount: payload.passes.length, gapCount, supplementCount, supplementsAttachedToGaps: attached, failureReason: `趟次 ${p.rig}/${p.pass} 含非法缺项坐标` };
      }
      if (!provenanceValid(g[3])) {
        return { valid: false, passCount: payload.passes.length, gapCount, supplementCount, supplementsAttachedToGaps: attached, failureReason: `趟次 ${p.rig}/${p.pass} 缺项出处非法` };
      }
      if (g[2] === "T") torqueGaps.add(`${g[0]}:${g[1]}`);
    }
    for (const s of p.supplements) {
      supplementCount += 1;
      if (!Array.isArray(s) || s.length !== 5 || typeof s[0] !== "string"
        || !Number.isInteger(s[1]) || !Number.isInteger(s[2]) || !Number.isInteger(s[3]) || !Number.isInteger(s[4])) {
        return { valid: false, passCount: payload.passes.length, gapCount, supplementCount, supplementsAttachedToGaps: attached, failureReason: `趟次 ${p.rig}/${p.pass} 含非法补测条目` };
      }
      if (!torqueGaps.has(`${s[1]}:${s[2]}`)) {
        return { valid: false, passCount: payload.passes.length, gapCount, supplementCount, supplementsAttachedToGaps: attached, failureReason: `补测 ${s[0]} 未锚定到本趟扭矩缺项` };
      }
      if (!provenanceValid(s[4])) {
        return { valid: false, passCount: payload.passes.length, gapCount, supplementCount, supplementsAttachedToGaps: attached, failureReason: `补测 ${s[0]} 出处非法` };
      }
      attached += 1;
    }
    const checks: readonly HandoffItemCheck[] = p.checks;
    const torqueCheck = checks.find((c: HandoffItemCheck) => c.item === "DRIVE_TORQUE");
    const supplements: readonly HandoffSupplementTuple[] = p.supplements;
    const unsolved = [...torqueGaps].filter((k) => !supplements.some((s: HandoffSupplementTuple) => `${s[1]}:${s[2]}` === k));
    if (torqueCheck?.status === "CONFIRMED" && unsolved.length > 0) {
      return { valid: false, passCount: payload.passes.length, gapCount, supplementCount, supplementsAttachedToGaps: attached, failureReason: "扭矩分项在缺项未补齐时被标记为已确认" };
    }
    // 放行要求所有缺项都有补测覆盖：历史缺测坐标仍保留可追溯，但不构成未覆盖缺口。
    const gaps: readonly HandoffGapTuple[] = p.gaps;
    const uncovered = gaps.filter((g: HandoffGapTuple) => g[2] !== "T"
      || !supplements.some((s: HandoffSupplementTuple) => `${s[1]}:${s[2]}` === `${g[0]}:${g[1]}`));
    if (p.status === "SEALED_RELEASED" && (uncovered.length > 0 || torqueCheck?.status !== "CONFIRMED")) {
      return { valid: false, passCount: payload.passes.length, gapCount, supplementCount, supplementsAttachedToGaps: attached, failureReason: `趟次 ${p.rig}/${p.pass} 在存在未覆盖缺项时被标记为放行` };
    }
  }
  if (payload.totals.gapCount !== gapCount || payload.totals.supplementCount !== supplementCount) {
    return { valid: false, passCount: payload.passes.length, gapCount, supplementCount, supplementsAttachedToGaps: attached, failureReason: "交接件缺项/补测总数不自洽" };
  }
  return { valid: true, passCount: payload.passes.length, gapCount, supplementCount, supplementsAttachedToGaps: attached };
}

/** 旧监视台 SBR1 交接：只输出其定长格网能完整表达、且无任何缺测的排料帧。 */
export interface Sbr1HandoffArchive {
  readonly bytes: Buffer;
  readonly byteLength: number;
  readonly frameCount: number;
  readonly excludedPasses: readonly { readonly rig: number; readonly pass: number; readonly reason: string }[];
}

export function buildSbr1HandoffArchive(ledger: BenchKinematicsLedger, report: CommissioningAuditReport): Sbr1HandoffArchive {
  const frames: Buffer[] = [];
  const excludedPasses: Array<{ rig: number; pass: number; reason: string }> = [];
  for (const verdict of report.passes) {
    const pass = ledger.getPassState(verdict.rigId, verdict.passId);
    if (pass === undefined) continue;
    const hasGap = verdict.evidenceGaps.length > 0;
    if (hasGap || verdict.status !== "SEALED_RELEASED") {
      excludedPasses.push({
        rig: verdict.rigId, pass: verdict.passId,
        reason: hasGap
          ? "SBR1 定长格网无法表达缺测通道；部分有效排料不得作为完整放行交付"
          : `趟次状态 ${verdict.status} 不属于旧台可完整表达范围`,
      });
      continue;
    }
    const sweeps = [...pass.sweeps.values()].sort((a, b) => a.recordSeq - b.recordSeq);
    try {
      // 旧台需要标定基准才能解释排料数值，随排料帧一并交付。
      for (const seq of [...pass.acceptedSeqs.keys()].sort((a, b) => a - b)) {
        const frame = pass.acceptedSeqs.get(seq);
        if (frame === undefined || frame.payload.kind !== RecordKind.CALIBRATION_ANCHOR) continue;
        frames.push(encodeTelemetryFrame({
          revision: 1, rigId: verdict.rigId, passId: verdict.passId, recordSeq: seq,
          payload: {
            kind: RecordKind.CALIBRATION_ANCHOR, anchorEpoch: frame.payload.anchorEpoch,
            scalePermille: frame.payload.scalePermille, zeroOffsetKg: frame.payload.zeroOffsetKg,
            maxSectorLoadKg: frame.payload.maxSectorLoadKg, maxCrestSettleUm: frame.payload.maxCrestSettleUm,
          },
        }));
      }
      for (const sweep of sweeps) {
        if (sweep.payload.cells.some((c) => (c.measuredChannels ?? 0xf) !== 0xf)) continue;
        frames.push(encodeTelemetryFrame({
          revision: 1, rigId: verdict.rigId, passId: verdict.passId, recordSeq: sweep.recordSeq,
          payload: {
            ...sweep.payload,
            cells: sweep.payload.cells.map((c) => ({
              sectorIndex: c.sectorIndex, rawDischargeKg: c.rawDischargeKg, inclinationMdeg: c.inclinationMdeg,
              driveTorqueNm: c.driveTorqueNm, crestSettleUm: c.crestSettleUm,
            })),
          },
        }));
      }
      const seal = pass.sealFrame;
      if (seal !== undefined) {
        frames.push(encodeTelemetryFrame({
          revision: 1, rigId: verdict.rigId, passId: verdict.passId, recordSeq: seal.recordSeq, payload: seal.payload,
        }));
      }
    } catch (err) {
      // SBR1 无法无损表达该趟（例如亚格网精度），整趟排除并交由新台交接件承载。
      excludedPasses.push({
        rig: verdict.rigId, pass: verdict.passId,
        reason: `SBR1 定长格网无法无损表达该趟: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }
  const bytes = Buffer.concat(frames);
  return { bytes, byteLength: bytes.length, frameCount: frames.length, excludedPasses };
}

/**
 * 旧台随附的缺测/补测关联资料：只给被排除趟次的坐标与补测归属，
 * 采用与新台相同的紧凑元组与去重出处表，保证跨交付合计预算可控。
 */
export interface OldStationAssociation {
  readonly format: "SBR1-ASSOC"; readonly version: 1;
  readonly provenance: readonly HandoffProvenance[];
  readonly excluded: readonly {
    readonly rig: number; readonly pass: number;
    readonly gaps: readonly HandoffGapTuple[]; readonly supplements: readonly HandoffSupplementTuple[];
  }[];
  readonly bodySha256: string;
}

export interface OldStationDelivery {
  readonly sbr1: Sbr1HandoffArchive;
  readonly associationJson: Buffer;
  readonly associationGzip: Buffer;
  readonly association: OldStationAssociation;
}

export function buildOldStationDelivery(ledger: BenchKinematicsLedger, report: CommissioningAuditReport): OldStationDelivery {
  const sbr1 = buildSbr1HandoffArchive(ledger, report);
  const provenance = new ProvenanceTable();
  const excludedIds = new Set(sbr1.excludedPasses.map((e) => `${e.rig}:${e.pass}`));
  const excluded = report.passes
    .filter((p) => excludedIds.has(`${p.rigId}:${p.passId}`))
    .map((p) => {
      const built = buildPass(p, provenance);
      return { rig: p.rigId, pass: p.passId, gaps: built.gaps, supplements: built.supplements };
    });
  const provenanceEntries = provenance.snapshot();
  const bodySha256 = sha256Hex(JSON.stringify({ format: "SBR1-ASSOC", version: 1, provenance: provenanceEntries, excluded }));
  const association: OldStationAssociation = { format: "SBR1-ASSOC", version: 1, provenance: provenanceEntries, excluded, bodySha256 };
  const associationJson = Buffer.from(JSON.stringify(association));
  return { sbr1, associationJson, associationGzip: gzipSync(associationJson, { level: 9 }), association };
}
