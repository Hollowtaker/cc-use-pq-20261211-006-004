import { StreamScanResult } from "../capsule/streamScanner.js";
import {
  CalibrationAnchorPayload, CorruptSpan, DecodedTelemetryFrame, EVIDENCE_CHANNELS,
  EvidenceChannelName, PassSealDigestPayload, ProtocolRevision, RecordKind,
  SlewSectorSweepPayload, TrimCorrectionPayload, cellMeasuredMask,
} from "../types/contracts.js";

export type FrameDisposition = "PRIMARY_ACCEPTED" | "EXACT_BYTE_REPLAY" | "CROSS_REVISION_EQUIVALENT" | "SEQUENCE_PAYLOAD_CONFLICT";
export type PassAnomalyCode =
  | "UNCALIBRATED_SWEEP" | "TRIM_ON_SEALED_PASS" | "DUPLICATE_DISTINCT_SEAL"
  | "RETROGRADE_STRIDE_INDEX" | "SWEEP_AFTER_PASS_SEAL";

/**
 * 缺测通道的证据坐标：能直接回到机组、趟次、排料序号、扇区以及承载该帧的原件字节区间。
 * 数值零值只有在 measuredChannels 相应位上存在时才代表真实测量。
 */
export interface EvidenceGapDescriptor {
  readonly rigId: number; readonly passId: number; readonly sweepSeq: number;
  readonly sectorIndex: number; readonly channel: EvidenceChannelName;
  readonly sourceCartridgeId: string; readonly sourceStartOffset: number;
  readonly sourceEndOffset: number; readonly sourceRawSha256: string;
}

export interface TorqueSupplementMeasurement {
  readonly rigId: number; readonly passId: number; readonly sweepSeq: number; readonly sectorIndex: number;
  readonly driveTorqueNm: number;
  readonly sourceCartridgeId: string; readonly sourceStartOffset: number;
  readonly sourceEndOffset: number; readonly sourceRawSha256: string;
}

export interface AcceptedTorqueSupplement extends TorqueSupplementMeasurement {
  readonly submissionId: string;
  readonly acceptedOrder: number;
}

export type SupplementRejectionCode =
  | "DUPLICATE_SUBMISSION" | "EMPTY_SUBMISSION" | "MISSING_TARGET_PASS" | "MISSING_TARGET_SWEEP"
  | "MISSING_TARGET_SECTOR" | "TARGET_CHANNEL_PRESENT" | "CONFLICTING_PRIOR_SUPPLEMENT"
  | "DUPLICATE_IN_SUBMISSION" | "VALUE_OUT_OF_RANGE"
  | "INVALID_PROVENANCE" | "PROVENANCE_NOT_IN_LEDGER";

export interface SupplementRejection {
  readonly measurementIndex: number; readonly rigId: number; readonly passId: number;
  readonly sweepSeq: number; readonly sectorIndex: number;
  readonly reasonCode: SupplementRejectionCode; readonly detail: string;
}

export interface TorqueSupplementOutcome {
  readonly submissionId: string;
  readonly status: "ACCEPTED" | "REJECTED_ATOMIC";
  readonly acceptedCount: number;
  readonly rejected: readonly SupplementRejection[];
}

export interface TorqueGapEvidence extends EvidenceGapDescriptor {
  readonly channel: "DRIVE_TORQUE";
  readonly supplement?: AcceptedTorqueSupplement;
}

export interface PassEvidenceProfile {
  readonly rigId: number; readonly passId: number;
  readonly gaps: readonly EvidenceGapDescriptor[];
  readonly torqueGaps: readonly TorqueGapEvidence[];
  readonly pendingTorqueGaps: readonly TorqueGapEvidence[];
  readonly dischargeComplete: boolean; readonly settleComplete: boolean; readonly torqueComplete: boolean;
}

const supplementKey = (sweepSeq: number, sectorIndex: number): string => `${sweepSeq}:${sectorIndex}`;
const SHA256_HEX = /^[0-9a-f]{64}$/;

export interface FrameOccurrenceEvidence {
  readonly cartridgeId: string; readonly startOffset: number; readonly endOffset: number;
  readonly revision: ProtocolRevision; readonly rawSha256: string;
  readonly semanticDigest: string; readonly disposition: FrameDisposition;
}

export interface PassAnomalyRecord {
  readonly code: PassAnomalyCode; readonly recordSeq: number; readonly cartridgeId: string; readonly detail: string;
}

export interface StoredSweepRecord {
  readonly recordSeq: number; readonly payload: SlewSectorSweepPayload;
  readonly calibration: CalibrationAnchorPayload | undefined; readonly strideIndex: number;
  readonly primaryCartridgeId?: string;
  readonly primaryStartOffset?: number; readonly primaryEndOffset?: number; readonly primaryRawSha256?: string;
}

export interface StoredTrimRecord {
  readonly recordSeq: number; readonly payload: TrimCorrectionPayload;
}

export interface StoredCorruptExposure {
  readonly cartridgeId: string; readonly span: CorruptSpan;
  readonly precedingSeq: number | undefined; readonly followingSeq: number | undefined;
}

export interface StrideCoordinateSnapshot {
  readonly rigId: number; readonly strideIndex: number; readonly stepDistanceDm: number;
  readonly pivotEastDm: number; readonly pivotNorthDm: number; readonly headingDeg: number;
}

export interface PassLedgerState {
  readonly rigId: number; readonly passId: number; strideIndex: number; quarantinedConflict: boolean;
  readonly conflictSeqs: Set<number>; readonly acceptedSeqs: Map<number, DecodedTelemetryFrame>;
  readonly sweeps: Map<number, StoredSweepRecord>; readonly trims: StoredTrimRecord[];
  sealFrame: { readonly recordSeq: number; readonly payload: PassSealDigestPayload } | undefined;
  readonly anomalies: PassAnomalyRecord[]; readonly corruptExposures: StoredCorruptExposure[];
  readonly acceptedSupplements: Map<string, AcceptedTorqueSupplement>;
}

export interface IngestCartridgeSummary {
  readonly cartridgeId: string; readonly acceptedPrimaryCount: number;
  readonly exactReplayCount: number; readonly crossRevisionEquivalentCount: number;
  readonly conflictCount: number; readonly corruptSpanCount: number;
}

const recordKey = (rigId: number, passId: number, recordSeq: number): string => `${rigId}:${passId}:${recordSeq}`;
const passKey = (rigId: number, passId: number): string => `${rigId}:${passId}`;
const strideKey = (rigId: number, strideIndex: number): string => `${rigId}:${strideIndex}`;

export class BenchKinematicsLedger {
  private readonly occurrencesByRecord = new Map<string, FrameOccurrenceEvidence[]>();
  private readonly primaryFrameByRecord = new Map<string, DecodedTelemetryFrame>();
  private readonly activeCalibrationByRig = new Map<number, CalibrationAnchorPayload>();
  private readonly activeStrideByRig = new Map<number, StrideCoordinateSnapshot>();
  private readonly strideSnapshots = new Map<string, StrideCoordinateSnapshot>();
  private readonly passes = new Map<string, PassLedgerState>();
  private readonly allCorruptSpans: Array<{ readonly cartridgeId: string; readonly span: CorruptSpan }> = [];
  private readonly processedSupplementSubmissions = new Set<string>();
  private acceptedSupplementTotal = 0;

  private exactReplayTotal = 0;
  private crossRevisionEquivalentTotal = 0;
  private conflictTotal = 0;

  public ingestScanResult(cartridgeId: string, scan: StreamScanResult): IngestCartridgeSummary {
    let acceptedPrimaryCount = 0, exactReplayCount = 0, crossRevisionEquivalentCount = 0, conflictCount = 0;
    for (const span of scan.corruptSpans) this.allCorruptSpans.push({ cartridgeId, span });
    for (const frame of scan.frames) {
      const disposition = this.classifyAndRecordOccurrence(cartridgeId, frame);
      if (disposition === "EXACT_BYTE_REPLAY") { exactReplayCount += 1; this.exactReplayTotal += 1; }
      else if (disposition === "CROSS_REVISION_EQUIVALENT") { crossRevisionEquivalentCount += 1; this.crossRevisionEquivalentTotal += 1; }
      else if (disposition === "SEQUENCE_PAYLOAD_CONFLICT") {
        conflictCount += 1; this.conflictTotal += 1;
        const pass = this.ensurePassState(frame.rigId, frame.passId);
        pass.quarantinedConflict = true; pass.conflictSeqs.add(frame.recordSeq);
      } else {
        acceptedPrimaryCount += 1;
        this.applyAcceptedFrame(cartridgeId, frame);
      }
    }
    this.linkCorruptSpansToPasses(cartridgeId, scan.frames, scan.corruptSpans);
    return { cartridgeId, acceptedPrimaryCount, exactReplayCount, crossRevisionEquivalentCount, conflictCount, corruptSpanCount: scan.corruptSpans.length };
  }

  public getPassStates(): readonly PassLedgerState[] {
    return [...this.passes.values()].sort((a, b) => (a.rigId !== b.rigId ? a.rigId - b.rigId : a.passId - b.passId));
  }
  public getPassState(rigId: number, passId: number): PassLedgerState | undefined { return this.passes.get(passKey(rigId, passId)); }
  public getStrideSnapshot(rigId: number, strideIndex: number): StrideCoordinateSnapshot {
    return this.strideSnapshots.get(strideKey(rigId, strideIndex)) ?? { rigId, strideIndex, stepDistanceDm: 0, pivotEastDm: 0, pivotNorthDm: 0, headingDeg: 0 };
  }
  public getRecordOccurrences(rigId: number, passId: number, recordSeq: number): readonly FrameOccurrenceEvidence[] {
    return this.occurrencesByRecord.get(recordKey(rigId, passId, recordSeq)) ?? [];
  }
  public getAllCorruptSpans(): ReadonlyArray<{ readonly cartridgeId: string; readonly span: CorruptSpan }> { return this.allCorruptSpans; }
  public getDeduplicationCounters(): { readonly exactReplayTotal: number; readonly crossRevisionEquivalentTotal: number; readonly conflictTotal: number } {
    return { exactReplayTotal: this.exactReplayTotal, crossRevisionEquivalentTotal: this.crossRevisionEquivalentTotal, conflictTotal: this.conflictTotal };
  }

  /** 列出全部缺测通道坐标（含已由补测覆盖的扭矩项），按机组/趟次/序号/扇区/通道稳定排序。 */
  public listEvidenceGaps(rigId?: number, passId?: number): EvidenceGapDescriptor[] {
    const gaps: EvidenceGapDescriptor[] = [];
    for (const pass of this.getPassStates()) {
      if (rigId !== undefined && pass.rigId !== rigId) continue;
      if (passId !== undefined && pass.passId !== passId) continue;
      for (const sweep of [...pass.sweeps.values()].sort((a, b) => a.recordSeq - b.recordSeq)) {
        for (const cell of sweep.payload.cells) {
          const mask = cellMeasuredMask(cell);
          for (const channel of EVIDENCE_CHANNELS) {
            if ((mask & channel.bit) !== 0) continue;
            gaps.push({
              rigId: pass.rigId, passId: pass.passId, sweepSeq: sweep.recordSeq, sectorIndex: cell.sectorIndex,
              channel: channel.name, sourceCartridgeId: sweep.primaryCartridgeId ?? "unknown",
              sourceStartOffset: sweep.primaryStartOffset ?? 0, sourceEndOffset: sweep.primaryEndOffset ?? 0,
              sourceRawSha256: sweep.primaryRawSha256 ?? "",
            });
          }
        }
      }
    }
    return gaps;
  }

  public getPassEvidenceProfile(rigId: number, passId: number): PassEvidenceProfile | undefined {
    const pass = this.passes.get(passKey(rigId, passId));
    if (pass === undefined) return undefined;
    const gaps = this.listEvidenceGaps(rigId, passId);
    const torqueGaps: TorqueGapEvidence[] = [];
    for (const sweep of [...pass.sweeps.values()].sort((a, b) => a.recordSeq - b.recordSeq)) {
      for (const cell of sweep.payload.cells) {
        if ((cellMeasuredMask(cell) & 0x4) !== 0) continue;
        const supplement = pass.acceptedSupplements.get(supplementKey(sweep.recordSeq, cell.sectorIndex));
        torqueGaps.push({
          rigId, passId, sweepSeq: sweep.recordSeq, sectorIndex: cell.sectorIndex, channel: "DRIVE_TORQUE",
          sourceCartridgeId: sweep.primaryCartridgeId ?? "unknown", sourceStartOffset: sweep.primaryStartOffset ?? 0,
          sourceEndOffset: sweep.primaryEndOffset ?? 0, sourceRawSha256: sweep.primaryRawSha256 ?? "",
          ...(supplement !== undefined ? { supplement } : {}),
        });
      }
    }
    const writeChannelComplete = (bit: number): boolean =>
      [...pass.sweeps.values()].every((s) => s.payload.cells.every((c) => (cellMeasuredMask(c) & bit) !== 0));
    const torqueComplete = torqueGaps.every((g) => g.supplement !== undefined);
    return {
      rigId, passId, gaps, torqueGaps,
      pendingTorqueGaps: torqueGaps.filter((g) => g.supplement === undefined),
      dischargeComplete: writeChannelComplete(0x1), settleComplete: writeChannelComplete(0x8),
      torqueComplete,
    };
  }

  /**
   * 重启重放时登记一条历史上被整批拒绝的补测编号：拒绝结论按当时证据保留，
   * 不因后续卡带补齐了目标而悄然改判。重复提交仍被拦截。
   */
  public registerRejectedSupplementSubmission(submissionId: string): void {
    this.processedSupplementSubmissions.add(submissionId);
  }

  public getAcceptedSupplements(rigId: number, passId: number): readonly AcceptedTorqueSupplement[] {
    const pass = this.passes.get(passKey(rigId, passId));
    if (pass === undefined) return [];
    return [...pass.acceptedSupplements.values()].sort((a, b) => a.acceptedOrder - b.acceptedOrder);
  }

  /**
   * 厂检站补测受理。整批原子判定：
   * - 只接受指向本趟真实缺测扭矩通道的条目；
   * - 指向原本已有效的通道、缺少目标、出处不匹配或同批重复，整批拒绝；
   * - 与已受理补测实质冲突，整批拒绝。
   * 允许分批补测，但只有全部缺项均由独立测量覆盖后才允许放行；
   * 绝不把两份测量拼成一次成功补齐，被拒批次不会污染既有趟次证据。
   */
  public submitTorqueSupplements(submissionId: string, measurements: readonly TorqueSupplementMeasurement[]): TorqueSupplementOutcome {
    const rejected: SupplementRejection[] = [];
    if (this.processedSupplementSubmissions.has(submissionId)) {
      return {
        submissionId, status: "REJECTED_ATOMIC", acceptedCount: 0,
        rejected: [{ measurementIndex: -1, rigId: 0, passId: 0, sweepSeq: 0, sectorIndex: 0, reasonCode: "DUPLICATE_SUBMISSION", detail: `补测提交编号重复: ${submissionId}` }],
      };
    }
    this.processedSupplementSubmissions.add(submissionId);

    if (measurements.length === 0) {
      return {
        submissionId, status: "REJECTED_ATOMIC", acceptedCount: 0,
        rejected: [{ measurementIndex: -1, rigId: 0, passId: 0, sweepSeq: 0, sectorIndex: 0, reasonCode: "EMPTY_SUBMISSION", detail: "补测提交不含任何测量" }],
      };
    }

    const seenInSubmission = new Set<string>();
    const planned = new Map<string, AcceptedTorqueSupplement>();
    let conflictFree = true;
    const reject = (m: TorqueSupplementMeasurement, idx: number, reasonCode: SupplementRejectionCode, detail: string): void => {
      rejected.push({ measurementIndex: idx, rigId: m.rigId, passId: m.passId, sweepSeq: m.sweepSeq, sectorIndex: m.sectorIndex, reasonCode, detail });
      conflictFree = false;
    };

    for (let idx = 0; idx < measurements.length; idx += 1) {
      const m = measurements[idx];
      if (m === undefined) continue;
      if (m.sourceCartridgeId.trim().length === 0 || !SHA256_HEX.test(m.sourceRawSha256)
        || !Number.isInteger(m.sourceStartOffset) || !Number.isInteger(m.sourceEndOffset)
        || m.sourceStartOffset < 0 || m.sourceEndOffset <= m.sourceStartOffset) {
        reject(m, idx, "INVALID_PROVENANCE", "补测条目缺少有效原始帧出处");
        continue;
      }
      if (!Number.isInteger(m.driveTorqueNm) || m.driveTorqueNm < 0 || m.driveTorqueNm > 5_000_000) {
        reject(m, idx, "VALUE_OUT_OF_RANGE", `扭矩 ${m.driveTorqueNm}Nm 越界`);
        continue;
      }
      const pass = this.passes.get(passKey(m.rigId, m.passId));
      if (pass === undefined) { reject(m, idx, "MISSING_TARGET_PASS", "目标机组/趟次不在台账中"); continue; }
      const sweep = pass.sweeps.get(m.sweepSeq);
      if (sweep === undefined) { reject(m, idx, "MISSING_TARGET_SWEEP", `目标排料序号 ${m.sweepSeq} 不在台账中`); continue; }
      const cell = sweep.payload.cells.find((c) => c.sectorIndex === m.sectorIndex);
      if (cell === undefined) { reject(m, idx, "MISSING_TARGET_SECTOR", `目标扇区 ${m.sectorIndex} 不在该排料帧中`); continue; }
      if ((cellMeasuredMask(cell) & 0x4) !== 0) {
        // 指向原本已有效的非缺项通道：不能把新测量当作“补齐”叠加。
        reject(m, idx, "TARGET_CHANNEL_PRESENT", "目标扭矩通道原本已有有效测量，补测不得覆盖");
        continue;
      }
      // 补测必须携带它所补缺项的那个原始帧出处（机组/序号/扇区之外的原件字节区间与哈希）。
      const provenanceMatches = sweep.primaryCartridgeId === m.sourceCartridgeId
        && sweep.primaryStartOffset === m.sourceStartOffset
        && sweep.primaryEndOffset === m.sourceEndOffset
        && sweep.primaryRawSha256 === m.sourceRawSha256;
      if (!provenanceMatches) {
        reject(m, idx, "PROVENANCE_NOT_IN_LEDGER", "补测出处与目标排料帧原件不一致");
        continue;
      }
      const localKey = supplementKey(m.sweepSeq, m.sectorIndex);
      const passKeyStr = `${m.rigId}:${m.passId}`;
      if (seenInSubmission.has(`${passKeyStr}:${localKey}`)) {
        reject(m, idx, "DUPLICATE_IN_SUBMISSION", "同一缺项在同一提交中出现多次");
        continue;
      }
      seenInSubmission.add(`${passKeyStr}:${localKey}`);
      const prior = pass.acceptedSupplements.get(localKey);
      if (prior !== undefined) {
        if (prior.driveTorqueNm === m.driveTorqueNm) {
          reject(m, idx, "DUPLICATE_SUBMISSION", "该缺项已由先前补测以相同数值覆盖");
        } else {
          reject(m, idx, "CONFLICTING_PRIOR_SUPPLEMENT", `与已受理补测 (${prior.driveTorqueNm}Nm) 实质冲突`);
        }
        continue;
      }
      planned.set(`${passKeyStr}:${localKey}`, { ...m, submissionId, acceptedOrder: this.acceptedSupplementTotal + planned.size + 1 });
    }

    if (!conflictFree) {
      return { submissionId, status: "REJECTED_ATOMIC", acceptedCount: 0, rejected };
    }
    for (const [scopedKey, sup] of planned) {
      const pass = this.passes.get(passKey(sup.rigId, sup.passId));
      if (pass === undefined) continue;
      pass.acceptedSupplements.set(scopedKey.split(":").slice(2).join(":"), sup);
      this.acceptedSupplementTotal += 1;
    }
    return { submissionId, status: "ACCEPTED", acceptedCount: planned.size, rejected: [] };
  }

  private classifyAndRecordOccurrence(cartridgeId: string, frame: DecodedTelemetryFrame): FrameDisposition {
    const key = recordKey(frame.rigId, frame.passId, frame.recordSeq);
    const existing = this.primaryFrameByRecord.get(key);
    let disposition: FrameDisposition = "PRIMARY_ACCEPTED";
    if (existing === undefined) this.primaryFrameByRecord.set(key, frame);
    else if (existing.rawSha256 === frame.rawSha256) disposition = "EXACT_BYTE_REPLAY";
    else if (existing.semanticDigest === frame.semanticDigest) disposition = "CROSS_REVISION_EQUIVALENT";
    else disposition = "SEQUENCE_PAYLOAD_CONFLICT";
    const list = this.occurrencesByRecord.get(key) ?? [];
    list.push({
      cartridgeId, startOffset: frame.startOffset, endOffset: frame.endOffset,
      revision: frame.revision, rawSha256: frame.rawSha256, semanticDigest: frame.semanticDigest, disposition,
    });
    this.occurrencesByRecord.set(key, list);
    return disposition;
  }

  private ensureRigDefaultStride(rigId: number): StrideCoordinateSnapshot {
    const current = this.activeStrideByRig.get(rigId);
    if (current !== undefined) return current;
    const initial: StrideCoordinateSnapshot = { rigId, strideIndex: 0, stepDistanceDm: 0, pivotEastDm: 0, pivotNorthDm: 0, headingDeg: 0 };
    this.activeStrideByRig.set(rigId, initial);
    this.strideSnapshots.set(strideKey(rigId, 0), initial);
    return initial;
  }

  private ensurePassState(rigId: number, passId: number): PassLedgerState {
    const key = passKey(rigId, passId);
    const existing = this.passes.get(key);
    if (existing !== undefined) return existing;
    const created: PassLedgerState = {
      rigId, passId, strideIndex: this.ensureRigDefaultStride(rigId).strideIndex, quarantinedConflict: false,
      conflictSeqs: new Set<number>(), acceptedSeqs: new Map<number, DecodedTelemetryFrame>(),
      sweeps: new Map<number, StoredSweepRecord>(), trims: [], sealFrame: undefined, anomalies: [], corruptExposures: [],
      acceptedSupplements: new Map<string, AcceptedTorqueSupplement>(),
    };
    this.passes.set(key, created);
    return created;
  }

  private applyAcceptedFrame(cartridgeId: string, frame: DecodedTelemetryFrame): void {
    const pass = this.ensurePassState(frame.rigId, frame.passId);
    pass.acceptedSeqs.set(frame.recordSeq, frame);
    const payload = frame.payload;
    switch (payload.kind) {
      case RecordKind.CALIBRATION_ANCHOR:
        this.activeCalibrationByRig.set(frame.rigId, payload);
        return;
      case RecordKind.STRIDE_RELOCATION: {
        const currentStride = this.ensureRigDefaultStride(frame.rigId);
        if (payload.strideIndex <= currentStride.strideIndex) {
          pass.anomalies.push({ code: "RETROGRADE_STRIDE_INDEX", recordSeq: frame.recordSeq, cartridgeId, detail: `步进号 ${payload.strideIndex} 未递增` });
          return;
        }
        const updated: StrideCoordinateSnapshot = {
          rigId: frame.rigId, strideIndex: payload.strideIndex, stepDistanceDm: payload.stepDistanceDm,
          pivotEastDm: payload.pivotEastDm, pivotNorthDm: payload.pivotNorthDm, headingDeg: payload.headingDeg,
        };
        this.activeStrideByRig.set(frame.rigId, updated);
        this.strideSnapshots.set(strideKey(frame.rigId, updated.strideIndex), updated);
        if (pass.sweeps.size === 0) pass.strideIndex = updated.strideIndex;
        return;
      }
      case RecordKind.SLEW_SECTOR_SWEEP: {
        if (pass.sealFrame !== undefined && frame.recordSeq > pass.sealFrame.recordSeq) {
          pass.anomalies.push({ code: "SWEEP_AFTER_PASS_SEAL", recordSeq: frame.recordSeq, cartridgeId, detail: "封签后出现越界排料帧" });
          return;
        }
        const calibration = this.activeCalibrationByRig.get(frame.rigId);
        if (pass.sweeps.size === 0) pass.strideIndex = this.ensureRigDefaultStride(frame.rigId).strideIndex;
        if (calibration === undefined) pass.anomalies.push({ code: "UNCALIBRATED_SWEEP", recordSeq: frame.recordSeq, cartridgeId, detail: "排料记录缺少标定基准" });
        pass.sweeps.set(frame.recordSeq, {
          recordSeq: frame.recordSeq, payload, calibration, strideIndex: pass.strideIndex,
          primaryCartridgeId: cartridgeId, primaryStartOffset: frame.startOffset,
          primaryEndOffset: frame.endOffset, primaryRawSha256: frame.rawSha256,
        });
        return;
      }
      case RecordKind.TRIM_CORRECTION:
        if (pass.sealFrame !== undefined) pass.anomalies.push({ code: "TRIM_ON_SEALED_PASS", recordSeq: frame.recordSeq, cartridgeId, detail: "已封签趟次拒绝零点订正" });
        else pass.trims.push({ recordSeq: frame.recordSeq, payload });
        return;
      case RecordKind.PASS_SEAL_DIGEST:
        if (pass.sealFrame !== undefined) {
          pass.anomalies.push({ code: "DUPLICATE_DISTINCT_SEAL", recordSeq: frame.recordSeq, cartridgeId, detail: "同一趟次出现多重封签帧" });
          pass.quarantinedConflict = true; pass.conflictSeqs.add(frame.recordSeq);
          return;
        }
        pass.sealFrame = { recordSeq: frame.recordSeq, payload };
        return;
    }
  }

  private linkCorruptSpansToPasses(cartridgeId: string, frames: readonly DecodedTelemetryFrame[], spans: readonly CorruptSpan[]): void {
    if (spans.length === 0 || frames.length === 0) return;
    for (const span of spans) {
      let prevFrame: DecodedTelemetryFrame | undefined;
      let nextFrame: DecodedTelemetryFrame | undefined;
      for (const f of frames) {
        if (f.endOffset <= span.startOffset) prevFrame = f;
        else if (f.startOffset >= span.endOffset && nextFrame === undefined) nextFrame = f;
      }
      const affectedKeys = new Set<string>();
      if (prevFrame !== undefined) affectedKeys.add(passKey(prevFrame.rigId, prevFrame.passId));
      if (nextFrame !== undefined) affectedKeys.add(passKey(nextFrame.rigId, nextFrame.passId));
      for (const key of affectedKeys) {
        const pass = this.passes.get(key);
        if (pass === undefined) continue;
        pass.corruptExposures.push({
          cartridgeId, span,
          precedingSeq: prevFrame !== undefined && passKey(prevFrame.rigId, prevFrame.passId) === key ? prevFrame.recordSeq : undefined,
          followingSeq: nextFrame !== undefined && passKey(nextFrame.rigId, nextFrame.passId) === key ? nextFrame.recordSeq : undefined,
        });
      }
    }
  }
}
