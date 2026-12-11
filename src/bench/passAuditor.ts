import {
  cellMeasuredMask, CHANNEL_CREST_SETTLE, CHANNEL_DRIVE_TORQUE,
  CHANNEL_RAW_DISCHARGE, computeSectorMaskTriple, TOTAL_SECTORS,
} from "../types/contracts.js";
import {
  AcceptedTorqueSupplement, BenchKinematicsLedger, EvidenceGapDescriptor, PassAnomalyRecord,
  PassLedgerState, StoredCorruptExposure, StoredSweepRecord, StoredTrimRecord, StrideCoordinateSnapshot,
  TorqueGapEvidence,
} from "./kinematicsLedger.js";

export type PassVerdictStatus =
  | "SEALED_RELEASED" | "QUARANTINED_CONFLICT" | "UNCALIBRATED_REJECTED"
  | "INCOMPLETE_GAP" | "DIGEST_MISMATCH" | "BENCH_STABILITY_HOLD" | "OPEN_UNSEALED"
  | "TORQUE_EVIDENCE_PENDING" | "EVIDENCE_PARTIAL_HOLD";

export type ItemCheckStatus = "CONFIRMED" | "PENDING_EVIDENCE" | "MISMATCH" | "UNSEALED";

export interface PassItemCheck {
  readonly item: "DISCHARGE_MASS" | "CREST_SETTLE" | "DRIVE_TORQUE" | "SEAL_SWEEP_COUNT" | "SEAL_SECTOR_MASK";
  readonly status: ItemCheckStatus;
  readonly detail: string;
}

export interface EvaluatedSweepMetrics {
  readonly calibratedMassBySector: Float64Array;
  readonly peakSettleUmBySector: Int32Array;
  readonly activeSectors: readonly number[];
  readonly totalCalibratedMassKg: number;
  readonly peakTorqueNm: number;
  readonly measuredPeakTorqueNm: number;
  readonly maxAllowedSectorLoadKg: number;
  readonly maxAllowedCrestSettleUm: number;
  readonly dischargeGapCount: number;
  readonly settleGapCount: number;
  readonly inclinationGapCount: number;
  readonly torqueGapCount: number;
  readonly torqueGapKeys: readonly string[];
}

export interface PassAuditVerdict {
  readonly rigId: number; readonly passId: number; readonly strideIndex: number;
  readonly status: PassVerdictStatus; readonly statusReasons: readonly string[];
  readonly observedSweepCount: number; readonly calibratedMassKg: number; readonly peakTorqueNm: number;
  readonly measuredPeakTorqueNm: number;
  readonly missingSequences: readonly number[]; readonly conflictSequences: readonly number[];
  readonly overloadedSectors: readonly number[]; readonly excessSettleSectors: readonly number[];
  readonly anomalies: readonly PassAnomalyRecord[]; readonly corruptExposures: readonly StoredCorruptExposure[];
  readonly itemChecks: readonly PassItemCheck[];
  readonly evidenceGaps: readonly EvidenceGapDescriptor[];
  readonly torqueGaps: readonly TorqueGapEvidence[];
  readonly supplements: readonly AcceptedTorqueSupplement[];
  readonly dischargeEvidenceComplete: boolean; readonly settleEvidenceComplete: boolean;
  readonly torqueEvidenceComplete: boolean;
}

export interface StrideFootprintReport {
  readonly coordinate: StrideCoordinateSnapshot;
  readonly sectorCalibratedMassKg: readonly number[];
  readonly sectorPeakSettleUm: readonly number[];
  readonly overloadedSectors: readonly number[];
  readonly excessSettleSectors: readonly number[];
  readonly releasedPassIds: readonly number[];
  readonly heldPassIds: readonly number[];
}

export interface CommissioningAuditReport {
  readonly passes: readonly PassAuditVerdict[];
  readonly strides: readonly StrideFootprintReport[];
  readonly certifiedReleasedMassKg: number;
  readonly quarantinedConflictMassKg: number;
  readonly stabilityHeldMassKg: number;
  readonly openUnsealedMassKg: number;
  readonly pendingEvidenceMassKg: number;
  readonly exactReplayTotal: number;
  readonly crossRevisionEquivalentTotal: number;
  readonly conflictTotal: number;
  readonly corruptSpanTotal: number;
}

const supplementKey = (sweepSeq: number, sectorIndex: number): string => `${sweepSeq}:${sectorIndex}`;

function evaluateSweepSet(
  sweeps: ReadonlyMap<number, StoredSweepRecord>, trims: readonly StoredTrimRecord[],
  supplements: ReadonlyMap<string, AcceptedTorqueSupplement>,
): EvaluatedSweepMetrics {
  const calibratedMassBySector = new Float64Array(TOTAL_SECTORS);
  const peakSettleUmBySector = new Int32Array(TOTAL_SECTORS);
  const touchedSectors = new Set<number>();
  let totalCalibratedMassKg = 0, peakTorqueNm = 0, measuredPeakTorqueNm = 0;
  let maxAllowedSectorLoadKg = Number.POSITIVE_INFINITY, maxAllowedCrestSettleUm = Number.POSITIVE_INFINITY;
  let dischargeGapCount = 0, settleGapCount = 0, inclinationGapCount = 0, torqueGapCount = 0;
  const torqueGapKeys: string[] = [];

  for (const sweepEntry of [...sweeps.values()].sort((a, b) => a.recordSeq - b.recordSeq)) {
    const cal = sweepEntry.calibration;
    const scalePermille = cal !== undefined ? cal.scalePermille : 1000;
    const zeroOffsetKg = cal !== undefined ? cal.zeroOffsetKg : 0;
    if (cal !== undefined) {
      maxAllowedSectorLoadKg = Math.min(maxAllowedSectorLoadKg, cal.maxSectorLoadKg);
      maxAllowedCrestSettleUm = Math.min(maxAllowedCrestSettleUm, cal.maxCrestSettleUm);
    }
    let trimDischargeDelta = 0, trimSettleDelta = 0;
    for (const trim of trims) {
      if (trim.payload.effectiveFromSeq <= sweepEntry.recordSeq && sweepEntry.recordSeq < trim.recordSeq) {
        trimDischargeDelta += trim.payload.deltaDischargeKg;
        trimSettleDelta += trim.payload.deltaSettleUm;
      }
    }
    for (const cell of sweepEntry.payload.cells) {
      touchedSectors.add(cell.sectorIndex);
      const mask = cellMeasuredMask(cell);
      const dischargeMeasured = (mask & CHANNEL_RAW_DISCHARGE) !== 0;
      const settleMeasured = (mask & CHANNEL_CREST_SETTLE) !== 0;
      const torqueMeasured = (mask & CHANNEL_DRIVE_TORQUE) !== 0;
      if (!dischargeMeasured) dischargeGapCount += 1;
      if (!settleMeasured) settleGapCount += 1;
      if ((mask & 0x2) === 0) inclinationGapCount += 1;
      if (!torqueMeasured) { torqueGapCount += 1; torqueGapKeys.push(supplementKey(sweepEntry.recordSeq, cell.sectorIndex)); }

      // 缺测通道绝不按零值计入分项累计；只有掩码声明有效的通道才进入核查。
      if (dischargeMeasured) {
        const calibratedKg = Math.round((Math.max(0, cell.rawDischargeKg + zeroOffsetKg + trimDischargeDelta) * scalePermille) / 1000);
        calibratedMassBySector[cell.sectorIndex] = (calibratedMassBySector[cell.sectorIndex] ?? 0) + calibratedKg;
        totalCalibratedMassKg += calibratedKg;
      }
      if (settleMeasured) {
        const adjustedSettleUm = Math.max(0, cell.crestSettleUm + trimSettleDelta);
        if (adjustedSettleUm > (peakSettleUmBySector[cell.sectorIndex] ?? 0)) peakSettleUmBySector[cell.sectorIndex] = adjustedSettleUm;
      }
      if (torqueMeasured) {
        if (cell.driveTorqueNm > measuredPeakTorqueNm) measuredPeakTorqueNm = cell.driveTorqueNm;
      } else {
        const supplement = supplements.get(supplementKey(sweepEntry.recordSeq, cell.sectorIndex));
        if (supplement !== undefined && supplement.driveTorqueNm > peakTorqueNm) peakTorqueNm = supplement.driveTorqueNm;
      }
    }
  }
  if (measuredPeakTorqueNm > peakTorqueNm) peakTorqueNm = measuredPeakTorqueNm;
  return {
    calibratedMassBySector, peakSettleUmBySector, activeSectors: [...touchedSectors].sort((a, b) => a - b),
    totalCalibratedMassKg, peakTorqueNm, measuredPeakTorqueNm, maxAllowedSectorLoadKg, maxAllowedCrestSettleUm,
    dischargeGapCount, settleGapCount, inclinationGapCount, torqueGapCount, torqueGapKeys,
  };
}

function findMissingSequences(pass: PassLedgerState): number[] {
  if (pass.sealFrame === undefined) return [];
  const missing: number[] = [];
  for (let seq = pass.sealFrame.payload.firstSweepSeq; seq <= pass.sealFrame.payload.lastSweepSeq; seq += 1) {
    if (!pass.acceptedSeqs.has(seq)) missing.push(seq);
  }
  return missing;
}

function overwriteItem(items: PassItemCheck[], next: PassItemCheck): void {
  const idx = items.findIndex((c) => c.item === next.item);
  if (idx >= 0) items[idx] = next;
  else items.push(next);
}

export class PassAuditor {
  public auditLedger(ledger: BenchKinematicsLedger): CommissioningAuditReport {
    const preliminary: Array<{
      readonly state: PassLedgerState; readonly metrics: EvaluatedSweepMetrics;
      readonly profile: ReturnType<BenchKinematicsLedger["getPassEvidenceProfile"]>;
      status: PassVerdictStatus; readonly reasons: string[]; readonly missingSeqs: number[];
      readonly itemChecks: PassItemCheck[];
    }> = [];

    for (const state of ledger.getPassStates()) {
      const supplements = state.acceptedSupplements;
      const metrics = evaluateSweepSet(state.sweeps, state.trims, supplements);
      const profile = ledger.getPassEvidenceProfile(state.rigId, state.passId);
      const reasons: string[] = [];
      const itemChecks: PassItemCheck[] = [];
      const missingSeqs = findMissingSequences(state);
      const dischargeComplete = metrics.dischargeGapCount === 0;
      const settleComplete = metrics.settleGapCount === 0;
      // “扭矩证据完整”须由实际测量或已受理补测共同覆盖，缺测掩码本身不会消失。
      const torqueComplete = (profile?.pendingTorqueGaps.length ?? metrics.torqueGapCount) === 0;

      if (!dischargeComplete) {
        itemChecks.push({ item: "DISCHARGE_MASS", status: "PENDING_EVIDENCE", detail: `有 ${metrics.dischargeGapCount} 个扇区排料通道缺测，已确认部分不得当作完整排料` });
      }
      if (!settleComplete) {
        itemChecks.push({ item: "CREST_SETTLE", status: "PENDING_EVIDENCE", detail: `有 ${metrics.settleGapCount} 个扇区坡顶沉降缺测` });
      }
      if (!torqueComplete) {
        const supplementedCount = metrics.torqueGapKeys.filter((k) => supplements.has(k)).length;
        itemChecks.push({ item: "DRIVE_TORQUE", status: "PENDING_EVIDENCE", detail: `有 ${metrics.torqueGapCount} 个扇区扭矩缺测，其中 ${supplementedCount} 项已有补测` });
      }

      let status: PassVerdictStatus;
      if (state.quarantinedConflict) {
        status = "QUARANTINED_CONFLICT";
        reasons.push(`检测到同序号篡改或重复封签冲突: [${[...state.conflictSeqs].sort((a, b) => a - b).join(", ")}]`);
      } else if (state.anomalies.some((a) => a.code === "UNCALIBRATED_SWEEP")) {
        status = "UNCALIBRATED_REJECTED";
        reasons.push("存在未绑定标定基准的回转排料记录");
      } else if (state.sealFrame === undefined) {
        status = "OPEN_UNSEALED";
        reasons.push("尚未收到趟次封签摘要帧");
      } else if (missingSeqs.length > 0) {
        status = "INCOMPLETE_GAP";
        reasons.push(`封签序号区间缺失记录: [${missingSeqs.join(", ")}]`);
      } else {
        const seal = state.sealFrame.payload;
        const sweepsInWindow = [...state.sweeps.values()].filter((s) => s.recordSeq >= seal.firstSweepSeq && s.recordSeq <= seal.lastSweepSeq);
        const mask = computeSectorMaskTriple(metrics.activeSectors);
        const okCount = sweepsInWindow.length === seal.expectedSweepCount;
        const okMask = mask.lo === (seal.activeSectorMaskLo >>> 0) && mask.mid === (seal.activeSectorMaskMid >>> 0) && mask.hi === (seal.activeSectorMaskHi & 0xff);
        overwriteItem(itemChecks, { item: "SEAL_SWEEP_COUNT", status: okCount ? "CONFIRMED" : "MISMATCH", detail: `排料帧数 ${sweepsInWindow.length}/${seal.expectedSweepCount}` });
        overwriteItem(itemChecks, { item: "SEAL_SECTOR_MASK", status: okMask ? "CONFIRMED" : "MISMATCH", detail: "72 位活跃扇区掩码" });
        if (!dischargeComplete) {
          overwriteItem(itemChecks, { item: "DISCHARGE_MASS", status: "PENDING_EVIDENCE", detail: `封签质量 ${seal.expectedCalibratedMassKg}kg 无法在缺测排料下闭合` });
        } else {
          const okMass = metrics.totalCalibratedMassKg === seal.expectedCalibratedMassKg;
          overwriteItem(itemChecks, {
            item: "DISCHARGE_MASS", status: okMass ? "CONFIRMED" : "MISMATCH",
            detail: `已证实排料 ${metrics.totalCalibratedMassKg}kg / 封签 ${seal.expectedCalibratedMassKg}kg`,
          });
        }
        if (!settleComplete) {
          overwriteItem(itemChecks, { item: "CREST_SETTLE", status: "PENDING_EVIDENCE", detail: "坡顶沉降存在缺测，堆存资格暂不能闭合" });
        } else {
          overwriteItem(itemChecks, { item: "CREST_SETTLE", status: "CONFIRMED", detail: "全部扇区坡顶沉降均有测量证据" });
        }
        if (!torqueComplete) {
          overwriteItem(itemChecks, { item: "DRIVE_TORQUE", status: "PENDING_EVIDENCE", detail: "扭矩缺测尚未全部补齐，依赖完整峰值的放行保持待核" });
        } else {
          const okTorque = metrics.peakTorqueNm === seal.expectedPeakTorqueNm;
          overwriteItem(itemChecks, { item: "DRIVE_TORQUE", status: okTorque ? "CONFIRMED" : "MISMATCH", detail: `有效峰值 ${metrics.peakTorqueNm}Nm / 封签 ${seal.expectedPeakTorqueNm}Nm` });
        }

        if (!okCount || !okMask) {
          status = "DIGEST_MISMATCH";
          if (!okCount) reasons.push(`排料帧数 ${sweepsInWindow.length} 与封签 ${seal.expectedSweepCount} 不符`);
          if (!okMask) reasons.push("活跃扇区 72 位掩码与封签不一致");
        } else if (!dischargeComplete || !settleComplete) {
          // 已证实的分项可能已闭合，但缺测通道不能当作完整排料/沉降放行。
          status = "EVIDENCE_PARTIAL_HOLD";
          if (!dischargeComplete) reasons.push(`排料通道缺测 ${metrics.dischargeGapCount} 项，已验证排料仅作分项参考`);
          if (!settleComplete) reasons.push(`坡顶沉降缺测 ${metrics.settleGapCount} 项，堆存资格待核`);
        } else if (metrics.totalCalibratedMassKg !== seal.expectedCalibratedMassKg) {
          status = "DIGEST_MISMATCH";
          reasons.push(`标定质量 ${metrics.totalCalibratedMassKg}kg 与封签 ${seal.expectedCalibratedMassKg}kg 不符`);
        } else if (!torqueComplete) {
          status = "TORQUE_EVIDENCE_PENDING";
          reasons.push(`扭矩缺测 ${metrics.torqueGapCount} 项未补齐；即使其他扇区实测峰值与封签一致也不能证明缺测扇区未越限`);
        } else if (metrics.peakTorqueNm !== seal.expectedPeakTorqueNm) {
          status = "DIGEST_MISMATCH";
          reasons.push(`峰值扭矩 ${metrics.peakTorqueNm}Nm 与封签 ${seal.expectedPeakTorqueNm}Nm 不符`);
        } else {
          status = "SEALED_RELEASED";
        }
      }
      preliminary.push({ state, metrics, profile, status, reasons, missingSeqs, itemChecks });
    }

    const strideAccumulators = new Map<string, {
      readonly coordinate: StrideCoordinateSnapshot; readonly massBySector: number[]; readonly peakSettleBySector: number[];
      maxLoadLimit: number; maxSettleLimit: number; readonly releasedPasses: number[]; readonly heldPasses: number[];
    }>();
    const verdicts: PassAuditVerdict[] = [];
    let certifiedReleasedMassKg = 0, quarantinedConflictMassKg = 0, stabilityHeldMassKg = 0, openUnsealedMassKg = 0;
    let pendingEvidenceMassKg = 0;

    for (const item of preliminary) {
      const { state, metrics } = item;
      const sKey = `${state.rigId}:${state.strideIndex}`;
      let strideAcc = strideAccumulators.get(sKey);
      if (strideAcc === undefined) {
        strideAcc = {
          coordinate: ledger.getStrideSnapshot(state.rigId, state.strideIndex),
          massBySector: new Array<number>(TOTAL_SECTORS).fill(0), peakSettleBySector: new Array<number>(TOTAL_SECTORS).fill(0),
          maxLoadLimit: Number.POSITIVE_INFINITY, maxSettleLimit: Number.POSITIVE_INFINITY, releasedPasses: [], heldPasses: [],
        };
        strideAccumulators.set(sKey, strideAcc);
      }

      const overloadedSectors: number[] = [];
      const excessSettleSectors: number[] = [];
      if (item.status === "SEALED_RELEASED") {
        const effLoadLimit = Math.min(strideAcc.maxLoadLimit, metrics.maxAllowedSectorLoadKg);
        const effSettleLimit = Math.min(strideAcc.maxSettleLimit, metrics.maxAllowedCrestSettleUm);
        for (let s = 0; s < TOTAL_SECTORS; s += 1) {
          if ((strideAcc.massBySector[s] ?? 0) + (metrics.calibratedMassBySector[s] ?? 0) > effLoadLimit) overloadedSectors.push(s);
          if (Math.max(strideAcc.peakSettleBySector[s] ?? 0, metrics.peakSettleUmBySector[s] ?? 0) > effSettleLimit) excessSettleSectors.push(s);
        }
        if (overloadedSectors.length > 0 || excessSettleSectors.length > 0) {
          item.status = "BENCH_STABILITY_HOLD";
          if (overloadedSectors.length > 0) item.reasons.push(`扇区堆存超限: [${overloadedSectors.join(", ")}]`);
          if (excessSettleSectors.length > 0) item.reasons.push(`坡顶沉降超限: [${excessSettleSectors.join(", ")}]`);
          strideAcc.heldPasses.push(state.passId);
          stabilityHeldMassKg += metrics.totalCalibratedMassKg;
        } else {
          strideAcc.maxLoadLimit = effLoadLimit;
          strideAcc.maxSettleLimit = effSettleLimit;
          for (let s = 0; s < TOTAL_SECTORS; s += 1) {
            strideAcc.massBySector[s] = (strideAcc.massBySector[s] ?? 0) + (metrics.calibratedMassBySector[s] ?? 0);
            strideAcc.peakSettleBySector[s] = Math.max(strideAcc.peakSettleBySector[s] ?? 0, metrics.peakSettleUmBySector[s] ?? 0);
          }
          strideAcc.releasedPasses.push(state.passId);
          certifiedReleasedMassKg += metrics.totalCalibratedMassKg;
        }
      } else if (item.status === "QUARANTINED_CONFLICT") quarantinedConflictMassKg += metrics.totalCalibratedMassKg;
      else if (item.status === "OPEN_UNSEALED") openUnsealedMassKg += metrics.totalCalibratedMassKg;
      else if (item.status === "TORQUE_EVIDENCE_PENDING" || item.status === "EVIDENCE_PARTIAL_HOLD") pendingEvidenceMassKg += metrics.totalCalibratedMassKg;

      verdicts.push({
        rigId: state.rigId, passId: state.passId, strideIndex: state.strideIndex,
        status: item.status, statusReasons: item.reasons, observedSweepCount: state.sweeps.size,
        calibratedMassKg: metrics.totalCalibratedMassKg, peakTorqueNm: metrics.peakTorqueNm,
        measuredPeakTorqueNm: metrics.measuredPeakTorqueNm,
        missingSequences: item.missingSeqs, conflictSequences: [...state.conflictSeqs].sort((a, b) => a - b),
        overloadedSectors, excessSettleSectors, anomalies: [...state.anomalies], corruptExposures: [...state.corruptExposures],
        itemChecks: item.itemChecks,
        evidenceGaps: item.profile?.gaps ?? [], torqueGaps: item.profile?.torqueGaps ?? [],
        supplements: ledger.getAcceptedSupplements(state.rigId, state.passId),
        dischargeEvidenceComplete: metrics.dischargeGapCount === 0,
        settleEvidenceComplete: metrics.settleGapCount === 0,
        torqueEvidenceComplete: item.profile?.pendingTorqueGaps.length === 0,
      });
    }

    const strides: StrideFootprintReport[] = [...strideAccumulators.values()]
      .sort((a, b) => (a.coordinate.rigId !== b.coordinate.rigId ? a.coordinate.rigId - b.coordinate.rigId : a.coordinate.strideIndex - b.coordinate.strideIndex))
      .map((acc) => ({
        coordinate: acc.coordinate, sectorCalibratedMassKg: acc.massBySector, sectorPeakSettleUm: acc.peakSettleBySector,
        overloadedSectors: acc.massBySector.flatMap((m, idx) => (m > acc.maxLoadLimit ? [idx] : [])),
        excessSettleSectors: acc.peakSettleBySector.flatMap((v, idx) => (v > acc.maxSettleLimit ? [idx] : [])),
        releasedPassIds: acc.releasedPasses, heldPassIds: acc.heldPasses,
      }));

    const dedup = ledger.getDeduplicationCounters();
    return {
      passes: verdicts, strides, certifiedReleasedMassKg, quarantinedConflictMassKg,
      stabilityHeldMassKg, openUnsealedMassKg, pendingEvidenceMassKg,
      exactReplayTotal: dedup.exactReplayTotal,
      crossRevisionEquivalentTotal: dedup.crossRevisionEquivalentTotal,
      conflictTotal: dedup.conflictTotal, corruptSpanTotal: ledger.getAllCorruptSpans().length,
    };
  }
}
