import { describe, it } from "node:test";
import { gzipSync } from "node:zlib";
import * as assert from "node:assert/strict";
import { BenchKinematicsLedger, TorqueSupplementMeasurement } from "../src/bench/kinematicsLedger.js";
import { PassAuditor } from "../src/bench/passAuditor.js";
import {
  encodeTelemetryArchive, encodeTelemetryFrame,
} from "../src/capsule/envelope.js";
import { scanTelemetryBuffer } from "../src/capsule/streamScanner.js";
import { CapsuleTranscoder } from "../src/capsule/transcoder.js";
import {
  buildSbr1HandoffArchive, exportHandoffArtifact, verifyHandoffArtifact,
} from "../src/cartridge/handoff.js";
import { buildSyntheticPartialTorquePass } from "../src/fuzz/adversarialMutator.js";
import { CHANNEL_CREST_SETTLE, CHANNEL_INCLINATION, CHANNEL_RAW_DISCHARGE, RecordKind } from "../src/types/contracts.js";

interface PartialFixture {
  readonly ledger: BenchKinematicsLedger;
  readonly cartridgeId: string;
  readonly records: ReturnType<typeof buildSyntheticPartialTorquePass>["records"];
  readonly gaps: ReturnType<typeof buildSyntheticPartialTorquePass>["torqueGapCoordinates"];
}

function buildPartialFixture(options?: { readonly sweepCount?: number; readonly gapSweeps?: readonly number[] }): PartialFixture {
  const cart = buildSyntheticPartialTorquePass({
    rigId: 610, passId: 7, sweepCount: options?.sweepCount ?? 8,
    torqueGapSweeps: options?.gapSweeps ?? [2, 5],
  });
  const ledger = new BenchKinematicsLedger();
  ledger.ingestScanResult("partial-primary", scanTelemetryBuffer(encodeTelemetryArchive(cart.records)));
  return { ledger, cartridgeId: "partial-primary", records: cart.records, gaps: cart.torqueGapCoordinates };
}

/** 从台账中取出一条缺测扇区所属排料帧的原件出处，构造合法补测。 */
function supplementFor(ledger: BenchKinematicsLedger, sweepSeq: number, sectorIndex: number, torqueNm: number): TorqueSupplementMeasurement {
  const pass = ledger.getPassState(610, 7);
  const sweep = pass?.sweeps.get(sweepSeq);
  assert.notEqual(sweep, undefined);
  return {
    rigId: 610, passId: 7, sweepSeq, sectorIndex, driveTorqueNm: torqueNm,
    sourceCartridgeId: sweep?.primaryCartridgeId ?? "", sourceStartOffset: sweep?.primaryStartOffset ?? 0,
    sourceEndOffset: sweep?.primaryEndOffset ?? 0, sourceRawSha256: sweep?.primaryRawSha256 ?? "",
  };
}

describe("回转排料帧分通道证据、合法零值保真与补测归属", () => {
  it("部分通道缺测的排料帧：已证实的排料与沉降可用于分项核查，扭矩依赖完整峰值保持待核", () => {
    const fixture = buildPartialFixture();
    const report = new PassAuditor().auditLedger(fixture.ledger);
    const verdict = report.passes[0];
    assert.notEqual(verdict, undefined);
    assert.equal(verdict?.status, "TORQUE_EVIDENCE_PENDING");
    assert.equal(verdict?.dischargeEvidenceComplete, true);
    assert.equal(verdict?.settleEvidenceComplete, true);
    assert.equal(verdict?.torqueEvidenceComplete, false);
    const checks = verdict?.itemChecks ?? [];
    assert.equal(checks.find((c) => c.item === "DISCHARGE_MASS")?.status, "CONFIRMED");
    assert.equal(checks.find((c) => c.item === "CREST_SETTLE")?.status, "CONFIRMED");
    assert.equal(checks.find((c) => c.item === "DRIVE_TORQUE")?.status, "PENDING_EVIDENCE");
    assert.equal(report.certifiedReleasedMassKg, 0);
    assert.equal(report.pendingEvidenceMassKg, verdict?.calibratedMassKg);
    // 缺测扭矩不会被当成零值混入峰值。
    assert.equal(verdict?.peakTorqueNm, verdict?.measuredPeakTorqueNm);
  });

  it("缺项可回到机组、排料序号、扇区与原件；即便他处实测峰值与封签一致也不放行", () => {
    const fixture = buildPartialFixture();
    const report = new PassAuditor().auditLedger(fixture.ledger);
    const verdict = report.passes[0];
    assert.equal(verdict?.torqueGaps.length, fixture.gaps.length);
    for (const gap of verdict?.torqueGaps ?? []) {
      assert.equal(gap.channel, "DRIVE_TORQUE");
      assert.equal(gap.rigId, 610);
      assert.equal(gap.passId, 7);
      assert.equal(gap.sourceCartridgeId, "partial-primary");
      assert.equal((gap.sourceEndOffset ?? 0) > (gap.sourceStartOffset ?? 0), true);
      assert.equal((gap.sourceRawSha256 ?? "").length, 64);
    }
    // 另加一条足够高的实测扭矩帧：其峰值与封签一致也不能证明缺测未越限。
    const highTorque = encodeTelemetryFrame({
      revision: 2, rigId: 610, passId: 7, recordSeq: 900,
      payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 40, cells: [
        { sectorIndex: 40, rawDischargeKg: 10_000, inclinationMdeg: 1_000, driveTorqueNm: 5_000_000, crestSettleUm: 5_000 },
      ] },
    });
    fixture.ledger.ingestScanResult("high-torque", scanTelemetryBuffer(highTorque));
    const after = new PassAuditor().auditLedger(fixture.ledger).passes[0];
    assert.equal(after?.status, "TORQUE_EVIDENCE_PENDING");
  });

  it("防御：缺测扭矩值为零但掩码明确缺测，不会被当作真实零扭矩测量", () => {
    const fixture = buildPartialFixture();
    const report = new PassAuditor().auditLedger(fixture.ledger);
    const gapCells = report.passes[0]?.torqueGaps ?? [];
    assert.equal(gapCells.length > 0, true);
    // 合成缺测帧的扭矩字段确为零，但审计仍把它识别为缺测。
    const pass = fixture.ledger.getPassState(610, 7);
    for (const gap of gapCells) {
      const cell = pass?.sweeps.get(gap.sweepSeq)?.payload.cells.find((c) => c.sectorIndex === gap.sectorIndex);
      assert.equal(cell?.driveTorqueNm, 0);
      assert.equal(cell?.measuredChannels, CHANNEL_RAW_DISCHARGE | CHANNEL_INCLINATION | CHANNEL_CREST_SETTLE);
    }
  });

  it("补测覆盖全部缺项后恢复封签与堆存判断；指向原本有效通道或与既有补测冲突则整批拒绝", () => {
    const fixture = buildPartialFixture();
    const accepted = fixture.ledger.submitTorqueSupplements("sub-all", fixture.gaps.map((g) => supplementFor(fixture.ledger, g.sweepSeq, g.sectorIndex, 1_100_000)));
    assert.equal(accepted.status, "ACCEPTED");
    assert.equal(accepted.acceptedCount, fixture.gaps.length);
    const report = new PassAuditor().auditLedger(fixture.ledger);
    // 补测值高于封签峰值，故封签摘要不闭合；证据完整性本身已补齐，扭矩分项判为不符。
    assert.equal(report.passes[0]?.torqueEvidenceComplete, true);
    assert.equal(report.passes[0]?.status, "DIGEST_MISMATCH");
    assert.equal(report.passes[0]?.itemChecks.find((c) => c.item === "DRIVE_TORQUE")?.status, "MISMATCH");

    // 指向原本已有效的非缺项通道：拒绝，不把它凑成补齐。
    const validSweepSeq = 2;
    const validSector = fixture.ledger.getPassState(610, 7)?.sweeps.get(validSweepSeq)?.payload.cells[0]?.sectorIndex;
    assert.notEqual(validSector, undefined);
    const wrongTarget = fixture.ledger.submitTorqueSupplements("sub-wrong", [{
      ...supplementFor(fixture.ledger, validSweepSeq, validSector ?? 0, 900_000),
    }]);
    assert.equal(wrongTarget.status, "REJECTED_ATOMIC");
    assert.equal(wrongTarget.rejected[0]?.reasonCode, "TARGET_CHANNEL_PRESENT");

    // 与先前受理补测实质冲突：整批拒绝。
    const conflict = fixture.ledger.submitTorqueSupplements("sub-conflict", [
      supplementFor(fixture.ledger, fixture.gaps[0]?.sweepSeq ?? 0, fixture.gaps[0]?.sectorIndex ?? 0, 1_400_000),
    ]);
    assert.equal(conflict.status, "REJECTED_ATOMIC");
    assert.equal(conflict.rejected.some((r) => r.reasonCode === "CONFLICTING_PRIOR_SUPPLEMENT"), true);

    // 分批补测允许，但只补一部分缺项时仍保持待核，不得据此放行。
    const partialCoverage = buildPartialFixture();
    const half = partialCoverage.gaps.slice(0, 1).map((g) => supplementFor(partialCoverage.ledger, g.sweepSeq, g.sectorIndex, 1_000_000));
    const partialOutcome = partialCoverage.ledger.submitTorqueSupplements("sub-half", half);
    assert.equal(partialOutcome.status, "ACCEPTED");
    assert.equal(partialCoverage.ledger.getAcceptedSupplements(610, 7).length, 1);
    const stillPending = new PassAuditor().auditLedger(partialCoverage.ledger).passes[0];
    assert.equal(stillPending?.status, "TORQUE_EVIDENCE_PENDING");
    assert.equal(stillPending?.torqueEvidenceComplete, false);
    assert.equal(stillPending?.itemChecks.find((c) => c.item === "DRIVE_TORQUE")?.status, "PENDING_EVIDENCE");
    // 余下缺项由另一批补测覆盖后才可放行。
    const rest = partialCoverage.gaps.slice(1).map((g) => supplementFor(partialCoverage.ledger, g.sweepSeq, g.sectorIndex, 1_100_000));
    assert.equal(partialCoverage.ledger.submitTorqueSupplements("sub-rest", rest).status, "ACCEPTED");
    assert.equal(new PassAuditor().auditLedger(partialCoverage.ledger).passes[0]?.torqueEvidenceComplete, true);
  });

  it("同一扇区跨次的合法零值与缺测都保真，补测只替换缺测那一次的扭矩", () => {
    // 同一扇区在两次排料中分别出现：一次实测零扭矩，一次扭矩缺测。
    const records = [
      { revision: 2 as const, rigId: 611, passId: 3, recordSeq: 1, payload: {
        kind: RecordKind.CALIBRATION_ANCHOR as const, anchorEpoch: 9, scalePermille: 1000, zeroOffsetKg: 0,
        maxSectorLoadKg: 500_000, maxCrestSettleUm: 200_000 } },
      { revision: 2 as const, rigId: 611, passId: 3, recordSeq: 2, payload: {
        kind: RecordKind.SLEW_SECTOR_SWEEP as const, sweepDurationSec: 30, cells: [
          { sectorIndex: 12, rawDischargeKg: 20_000, inclinationMdeg: 1_000, driveTorqueNm: 0, crestSettleUm: 9_000 },
        ] } },
      { revision: 2 as const, rigId: 611, passId: 3, recordSeq: 3, payload: {
        kind: RecordKind.SLEW_SECTOR_SWEEP as const, sweepDurationSec: 30, cells: [
          { sectorIndex: 12, rawDischargeKg: 21_000, inclinationMdeg: 1_100, driveTorqueNm: 0, crestSettleUm: 9_500,
            measuredChannels: CHANNEL_RAW_DISCHARGE | CHANNEL_INCLINATION | CHANNEL_CREST_SETTLE },
        ] } },
      { revision: 2 as const, rigId: 611, passId: 3, recordSeq: 4, payload: {
        kind: RecordKind.PASS_SEAL_DIGEST as const, firstSweepSeq: 2, lastSweepSeq: 3, expectedSweepCount: 2,
        expectedCalibratedMassKg: 41_000, expectedPeakTorqueNm: 0,
        activeSectorMaskLo: 1 << 12, activeSectorMaskMid: 0, activeSectorMaskHi: 0 } },
    ];
    const ledger = new BenchKinematicsLedger();
    ledger.ingestScanResult("zero-vs-gap", scanTelemetryBuffer(encodeTelemetryArchive(records)));
    const gapList = ledger.listEvidenceGaps(611, 3);
    assert.equal(gapList.length, 1);
    assert.equal(gapList[0]?.sweepSeq, 3);
    assert.equal(gapList[0]?.channel, "DRIVE_TORQUE");

    const report = new PassAuditor().auditLedger(ledger);
    assert.equal(report.passes[0]?.status, "TORQUE_EVIDENCE_PENDING");
    assert.equal(report.passes[0]?.torqueGaps.length, 1);

    const sweep = ledger.getPassState(611, 3)?.sweeps.get(3);
    const outcome = ledger.submitTorqueSupplements("sub-sector12", [{
      rigId: 611, passId: 3, sweepSeq: 3, sectorIndex: 12, driveTorqueNm: 0,
      sourceCartridgeId: "zero-vs-gap", sourceStartOffset: sweep?.primaryStartOffset ?? 0,
      sourceEndOffset: sweep?.primaryEndOffset ?? 0, sourceRawSha256: sweep?.primaryRawSha256 ?? "",
    }]);
    assert.equal(outcome.status, "ACCEPTED");
    const healed = new PassAuditor().auditLedger(ledger);
    // 补测零扭矩合法：缺项已覆盖，封签峰值 0 与测量 0 一致。
    assert.equal(healed.passes[0]?.status, "SEALED_RELEASED");
    assert.equal(healed.passes[0]?.torqueEvidenceComplete, true);
  });

  it("v2 部分有效排料帧可无损保留；降级 SBR1 被拒绝，旧台交接只接收可完整表达的范围", () => {
    const fixture = buildPartialFixture();
    const partialArchive = encodeTelemetryArchive(fixture.records);
    const transcoder = new CapsuleTranscoder();
    const upgraded = transcoder.transcodeArchive(partialArchive, { targetRevision: 2 });
    assert.equal(upgraded.ok, true);
    assert.equal(upgraded.frameMappings.length, fixture.records.length);

    const downgraded = transcoder.transcodeArchive(partialArchive, { targetRevision: 1 });
    assert.equal(downgraded.ok, false);
    assert.equal(downgraded.rejectedRecords.some((r) => r.faultCode === "V1_UNREPRESENTABLE_PAYLOAD"), true);
    assert.equal(downgraded.outputBuffer.length, 0);

    const report = new PassAuditor().auditLedger(fixture.ledger);
    const sbr1 = buildSbr1HandoffArchive(fixture.ledger, report);
    assert.equal(sbr1.frameCount, 0);
    assert.equal(sbr1.excludedPasses.some((e) => e.pass === 7), true);
  });

  it("交接件自包含且新读端无需原工作库即可核对分项与补测归属，缺测及补测资料 ≤ 12 KiB", () => {
    const fixture = buildPartialFixture();
    fixture.ledger.submitTorqueSupplements("sub-for-handoff", fixture.gaps.map((g) => supplementFor(fixture.ledger, g.sweepSeq, g.sectorIndex, 950_000)));
    const report = new PassAuditor().auditLedger(fixture.ledger);
    const artifact = exportHandoffArtifact(report);
    const verification = verifyHandoffArtifact(artifact.gzip);
    assert.equal(verification.valid, true);
    assert.equal(verification.supplementCount, fixture.gaps.length);
    assert.equal(verification.supplementsAttachedToGaps, fixture.gaps.length);

    // 篡改补测归属：把补测锚到不存在的缺项，必须被新读端识破。
    const tampered = JSON.parse(artifact.json.toString("utf8"));
    tampered.passes[0].supplements[0][2] = 71;
    const tamperedGzip = gzipSync(Buffer.from(JSON.stringify(tampered)));
    assert.equal(verifyHandoffArtifact(tamperedGzip).valid, false);

    // 小规模合成：缺测+补测关联资料远低于 12 KiB。
    assert.equal(artifact.gzip.length <= 12 * 1024, true);
  });
});
