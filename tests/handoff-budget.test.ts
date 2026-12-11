import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { BenchKinematicsLedger, TorqueSupplementMeasurement, TorqueSupplementOutcome } from "../src/bench/kinematicsLedger.js";
import { PassAuditor } from "../src/bench/passAuditor.js";
import { encodeTelemetryArchive } from "../src/capsule/envelope.js";
import { scanTelemetryBuffer } from "../src/capsule/streamScanner.js";
import {
  buildOldStationDelivery, exportHandoffArtifact, verifyHandoffArtifact,
} from "../src/cartridge/handoff.js";
import { CartridgeJournalStore, JournalIntegrityError } from "../src/cartridge/journalStore.js";
import { buildSyntheticPartialTorquePass, buildSyntheticSealedPassRecords } from "../src/fuzz/adversarialMutator.js";
import { sha256Hex } from "../src/types/contracts.js";

const SWEEP_COUNT = 1000;
const GAP_SWEEPS = Array.from({ length: 20 }, (_, i) => i * 47 + 3).filter((v) => v < SWEEP_COUNT);
const BUDGET_BYTES = 12 * 1024;

function buildLargeCartridge(): {
  readonly records: ReturnType<typeof buildSyntheticPartialTorquePass>["records"];
  readonly gaps: ReturnType<typeof buildSyntheticPartialTorquePass>["torqueGapCoordinates"];
  readonly bytes: Buffer;
} {
  const build = buildSyntheticPartialTorquePass({
    rigId: 812, passId: 4, sweepCount: SWEEP_COUNT, torqueGapSweeps: GAP_SWEEPS, sectorsPerSweep: 1,
  });
  return { records: build.records, gaps: build.torqueGapCoordinates, bytes: encodeTelemetryArchive(build.records) };
}

function supplement(ledger: BenchKinematicsLedger, sweepSeq: number, sectorIndex: number): TorqueSupplementMeasurement {
  const sweep = ledger.getPassState(812, 4)?.sweeps.get(sweepSeq);
  assert.notEqual(sweep, undefined);
  return {
    rigId: 812, passId: 4, sweepSeq, sectorIndex, driveTorqueNm: 640_000,
    sourceCartridgeId: sweep?.primaryCartridgeId ?? "", sourceStartOffset: sweep?.primaryStartOffset ?? 0,
    sourceEndOffset: sweep?.primaryEndOffset ?? 0, sourceRawSha256: sweep?.primaryRawSha256 ?? "",
  };
}

describe("一千条排料、二十次扭矩缺测的本地合成卡带交接预算", () => {
  it("新台与旧台交付中的缺测及补测关联资料合计不超过 12 KiB", () => {
    const large = buildLargeCartridge();
    const scan = scanTelemetryBuffer(large.bytes);
    assert.equal(scan.frames.length, SWEEP_COUNT + 2);
    assert.equal(large.gaps.length, GAP_SWEEPS.length);
    const ledger = new BenchKinematicsLedger();
    ledger.ingestScanResult("large-partial", scan);

    const pendingReport = new PassAuditor().auditLedger(ledger);
    assert.equal(pendingReport.passes[0]?.status, "TORQUE_EVIDENCE_PENDING");
    assert.equal(pendingReport.passes[0]?.torqueGaps.length, GAP_SWEEPS.length);
    assert.equal(pendingReport.passes[0]?.dischargeEvidenceComplete, true);

    // 无补测时先量一次交付体积。
    const pendingArtifact = exportHandoffArtifact(pendingReport);
    const pendingOld = buildOldStationDelivery(ledger, pendingReport);
    assert.equal(verifyHandoffArtifact(pendingArtifact.gzip).valid, true);
    assert.equal(pendingOld.sbr1.frameCount, 0);
    assert.equal(pendingOld.association.excluded.length, 1);
    const pendingTotal = pendingArtifact.gzip.length + pendingOld.associationGzip.length;

    // 补测覆盖全部缺项后再次交付。
    const outcome = ledger.submitTorqueSupplements("large-supp", large.gaps.map((g) => supplement(ledger, g.sweepSeq, g.sectorIndex)));
    assert.equal(outcome.status, "ACCEPTED");
    assert.equal(outcome.acceptedCount, GAP_SWEEPS.length);
    const healedReport = new PassAuditor().auditLedger(ledger);
    assert.equal(healedReport.passes[0]?.status, "SEALED_RELEASED");
    assert.equal(healedReport.passes[0]?.torqueEvidenceComplete, true);
    assert.equal(healedReport.certifiedReleasedMassKg > 0, true);

    const healedArtifact = exportHandoffArtifact(healedReport);
    const verified = verifyHandoffArtifact(healedArtifact.gzip);
    assert.equal(verified.valid, true);
    assert.equal(verified.gapCount, GAP_SWEEPS.length);
    assert.equal(verified.supplementCount, GAP_SWEEPS.length);
    assert.equal(verified.supplementsAttachedToGaps, GAP_SWEEPS.length);
    const healedOld = buildOldStationDelivery(ledger, healedReport);
    // 旧台 SBR1 帧内仍无扭矩测量，补测无法进入定长格网：整趟排除并随附关联资料。
    assert.equal(healedOld.sbr1.frameCount, 0);
    assert.equal(healedOld.association.excluded.length, 1);
    assert.equal(healedOld.association.excluded[0]?.supplements.length, GAP_SWEEPS.length);

    const healedTotal = healedArtifact.gzip.length + healedOld.associationGzip.length;
    assert.equal(pendingTotal <= BUDGET_BYTES, true, `新台+旧台待核交付 ${pendingTotal}B 超预算`);
    assert.equal(healedTotal <= BUDGET_BYTES, true, `新台+旧台补齐交付 ${healedTotal}B 超预算`);
  });

  it("补齐后旧台仍不可表达的趟次随附关联资料保留缺测与补测归属", () => {
    const large = buildLargeCartridge();
    const ledger = new BenchKinematicsLedger();
    ledger.ingestScanResult("large-partial", scanTelemetryBuffer(large.bytes));
    ledger.submitTorqueSupplements("assoc-supp", large.gaps.map((g) => supplement(ledger, g.sweepSeq, g.sectorIndex)));
    const report = new PassAuditor().auditLedger(ledger);
    const delivery = buildOldStationDelivery(ledger, report);
    assert.equal(delivery.sbr1.frameCount, 0);
    // 放行后原缺测仍作为证据历史保留在关联资料里，不被抹掉。
    assert.equal(delivery.association.excluded.length, 1);
    assert.equal(delivery.association.excluded[0]?.gaps.length, GAP_SWEEPS.length);
    assert.equal(delivery.association.excluded[0]?.supplements.length, GAP_SWEEPS.length);
    assert.equal(delivery.association.provenance.length > 0, true);
  });

  it("补测受理可跨进程重放，重启后放行与补测归属不变", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-supp-replay-"));
    try {
      const large = buildLargeCartridge();
      const store = CartridgeJournalStore.openOrRecover(dir);
      store.ingestCartridge("large-partial", large.bytes);
      const ledger = store.getLedger();
      const supplements = large.gaps.map((g) => supplement(ledger, g.sweepSeq, g.sectorIndex));
      store.submitTorqueSupplements("replay-supp", supplements);
      const before = store.auditCurrentState();
      assert.equal(before.passes[0]?.status, "SEALED_RELEASED");
      const cert = store.issueReleaseCertificate("large-cert", 812, 4);
      assert.equal(cert.torqueEvidenceComplete, true);

      const reopened = CartridgeJournalStore.openOrRecover(dir);
      const after = reopened.auditCurrentState();
      assert.equal(after.passes[0]?.status, "SEALED_RELEASED");
      assert.equal(after.passes[0]?.supplements.length, GAP_SWEEPS.length);
      const verified = reopened.verifyReleaseCertificate("large-cert");
      assert.equal(verified.valid, true);
      const handoff = verifyHandoffArtifact(exportHandoffArtifact(after).gzip);
      assert.equal(handoff.valid, true);
      assert.equal(handoff.supplementCount, GAP_SWEEPS.length);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("补测与既有证据冲突时整批拒绝，且不改变已出具的分项核查结论", () => {    const large = buildLargeCartridge();
    const ledger = new BenchKinematicsLedger();
    ledger.ingestScanResult("large-partial", scanTelemetryBuffer(large.bytes));
    // 一半缺项指向真实缺项，另一半指向已有效通道：整批拒绝，不留下半补状态。
    const wrongHalf = large.gaps.slice(0, 10).map((g) => supplement(ledger, g.sweepSeq, g.sectorIndex));
    const validSectorSweep = 2;
    const validCell = ledger.getPassState(812, 4)?.sweeps.get(validSectorSweep)?.payload.cells[0];
    const wrongTarget = {
      rigId: 812, passId: 4, sweepSeq: validSectorSweep, sectorIndex: validCell?.sectorIndex ?? 0, driveTorqueNm: 640_000,
      sourceCartridgeId: ledger.getPassState(812, 4)?.sweeps.get(validSectorSweep)?.primaryCartridgeId ?? "",
      sourceStartOffset: ledger.getPassState(812, 4)?.sweeps.get(validSectorSweep)?.primaryStartOffset ?? 0,
      sourceEndOffset: ledger.getPassState(812, 4)?.sweeps.get(validSectorSweep)?.primaryEndOffset ?? 0,
      sourceRawSha256: ledger.getPassState(812, 4)?.sweeps.get(validSectorSweep)?.primaryRawSha256 ?? "",
    };
    const accepted: TorqueSupplementOutcome = ledger.submitTorqueSupplements("half-mixed", [...wrongHalf, wrongTarget]);
    assert.equal(accepted.status, "REJECTED_ATOMIC");
    assert.equal(accepted.rejected.some((r) => r.reasonCode === "TARGET_CHANNEL_PRESENT"), true);

    // 早先已发的分项结论仍可用当时证据解释：排料/沉降仍为已确认。
    const report = new PassAuditor().auditLedger(ledger);
    assert.equal(report.passes[0]?.itemChecks.find((c) => c.item === "DISCHARGE_MASS")?.status, "CONFIRMED");
    assert.equal(report.passes[0]?.itemChecks.find((c) => c.item === "CREST_SETTLE")?.status, "CONFIRMED");
    assert.equal(report.passes[0]?.itemChecks.find((c) => c.item === "DRIVE_TORQUE")?.status, "PENDING_EVIDENCE");
    assert.equal(report.passes[0]?.supplements.length, 0);
  });
});

describe("旧版清单兼容与补测重放", () => {
  it("旧 schemaVersion=1 清单可升级读取，旧凭据按当时证据复验且不误判为伪造", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-legacy-manifest-"));
    try {
      const store = CartridgeJournalStore.openOrRecover(dir);
      const archive = encodeTelemetryArchive(
        buildSyntheticSealedPassRecords({ revision: 2, rigId: 33, passId: 2 }),
      );
      store.ingestCartridge("legacy-cart", archive);
      const legacyCert = store.issueReleaseCertificate("legacy-cert", 33, 2);

      // 把清单降级为旧 schema：凭据去掉分项/补测字段，并按旧摘要公式重签清单。
      const manifestPath = path.join(dir, "manifest.json");
      const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      const legacyCertificates = manifest.certificates.map((c: Record<string, unknown>) => {
        const legacyBody = {
          certificateId: c["certificateId"], rigId: c["rigId"], passId: c["passId"],
          strideCoordinate: c["strideCoordinate"], calibratedMassKg: c["calibratedMassKg"],
          peakTorqueNm: c["peakTorqueNm"], sweepCount: c["sweepCount"], frameSlices: c["frameSlices"],
        };
        return { ...legacyBody, certificateDigest: sha256Hex(JSON.stringify(legacyBody)) };
      });
      const legacyManifest = {
        schemaVersion: 1, entries: manifest.entries, certificates: legacyCertificates,
        manifestBodySha256: sha256Hex(JSON.stringify({ schemaVersion: 1, entries: manifest.entries, certificates: legacyCertificates })),
      };
      fs.writeFileSync(manifestPath, JSON.stringify(legacyManifest));

      const reopened = CartridgeJournalStore.openOrRecover(dir);
      const verified = reopened.verifyReleaseCertificate(legacyCert.certificateId);
      assert.equal(verified.valid, true);
      assert.equal(verified.verifiedFrameCount, legacyCert.frameSlices.length);
      assert.equal(reopened.auditCurrentState().passes[0]?.status, "SEALED_RELEASED");
      // 升级后的清单已是新 schema，并保留补测列表。
      const upgradedManifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      assert.equal(upgradedManifest.schemaVersion, 2);
      assert.deepEqual(upgradedManifest.supplements, []);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("缺测趟次的凭据签发与拒收批次持久化", () => {
  it("扭矩缺测未补齐时拒绝签发试车放行凭据，补齐后可签发并在重启后复验", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-cert-gate-"));
    try {
      const large = buildLargeCartridge();
      const store = CartridgeJournalStore.openOrRecover(dir);
      store.ingestCartridge("gate-partial", large.bytes);
      assert.throws(
        () => store.issueReleaseCertificate("too-early", 812, 4),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
      );

      // 一批混入原本已有效通道的补测：整批拒绝。
      const ledger = store.getLedger();
      const mixed = large.gaps.slice(0, 5).map((g) => supplement(ledger, g.sweepSeq, g.sectorIndex));
      const sweep = ledger.getPassState(812, 4)?.sweeps.get(2);
      const validCell = sweep?.payload.cells[0];
      mixed.push({
        rigId: 812, passId: 4, sweepSeq: 2, sectorIndex: validCell?.sectorIndex ?? 0, driveTorqueNm: 700_000,
        sourceCartridgeId: sweep?.primaryCartridgeId ?? "", sourceStartOffset: sweep?.primaryStartOffset ?? 0,
        sourceEndOffset: sweep?.primaryEndOffset ?? 0, sourceRawSha256: sweep?.primaryRawSha256 ?? "",
      });
      const mixedOutcome = store.submitTorqueSupplements("mixed-batch", mixed);
      assert.equal(mixedOutcome.status, "REJECTED_ATOMIC");

      const reopened = CartridgeJournalStore.openOrRecover(dir);
      const replay = reopened.submitTorqueSupplements("mixed-batch", mixed);
      assert.equal(replay.status, "REJECTED_ATOMIC");
      assert.equal(replay.rejected[0]?.reasonCode, "DUPLICATE_SUBMISSION");
      assert.equal(reopened.auditCurrentState().passes[0]?.status, "TORQUE_EVIDENCE_PENDING");

      const full = large.gaps.map((g) => supplement(reopened.getLedger(), g.sweepSeq, g.sectorIndex));
      assert.equal(reopened.submitTorqueSupplements("full-batch", full).status, "ACCEPTED");
      const cert = reopened.issueReleaseCertificate("gate-cert", 812, 4);
      assert.equal(cert.torqueEvidenceComplete, true);
      assert.equal(cert.itemChecks.find((c) => c.item === "DRIVE_TORQUE")?.status, "CONFIRMED");
      const reopenedAgain = CartridgeJournalStore.openOrRecover(dir);
      assert.equal(reopenedAgain.verifyReleaseCertificate("gate-cert").valid, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
