import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { encodeTelemetryArchive, encodeTelemetryFrame } from "../src/capsule/envelope.js";
import { scanChunkedBuffers, scanTelemetryBuffer } from "../src/capsule/streamScanner.js";
import { CapsuleTranscoder } from "../src/capsule/transcoder.js";
import { CartridgeJournalStore } from "../src/cartridge/journalStore.js";
import {
  buildSyntheticSealedPassRecords,
  craftDirtyPaddingFrame,
  craftSectorOutOfBoundsFrame,
  craftUnaryOverflowBombFrame,
  runDeterministicFuzzCampaign,
  splitIntoChunks,
} from "../src/fuzz/adversarialMutator.js";
import { RecordKind } from "../src/types/contracts.js";
import { buildSyntheticPartialTorquePass } from "../src/fuzz/adversarialMutator.js";
import { buildOldStationDelivery, exportHandoffArtifact, verifyHandoffArtifact } from "../src/cartridge/handoff.js";

interface PartialChannelAcceptanceOutcome {
  readonly sweepCount: number;
  readonly torqueGapCount: number;
  readonly pendingStatus: string;
  readonly healedStatus: string;
  readonly handoffValid: boolean;
  readonly handoffBytes: number;
  readonly oldStationAssociationBytes: number;
  readonly combinedBytesWithinBudget: boolean;
}

function runPartialChannelAcceptance(workDir: string): PartialChannelAcceptanceOutcome {
  const sweepCount = 1000;
  const gapSweeps = Array.from({ length: 20 }, (_, i) => i * 47 + 3).filter((v) => v < sweepCount);
  const built = buildSyntheticPartialTorquePass({
    rigId: 812, passId: 4, sweepCount, torqueGapSweeps: gapSweeps, sectorsPerSweep: 1,
  });
  const partialStoreDir = path.join(workDir, "partial-store");
  const store = CartridgeJournalStore.openOrRecover(partialStoreDir);
  store.ingestCartridge("partial-large", encodeTelemetryArchive(built.records));

  const pending = store.auditCurrentState();
  assert.equal(pending.passes[0]?.status, "TORQUE_EVIDENCE_PENDING");
  assert.equal(pending.passes[0]?.torqueGaps.length, built.torqueGapCoordinates.length);
  assert.equal(
    pending.passes[0]?.itemChecks.find((c) => c.item === "DISCHARGE_MASS")?.status,
    "CONFIRMED",
  );
  assert.equal(
    pending.passes[0]?.itemChecks.find((c) => c.item === "CREST_SETTLE")?.status,
    "CONFIRMED",
  );
  const ledger = store.getLedger();
  const supplements = built.torqueGapCoordinates.map((g) => {
    const sweep = ledger.getPassState(812, 4)?.sweeps.get(g.sweepSeq);
    assert.notEqual(sweep, undefined);
    return {
      rigId: 812, passId: 4, sweepSeq: g.sweepSeq, sectorIndex: g.sectorIndex, driveTorqueNm: 640_000,
      sourceCartridgeId: sweep?.primaryCartridgeId ?? "", sourceStartOffset: sweep?.primaryStartOffset ?? 0,
      sourceEndOffset: sweep?.primaryEndOffset ?? 0, sourceRawSha256: sweep?.primaryRawSha256 ?? "",
    };
  });
  const supplementOutcome = store.submitTorqueSupplements("accept-partial-supp", supplements);
  assert.equal(supplementOutcome.status, "ACCEPTED");
  const healed = store.auditCurrentState();
  assert.equal(healed.passes[0]?.status, "SEALED_RELEASED");

  const artifact = exportHandoffArtifact(pending);
  const verified = verifyHandoffArtifact(artifact.gzip);
  assert.equal(verified.valid, true);
  assert.equal(verified.supplementCount, 0);
  const healedArtifact = exportHandoffArtifact(healed);
  assert.equal(verifyHandoffArtifact(healedArtifact.gzip).valid, true);
  const oldDelivery = buildOldStationDelivery(ledger, pending);
  assert.equal(oldDelivery.sbr1.frameCount, 0);
  const combined = artifact.gzip.length + oldDelivery.associationGzip.length;
  const healedCombined = healedArtifact.gzip.length + buildOldStationDelivery(ledger, healed).associationGzip.length;
  assert.equal(combined <= 12 * 1024, true);
  assert.equal(healedCombined <= 12 * 1024, true);

  const reopened = CartridgeJournalStore.openOrRecover(partialStoreDir);
  assert.equal(reopened.auditCurrentState().passes[0]?.status, "SEALED_RELEASED");
  assert.equal(reopened.auditCurrentState().passes[0]?.supplements.length, supplements.length);

  return {
    sweepCount, torqueGapCount: built.torqueGapCoordinates.length,
    pendingStatus: pending.passes[0]?.status ?? "", healedStatus: healed.passes[0]?.status ?? "",
    handoffValid: verified.valid, handoffBytes: artifact.gzip.length,
    oldStationAssociationBytes: oldDelivery.associationGzip.length,
    combinedBytesWithinBudget: combined <= 12 * 1024 && healedCombined <= 12 * 1024,
  };
}

function runAcceptance(): void {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-acceptance-"));
  try {
    const store = CartridgeJournalStore.openOrRecover(workDir);
    const transcoder = new CapsuleTranscoder();

    const pass1V1 = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({
        revision: 1,
        rigId: 700,
        passId: 1,
        scalePermille: 1010,
        zeroOffsetKg: -100,
        includeTrim: true,
      }),
    );

    const relocationFrame = encodeTelemetryFrame({
      revision: 2,
      rigId: 700,
      passId: 2,
      recordSeq: 1,
      payload: {
        kind: RecordKind.STRIDE_RELOCATION,
        strideIndex: 1,
        stepDistanceDm: 195,
        pivotEastDm: 2800,
        pivotNorthDm: -950,
        headingDeg: 120,
        noteTag: "relocate-bench-east",
      },
    });
    const pass2Records = buildSyntheticSealedPassRecords({
      revision: 2,
      rigId: 700,
      passId: 2,
      startSeq: 2,
      fineSubGridPrecision: true,
    });
    const pass2Frames = pass2Records.map((r) => encodeTelemetryFrame(r));

    const adversarialCartridge = Buffer.concat([
      relocationFrame,
      craftUnaryOverflowBombFrame(),
      pass2Frames[0] ?? Buffer.alloc(0),
      craftSectorOutOfBoundsFrame(),
      pass2Frames[1] ?? Buffer.alloc(0),
      craftDirtyPaddingFrame(),
      ...pass2Frames.slice(2),
    ]);

    const wholeScan = scanTelemetryBuffer(adversarialCartridge, { recover: true });
    const byteByByteScan = scanChunkedBuffers(splitIntoChunks(adversarialCartridge, [1]), { recover: true });
    assert.equal(wholeScan.corruptSpans.length, 3);
    assert.deepEqual(
      wholeScan.corruptSpans.map((s) => s.faultCode),
      [
        "INNER_BITSTREAM_UNARY_OVERFLOW",
        "INNER_BITSTREAM_SECTOR_OOB",
        "INNER_BITSTREAM_DIRTY_PADDING",
      ],
    );
    assert.equal(byteByByteScan.frames.length, wholeScan.frames.length);
    assert.deepEqual(byteByByteScan.corruptSpans, wholeScan.corruptSpans);

    store.ingestCartridge("cart-01-sbr1", pass1V1);
    const upgradedPass1 = transcoder.transcodeArchive(pass1V1, {
      targetRevision: 2,
      attachProvenanceTagOnUpgrade: true,
    });
    assert.equal(upgradedPass1.ok, true);
    const replayReceipt = store.ingestCartridge("cart-01-sbr2-equiv", upgradedPass1.outputBuffer);
    assert.equal(replayReceipt.summary.crossRevisionEquivalentCount, 5);

    const advReceipt = store.ingestCartridge("cart-02-adversarial", adversarialCartridge);
    assert.equal(advReceipt.entry.corruptSpans.length, 3);

    const pass3Clean = buildSyntheticSealedPassRecords({ revision: 2, rigId: 700, passId: 3 });
    store.ingestCartridge("cart-03-clean", encodeTelemetryArchive(pass3Clean));
    const rogueConflictFrame = encodeTelemetryFrame({
      revision: 2,
      rigId: 700,
      passId: 3,
      recordSeq: 2,
      payload: {
        kind: RecordKind.SLEW_SECTOR_SWEEP,
        sweepDurationSec: 45,
        cells: [{ sectorIndex: 4, rawDischargeKg: 120_000, inclinationMdeg: 2_400, driveTorqueNm: 910_000, crestSettleUm: 24_000 }],
      },
    });
    store.ingestCartridge("cart-03-rogue", rogueConflictFrame);

    const cert1 = store.issueReleaseCertificate("accept-cert-p1", 700, 1);
    const cert2 = store.issueReleaseCertificate("accept-cert-p2", 700, 2);

    const reopened = CartridgeJournalStore.openOrRecover(workDir);
    assert.equal(reopened.verifyReleaseCertificate(cert1.certificateId).valid, true);
    assert.equal(reopened.verifyReleaseCertificate(cert2.certificateId).valid, true);

    const finalAudit = reopened.auditCurrentState();
    assert.equal(finalAudit.passes.find((p) => p.passId === 1)?.status, "SEALED_RELEASED");
    assert.equal(finalAudit.passes.find((p) => p.passId === 2)?.status, "SEALED_RELEASED");
    assert.equal(finalAudit.passes.find((p) => p.passId === 3)?.status, "QUARANTINED_CONFLICT");
    assert.equal(finalAudit.strides.length, 2);
    assert.equal(finalAudit.certifiedReleasedMassKg, cert1.calibratedMassKg + cert2.calibratedMassKg);

    const fuzzResult = runDeterministicFuzzCampaign({ seed: 20261211, iterations: 48 });
    assert.equal(fuzzResult.uncaughtExceptions, 0);
    assert.equal(fuzzResult.sentinelRecoveries, 48);
    assert.equal(fuzzResult.chunkEquivalencePasses, 48);

    const partialOutcome = runPartialChannelAcceptance(workDir);
    process.stdout.write(
      `${JSON.stringify({
        acceptance: "PASSED",
        certifiedReleasedMassKg: finalAudit.certifiedReleasedMassKg,
        quarantinedConflictMassKg: finalAudit.quarantinedConflictMassKg,
        isolatedCorruptSpans: finalAudit.corruptSpanTotal,
        verifiedCertificates: [cert1.certificateId, cert2.certificateId],
        fuzzIterations: fuzzResult.iterations,
        partialChannel: partialOutcome,
      }, null, 2)}\n`,
    );
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

runAcceptance();
