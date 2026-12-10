"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.runCli = runCli;
const node_fs_1 = require("node:fs");
const node_path_1 = require("node:path");
const fuzzCampaign_1 = require("../adversarial/fuzzCampaign");
const constants_1 = require("../protocol/constants");
const evidenceLedger_1 = require("../reconcile/evidenceLedger");
const frameCodec_1 = require("../wire/frameCodec");
const resyncScanner_1 = require("../wire/resyncScanner");
const upgrader_1 = require("../wire/upgrader");
const v1Compat_1 = require("../wire/v1Compat");
function readFlagValue(args, flag) {
    const idx = args.indexOf(flag);
    return idx === -1 || idx + 1 >= args.length ? undefined : args[idx + 1];
}
function runFixtureVerify(args) {
    const fixtureRel = readFlagValue(args, '--fixture');
    if (!fixtureRel) {
        process.stderr.write('缺少 --fixture <path> 参数\n');
        return 2;
    }
    const fixture = JSON.parse((0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), fixtureRel), 'utf8'));
    const v1Archive = (0, frameCodec_1.encodeArchive)(fixture.primaryV1Records, {
        containerVersion: 1, frameVersion: 1, compress: false,
        venueEpoch: fixture.venueMeta.venueEpoch, createdAtSec: fixture.venueMeta.createdAtSec,
    });
    const garbageAscii = Buffer.from(fixture.corruptSpliceScenario.injectedAsciiGarbage, 'utf8');
    const decoyCrcHeader = (0, fuzzCampaign_1.buildCraftedFrameWithValidCrcs)(Buffer.from('corrupt-inner-body', 'utf8'), {
        frameVersion: 2, compressed: false, declaredCompressedLength: 18, declaredUncompressedLength: 18,
    });
    decoyCrcHeader[decoyCrcHeader.byteLength - 2] ^= 0xff;
    const trailingFrames = fixture.corruptSpliceScenario.trailingV2Records.map((rec) => (0, frameCodec_1.encodeRecordFrame)(rec, { frameVersion: 2, compress: true }));
    const splicedStream = Buffer.concat([v1Archive, garbageAscii, decoyCrcHeader, ...trailingFrames]);
    const splicedScan = (0, resyncScanner_1.scanArchiveStream)(splicedStream, { resyncOnCorruption: true });
    if (splicedScan.frames.length !== fixture.expectedAssertions.recoveredFrameCountAfterSplice || splicedScan.resyncCount < 1) {
        process.stderr.write(`重同步恢复帧数不符合预期: ${splicedScan.frames.length}\n`);
        return 1;
    }
    const upgradeOutcome = (0, upgrader_1.upgradeArchiveToV2)(splicedStream, { allowBypassCorruptSpans: true, attachProvenanceTlv: true });
    if (!upgradeOutcome.manifest.logicalEquivalenceVerified || upgradeOutcome.manifest.bypassedSpans.length < 1) {
        process.stderr.write('v1->v2 离线格式升级逻辑等价校验未通过\n');
        return 1;
    }
    const ledger = new evidenceLedger_1.EvidenceLedger();
    ledger.ingestScanResult(splicedScan, 'raw-spliced-spool');
    ledger.ingestScanResult(splicedScan, 'exact-replay-spool');
    const preTamperSnap = ledger.ingestScanResult(upgradeOutcome.verifiedOutputScan, 'upgraded-v2-spool');
    const expectedExactDups = splicedScan.frames.length + fixture.corruptSpliceScenario.trailingV2Records.length;
    if (preTamperSnap.summary.confirmedDiscountCents !== fixture.expectedAssertions.expectedConfirmedDiscountCentsBeforeTamper ||
        preTamperSnap.summary.exactWireDuplicates !== expectedExactDups ||
        preTamperSnap.summary.crossVersionEquivDuplicates !== fixture.primaryV1Records.length) {
        process.stderr.write('跨版本重复收录与优惠核对金额不符合预期\n');
        return 1;
    }
    const tamperArchive = (0, frameCodec_1.encodeArchive)(fixture.tamperConflictRecords, { containerVersion: 2, frameVersion: 2, compress: true });
    const tamperScan = (0, resyncScanner_1.scanArchiveStream)(tamperArchive, { resyncOnCorruption: false });
    const finalSnap = ledger.ingestScanResult(tamperScan, 'tampered-late-spool');
    if (finalSnap.summary.confirmedDiscountCents !== fixture.expectedAssertions.expectedConfirmedDiscountCentsAfterTamper ||
        finalSnap.summary.frozenConflictStubs < 1 ||
        finalSnap.summary.unissuedStubAnomalies < 1) {
        process.stderr.write('篡改载荷冲突冻结或未发放票根拦截结果不符合预期\n');
        return 1;
    }
    const fuzzReport = (0, fuzzCampaign_1.runAdversarialCampaign)({
        seed: fixture.expectedAssertions.fuzzSeed,
        iterations: fixture.expectedAssertions.fuzzIterations,
        corpusRecords: fixture.primaryV1Records,
    });
    if (!fuzzReport.allInvariantsHeld) {
        process.stderr.write(`确定性对抗回归出现违例: ${JSON.stringify(fuzzReport.violations)}\n`);
        return 1;
    }
    process.stdout.write(`${JSON.stringify({
        status: 'verified',
        recoveredFrames: splicedScan.frames.length,
        resyncRecoveries: splicedScan.resyncCount,
        decoysRejected: splicedScan.decoyCandidatesRejected,
        upgradedV1Frames: upgradeOutcome.manifest.v1FramesUpgraded,
        bypassedCorruptBytes: upgradeOutcome.manifest.totalBypassedBytes,
        ledgerSummary: finalSnap.summary,
        fuzzCampaign: {
            seed: fuzzReport.seed,
            iterations: fuzzReport.iterations,
            sentinelChecksPassed: fuzzReport.sentinelChecksPassed,
            allInvariantsHeld: fuzzReport.allInvariantsHeld,
        },
    }, null, 2)}\n`);
    return 0;
}
function runInspect(args) {
    const inputRel = readFlagValue(args, '--input');
    if (!inputRel) {
        process.stderr.write('缺少 --input <archive.svar> 参数\n');
        return 2;
    }
    const raw = (0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), inputRel));
    const scan = (0, resyncScanner_1.scanArchiveStream)(raw, { resyncOnCorruption: !args.includes('--no-resync') });
    const ledger = (0, evidenceLedger_1.reconcileScannedFrames)(scan, inputRel);
    process.stdout.write(`${JSON.stringify({
        archiveSha256: scan.archiveSha256, totalBytes: scan.totalBytes, isClean: scan.isClean,
        frameCount: scan.frames.length, resyncCount: scan.resyncCount,
        corruptSpans: scan.corruptSpans, reconciliation: ledger.summary,
    }, null, 2)}\n`);
    return 0;
}
function runUpgrade(args) {
    const inputRel = readFlagValue(args, '--input');
    const outputRel = readFlagValue(args, '--output');
    if (!inputRel || !outputRel) {
        process.stderr.write('用法: upgrade --input <src.svar> --output <dst.svar>\n');
        return 2;
    }
    const raw = (0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), inputRel));
    const outcome = (0, upgrader_1.upgradeArchiveToV2)(raw, { allowBypassCorruptSpans: true });
    (0, node_fs_1.writeFileSync)((0, node_path_1.resolve)(process.cwd(), outputRel), outcome.upgradedBuffer);
    process.stdout.write(`${JSON.stringify(outcome.manifest, null, 2)}\n`);
    return 0;
}
function runFuzzCheck(args) {
    const seed = Number.parseInt(readFlagValue(args, '--seed') ?? '20261210', 10);
    const iterations = Number.parseInt(readFlagValue(args, '--iterations') ?? '88', 10);
    const maxTlvDepth = readFlagValue(args, '--max-depth');
    const maxTlvNodes = readFlagValue(args, '--max-nodes');
    if (!Number.isInteger(seed) || !Number.isInteger(iterations) || iterations < 1) {
        process.stderr.write('种子与迭代次数必须为有效整数\n');
        return 2;
    }
    const budget = {
        ...(maxTlvDepth !== undefined ? { maxTlvDepth: Number.parseInt(maxTlvDepth, 10) } : {}),
        ...(maxTlvNodes !== undefined ? { maxTlvNodes: Number.parseInt(maxTlvNodes, 10) } : {}),
    };
    if ((maxTlvDepth !== undefined && (!Number.isInteger(budget.maxTlvDepth) || (budget.maxTlvDepth ?? 0) < 1))
        || (maxTlvNodes !== undefined && (!Number.isInteger(budget.maxTlvNodes) || (budget.maxTlvNodes ?? 0) < 1))) {
        process.stderr.write('TLV 深度/节点预算必须为正整数\n');
        return 2;
    }
    const report = (0, fuzzCampaign_1.runAdversarialCampaign)({ seed, iterations, budget });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.allInvariantsHeld ? 0 : 1;
}
function readBudgetFlags(args) {
    const depth = readFlagValue(args, '--max-depth');
    const nodes = readFlagValue(args, '--max-nodes');
    return {
        ...(depth !== undefined ? { maxTlvDepth: Number.parseInt(depth, 10) } : {}),
        ...(nodes !== undefined ? { maxTlvNodes: Number.parseInt(nodes, 10) } : {}),
    };
}
/**
 * 受控 v1 兼容导出：
 *   默认严格模式，遇到 critical 帧拒收；
 *   --allow-critical-contract 时输出 <output> 与 <output>.v1contract.json 契约清单。
 */
function runExportV1(args) {
    const inputRel = readFlagValue(args, '--input');
    const outputRel = readFlagValue(args, '--output');
    if (!inputRel || !outputRel) {
        process.stderr.write('用法: export-v1 --input <v2.svar> --output <v1.svar> [--allow-critical-contract] [--max-depth N] [--max-nodes N]\n');
        return 2;
    }
    const allowCriticalContract = args.includes('--allow-critical-contract');
    const raw = (0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), inputRel));
    try {
        const projection = (0, v1Compat_1.projectV2ArchiveToV1)(raw, {
            allowCriticalContractExport: allowCriticalContract,
            budget: readBudgetFlags(args),
        });
        (0, node_fs_1.writeFileSync)((0, node_path_1.resolve)(process.cwd(), outputRel), projection.projectedBuffer);
        if (projection.contract) {
            (0, node_fs_1.writeFileSync)((0, node_path_1.resolve)(process.cwd(), `${outputRel}.v1contract.json`), `${JSON.stringify(projection.contract, null, 2)}\n`);
        }
        process.stdout.write(`${JSON.stringify({
            status: 'exported',
            strictMode: projection.strictMode,
            primaryFrameCount: projection.primaryFrameCount,
            criticalFramesProjected: projection.criticalFramesProjected,
            ancillaryOnlyFramesProjected: projection.ancillaryOnlyFramesProjected,
            criticalRestrictionsPreserved: projection.criticalRestrictionsPreserved,
            contractWritten: projection.contract !== null,
            diagnostics: projection.diagnostics,
        }, null, 2)}\n`);
        return 0;
    }
    catch (err) {
        process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
        return 1;
    }
}
/** 使用契约清单将受控 v1 归档回升为 v2，并逐帧核验 critical 限制未被篡改。 */
function runRehydrateV1(args) {
    const inputRel = readFlagValue(args, '--input');
    const contractRel = readFlagValue(args, '--contract');
    const outputRel = readFlagValue(args, '--output');
    if (!inputRel || !contractRel || !outputRel) {
        process.stderr.write('用法: rehydrate-v1 --input <v1.svar> --contract <v1contract.json> --output <v2.svar>\n');
        return 2;
    }
    try {
        const raw = (0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), inputRel));
        const contract = JSON.parse((0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), contractRel), 'utf8'));
        const result = (0, v1Compat_1.rehydrateV1CompatArchive)(raw, contract, { budget: readBudgetFlags(args) });
        (0, node_fs_1.writeFileSync)((0, node_path_1.resolve)(process.cwd(), outputRel), result.rehydratedBuffer);
        process.stdout.write(`${JSON.stringify({
            status: 'rehydrated',
            frameCount: result.rehydratedScan.frames.length,
            verifiedBindings: result.verifiedBindings,
            criticalNodesRestored: result.criticalNodesRestored,
        }, null, 2)}\n`);
        return 0;
    }
    catch (err) {
        process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
        return 1;
    }
}
/** 汇总每帧 TLV 深度、节点数与 critical 分级，供现场终端核对扩展布局。 */
function runTlvInspect(args) {
    const inputRel = readFlagValue(args, '--input');
    if (!inputRel) {
        process.stderr.write('用法: tlv-inspect --input <archive.svar>\n');
        return 2;
    }
    const raw = (0, node_fs_1.readFileSync)((0, node_path_1.resolve)(process.cwd(), inputRel));
    const scan = (0, resyncScanner_1.scanArchiveStream)(raw, { resyncOnCorruption: true, budget: readBudgetFlags(args) });
    const budget = (0, constants_1.resolveDecodeBudget)(readBudgetFlags(args));
    const frames = scan.frames.map((frame) => ({
        frameIndex: frame.frameIndex,
        boothId: frame.record.boothId,
        recordSeq: frame.record.recordSeq,
        frameVersion: frame.frameVersion,
        logicalDigest: frame.logicalDigest,
        tlvDepth: (0, constants_1.tlvTreeDepth)(frame.record.extensions),
        tlvNodes: frame.record.extensions ? countNodes(frame.record.extensions) : 0,
        criticalNodes: (0, constants_1.collectCriticalTlvNodes)(frame.record.extensions),
        hasCriticalRestrictions: (0, constants_1.hasCriticalExtensions)(frame.record),
    }));
    process.stdout.write(`${JSON.stringify({
        archiveSha256: scan.archiveSha256,
        isClean: scan.isClean,
        budget: { maxTlvDepth: budget.maxTlvDepth, maxTlvNodes: budget.maxTlvNodes },
        frames,
        corruptSpans: scan.corruptSpans,
    }, null, 2)}\n`);
    return 0;
}
function countNodes(entries) {
    let count = 0;
    const stack = [entries];
    while (stack.length > 0) {
        for (const entry of stack.pop()) {
            count += 1;
            if ((0, constants_1.isCompositeTlvEntry)(entry))
                stack.push(entry.children);
        }
    }
    return count;
}
function runCli(argv) {
    const [subcommand, ...rest] = argv;
    switch (subcommand) {
        case 'fixture-verify': return runFixtureVerify(rest);
        case 'inspect': return runInspect(rest);
        case 'upgrade': return runUpgrade(rest);
        case 'fuzz-check': return runFuzzCheck(rest);
        case 'export-v1': return runExportV1(rest);
        case 'rehydrate-v1': return runRehydrateV1(rest);
        case 'tlv-inspect': return runTlvInspect(rest);
        default:
            process.stderr.write('可用子命令: fixture-verify | inspect | upgrade | fuzz-check | export-v1 | rehydrate-v1 | tlv-inspect\n');
            return 2;
    }
}
if (require.main === module) {
    process.exitCode = runCli(process.argv.slice(2));
}
