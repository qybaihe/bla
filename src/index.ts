export { BLA_IDENTITY, REA_INTERNAL_LIMITS } from "./identity.js";
export * from "./core/types.js";
export { SeededPrng, deriveSeedLabel } from "./core/prng.js";
export { detectArtifactFormat } from "./core/detector.js";
export { estimateAgentReverseEngineeringCosts } from "./core/token-estimator.js";
export { generateChaffPayloads, type ChaffPayload } from "./shields/chaff/chaff-generator.js";
export {
  generateJsTarpitAndBudgetBreaker,
  generatePythonTarpit,
  type TarpitGenerationResult,
} from "./shields/tarpit/tarpit-generator.js";
export {
  generateRuntimeDeceptionSnippet,
} from "./shields/runtime/runtime-shield.js";
export {
  generateShadowHeapChurnShield,
  encodeSplitShareString,
  generateSplitShareRuntimeHelper,
  type ShadowHeapChurnShieldResult,
  type SplitShareEncodedString,
} from "./shields/runtime/memory-diff-shield.js";
export {
  transformJavaScriptWithBlaShield,
  InvalidJavaScriptCarrierError,
  inferJsLoaderFromPath,
  inferJsCarrierFromPath,
  collectEsmExportedSymbols,
  jsModuleHasHoistedDependencyGraph,
  type JsCarrierType,
  type JsLoaderType,
  type JsTransformOptions,
  type JsShieldTransformResult,
} from "./shields/javascript/ast-shield.js";
export { generateHoneySourceMap, type HoneySourceMap } from "./shields/formats/sourcemap.js";
export {
  UnsupportedAsarError,
  validateAsarBuffer,
  validateAsarProtectionInput,
  unpackAsarBuffer,
  packAsarBuffer,
  type VirtualAsarFile,
  type AsarHeaderNode,
  type AsarValidationOptions,
} from "./shields/formats/asar.js";
export {
  UnsupportedElectronFuseContextError,
  inspectElectronFusesBuffer,
  inspectElectronFusesInBuffer,
  hardenElectronFusesWithContext,
  hardenAndOverflowElectronFuses,
  type ElectronFuseStatus,
  type ElectronFuseInspectionResult,
  type ElectronFuseInspectionSummary,
  type ElectronHardeningContext,
  type ElectronHardeningReport,
} from "./shields/formats/electron-fuses.js";
export {
  inspectWasmBinary,
  protectWasmBinary,
  injectWasmBytecodeFlowerInstructions,
  type WasmBytecodeFlowerResult,
} from "./shields/formats/wasm.js";
export {
  comparePolymorphArtifacts,
  POLYMORPH_REPORT_SCHEMA,
} from "./engine/polymorph-report.js";
export type {
  PolymorphReport,
  PolymorphReportOptions,
  PolymorphExpectMode,
  FilePairMetric,
} from "./engine/polymorph-report.js";
export {
  encryptStrings,
  ENCRYPT_STRINGS_SCHEMA,
  buildKeystream,
  deriveEntryKeystream,
  xorEncodeToBytes,
  xorDecodeBytes,
} from "./engine/encrypt-strings.js";
export type {
  EncryptStringsOptions,
  EncryptStringsReport,
  EncryptStringsFileResult,
} from "./engine/encrypt-strings.js";
export {
  applyBindScope,
  buildBindScopeContract,
  buildBindScopeRuntimeSnippet,
  validateBindScopeContract,
  lintBindScopeFile,
  discoverAndLintBindScope,
  bindScopeRefuseMessage,
  hostMatchesBindDomain,
  evaluateBindHost,
  evaluateBindTime,
  BIND_SCOPE_SCHEMA,
  BIND_SCOPE_FILE_NAME,
  BIND_SCOPE_RUNTIME_MARKER,
} from "./engine/bind-scope.js";
export type {
  BindScopeContract,
  BindScopeLintReport,
  BindScopeApplyOptions,
  BindScopeApplyReport,
  BindScopeRefuseReason,
} from "./engine/bind-scope.js";
export {
  lintPlaintextSecretsSource,
  lintPlaintextSecretsFile,
  discoverAndLintPlaintextSecrets,
  plaintextSecretRefuseMessage,
  intensityEnforcesPlaintextSecretRefusal,
  shannonEntropy,
  classifySensitiveLiteral,
  extractStringLiterals,
  PLAINTEXT_SECRET_SCHEMA,
} from "./engine/plaintext-secret-lint.js";
export type {
  PlaintextSecretFinding,
  PlaintextSecretReport,
  PlaintextSecretFindingId,
  PlaintextSecretSeverity,
} from "./engine/plaintext-secret-lint.js";
export {
  InvalidPythonSourceError,
  findPythonPrologueInsertionOffset,
  protectPythonSource,
  inspectPythonPyc,
  protectPythonPycBuffer,
  type PythonPrologueAnalysis,
} from "./shields/formats/python.js";
export {
  InvalidNativeBinaryError,
  validateElfLayout,
  validateElf64Layout,
  inspectNativeBinary,
  protectNativeBinary,
  detectNativeEofAppendHazard,
  detectNativePacker,
  detectNativePackerInFile,
  buildDecoyRustAuditablePayload,
  type Elf64LayoutSummary,
  type NativeEofAppendHazard,
  type NativePackerSignature,
} from "./shields/formats/native.js";
export {
  BUN_TRAILER,
  detectBunStandaloneGraph,
  generateBunStandaloneDecoyGraph,
  serializeBunModuleGraph,
  type BunCarrierDetection,
  type BunDecoyGraphResult,
  type BunDecoyModule,
} from "./shields/formats/bun-standalone.js";
export {
  emitCompileTimeNativeHeader,
  type NativeHeaderLanguage,
  type EmittedNativeHeader,
} from "./shields/formats/headers.js";
export {
  SqliteWalConsistencyError,
  DEFAULT_SQLITE_SENSITIVITY_POLICY,
  validateSqliteFileInput,
  validateSqliteStandaloneBuffer,
  evaluateSqliteSensitivityPolicy,
  minimizeSqliteDatabaseBuffer,
  inspectSqliteBuffer,
  protectSqliteBuffer,
  buildSampleSqliteDatabase,
  type SqliteInspectionSummary,
  type SqliteTrapMode,
  type SqliteSensitivityRule,
  type SqliteSensitivityPolicy,
  type SqliteSensitiveColumnFinding,
  type SqlitePolicyEvaluationReport,
} from "./shields/formats/sqlite.js";
export {
  buildSafetensorsBuffer,
  validateSafetensorsBuffer,
  InvalidSafetensorsError,
  inspectModelBuffer,
  protectSafetensorsBuffer,
  protectGgufBuffer,
  type ModelInspectionSummary,
} from "./shields/formats/model.js";
export {
  parseGgufLayout,
  rebuildGguf,
  encodeGgufString,
  encodeGgufStringKv,
  readGgufStringKv,
  GGUF_DEFAULT_ALIGNMENT,
  GGUF_TYPE_STRING,
  GGUF_TYPE_ARRAY,
  GGUF_TYPE_UINT32,
  type GgufLayout,
  type GgufKvEntry,
  type GgufRebuildOptions,
} from "./shields/formats/gguf-layout.js";

export {
  inspectAndroidDex,
  protectAndroidDexBuffer,
  protectIl2cppMetadataBuffer,
} from "./shields/formats/mobile-game.js";
export {
  generateAndroidR8Counter,
  buildJniDecoyElf64,
  buildJniExportNames,
  mangleJniIdentifier,
  type AndroidR8CounterResult,
} from "./shields/formats/android-r8.js";
export {
  generateAndroidManifestCounter,
  type AndroidManifestCounterResult,
} from "./shields/formats/android-manifest.js";
export {
  UnsupportedArchiveError,
  UnsupportedApkProtectionError,
  readZipEntries,
  writeZipArchive,
  protectZipOrApkBuffer,
} from "./shields/formats/archive.js";
export {
  blaRollupPlugin,
  blaVitePlugin,
  BlaWebpackPlugin,
  blaEsbuildPlugin,
  type BlaBundlerPluginOptions,
} from "./bundler/index.js";
export { auditTarget } from "./engine/auditor.js";
export { protectTarget } from "./engine/protector.js";
export { verifyTarget } from "./engine/verifier.js";
export type { VerifyTargetOptions } from "./engine/verifier.js";
export {
  applyDefenseScoreHonesty,
  collectDefenseScoreGaps,
  DEFENSE_SCORE_DISCLAIMER,
  formatDefenseScoreGapAnnotation,
} from "./engine/defense-score-honesty.js";
export type {
  DefenseScoreGap,
  DefenseScoreGapId,
  DefenseScoreHonesty,
  DefenseScoreHonestyInput,
} from "./engine/defense-score-honesty.js";
export {
  defendTarget,
  type OneClickDefenseOptions,
  type OneClickDefenseReport,
  type OneClickDefenseStageSummary,
} from "./engine/defender.js";
export { runShowcaseBenchmark } from "./engine/benchmark.js";
export {
  discoverHardenableArtifacts,
  discoverHardenTargets,
  hardenProject,
  hardenProjectAsync,
  formatHardenProjectReport,
  BLA_BUILD_OUTPUT_DIR_NAMES,
  DEFAULT_SMOKE_TIMEOUT_MS,
  MAX_SMOKE_TIMEOUT_MS,
  parseSmokeCommand,
  type HardenProjectOptions,
  type HardenProjectReport,
  type HardenProgressEvent,
  type HardenProgressPhase,
  type HardenArtifactSummary,
  type DiscoveredArtifact,
  type HardenDiscoveryResult,
  type AgentWeaveAssessment,
} from "./engine/harden.js";
export {
  runSmokeCommand,
  runSmokeGateWithRollback,
  resolveSmokeTimeoutMs,
} from "./engine/harden-apply.js";
export {
  computeHardenRunId,
  computeArtifactRunId,
  readHardenRunSummary,
  HARDEN_SUMMARY_FILE_NAME,
  HARDEN_SUMMARY_SCHEMA,
  type HardenRunIdentity,
  type HardenRunSummary,
  type ReadHardenRunSummaryResult,
} from "./engine/run-evidence.js";
export {
  runReaDriftCheck,
  getRedteamReport,
  resolveReaRoot,
  reaCheckoutPresent,
  reaDistReady,
  type ReaDriftReport,
  type RedteamReportResult,
} from "./engine/rea-observability.js";
export * from "./shields/exhaustion/index.js";
export * from "./shields/deception/index.js";
export {
  generateSelfSealSnippet,
  measureSelfSealDigestOffline,
  SELF_SEAL_SCHEMA,
  type SelfSealOptions,
  type SelfSealSnippet,
} from "./shields/runtime/self-seal.js";
export {
  INTEGRITY_COVERAGE_SCHEMA,
  buildInterleavedCoverageMatrix,
  evaluateCoverageMatrix,
  finalizeCoverageMatrixHashes,
  discoverAndLintIntegrityCoverage,
  type CoverageMatrix,
  type CoverageEvaluation,
  type CoverageRefuseReason,
} from "./engine/integrity-coverage.js";
export * from "./shields/formats/apple-plist.js";
export * from "./shields/formats/dotnet-managed.js";
export * from "./shields/formats/jvm-bytecode.js";
export * from "./core/config.js";
export * from "./core/js-string-literal.js";
export {
  withLlmDirectives,
  areLlmDirectivesEnabled,
} from "./core/llm-directives.js";
export * from "./core/sarif.js";
export * from "./core/release-plan.js";
export * from "./core/debug-posture.js";
export * from "./core/coverage-contract.js";
export {
  generateManifestSigningKeyPair,
  signManifestPayload,
  verifyManifestSignature,
  readManifestSigningKeyOrThrow,
  type ManifestSignature,
  type ManifestSigningKeyPair,
} from "./core/manifest-signing.js";
export {
  verifyManifestFile,
  type ManifestVerifyResult,
} from "./core/manifest-verify.js";
export {
  resolveSupportedAgentClients,
  detectInstalledClients,
  CLIENT_COMPATIBILITY_MATRIX,
  type SupportedAgentClientId,
} from "./setup/clients.js";
export { runSetup, runUninstall } from "./setup/setup.js";
export { runDoctor } from "./setup/doctor.js";
export { handleMcpRequest, startMcpStdioServer, BLA_MCP_TOOLS, BLA_MCP_RESOURCES, BLA_MCP_PROMPTS } from "./mcp/server.js";
export {
  inspectReleaseExposure,
  type ReleaseExposureReport,
  type ReleaseExposureFinding,
} from "./core/release-exposure.js";
export {
  modInverseUint32,
  deriveParameterizedMbaParams,
  buildParameterizedMbaBinaryAst,
  formatCParameterizedMbaExpr,
  generateUnsignedMbaOpaqueTrueJs,
  generateUnsignedMbaOpaqueFalseJs,
  generateUnsignedMbaOpaqueFalseC,
  type MbaBitwiseOp,
  type ParameterizedMbaParams,
} from "./shields/tarpit/mba-substitutions.js";
export {
  lintReleaseHygieneFile,
  discoverAndLintReleaseHygiene,
  intensityEnforcesReleaseHygieneRefusal,
  releaseHygieneRefuseMessage,
  type ReleaseHygieneLeakKind,
  type ReleaseHygieneFinding,
  type ReleaseHygieneFileReport,
} from "./engine/release-hygiene-lint.js";

export {
  inspectErlangBeam,
  protectErlangBeamBuffer,
} from "./shields/formats/erlang-beam.js";
export {
  inspectEvmBytecode,
  protectEvmBytecodeBuffer,
  buildSolidityMetadataTrailer,
} from "./shields/formats/evm-bytecode.js";
export {
  inspectPcapCapture,
  protectPcapCaptureBuffer,
} from "./shields/formats/pcap-capture.js";
export {
  inspectGpuPtx,
  protectGpuPtxText,
  FIRMWARE_HARDENING_SKIP_REASON,
  GPU_OBJECT_HARDENING_SKIP_REASON,
} from "./shields/formats/gpu-ptx.js";
export {
  inspectUf2Firmware,
  protectUf2FirmwareBuffer,
  isUf2Container,
  UF2_SHIELD_MARKER,
  UF2_BLOCK_BYTES,
} from "./shields/formats/firmware-uf2.js";
export {
  buildGoBuildInfoExhaustionPayload,
  buildFlutterPoolExhaustionPayload,
  buildMappedGoBuildInfoPlant,
  buildMappedFlutterIsolatePoolPlant,
  buildMappedGoFlutterElfFixture,
} from "./shields/formats/go-flutter-exhaustion.js";

export {
  buildWeavePlan,
  getWeaveDirectivesMarkdown,
  inspectWeaveHints,
  verifyWeaveTarget,
  WEAVE_ACCEPTANCE_TESTS,
  WEAVE_AGENT_PLAYBOOK,
  WEAVE_DECOY_DOC_PATH,
  WEAVE_DECOY_SCHEMA,
  WEAVE_DIRECTIVES_URI,
  WEAVE_EXECUTOR_CHECKLIST,
  WEAVE_FORBIDDEN,
  WEAVE_PRINCIPLES,
  WEAVE_VERIFY_SCHEMA,
  type WeaveAgentAction,
  type WeaveAgentPlaybookPhase,
  type WeaveBranchCandidate,
  type WeaveCheckResult,
  type WeaveCrownJewelCandidate,
  type WeaveDataFlowEntanglementPlan,
  type WeaveFileVerification,
  type WeaveFunctionCandidate,
  type WeaveMaturity,
  type WeavePlan,
  type WeavePlanStatus,
  type WeaveStateSlotCandidate,
  type WeaveSurgicalWorkorder,
  type WeaveTargetEntry,
  type WeaveVerificationReport,
} from "./shields/weave/weave-decoy.js";


export {
  lintLaneIndependence,
  lintLaneIndependenceFile,
  discoverAndLintLaneIndependence,
  LANE_INDEPENDENCE_SCHEMA,
  formatSupportsLaneIndependenceLint,
  laneIndependenceRefuseMessage,
  type LaneIndependenceFinding,
  type LaneIndependenceReport,
  type LaneIndependenceFindingId,
  type LaneIndependenceSeverity,
} from "./engine/lane-independence-lint.js";
export {
  scanPackagingGates,
  evaluateHardenProjectPackagingBlocks,
  formatPackagingGatesReport,
  buildPackagingGatesSarif,
  PACKAGING_GATES_SCHEMA,
  type PackagingGateId,
  type PackagingGateFinding,
  type PackagingGateRemediation,
  type PackagingGatesReport,
  type PackagingGatesScanOptions,
  type PackagingGatesAllowOptions,
} from "./engine/packaging-gates.js";
export {
  lintSealCommitmentSource,
  lintSealCommitmentFile,
  discoverAndLintSealSidecars,
  findSiblingSealSidecars,
  sealCommitmentRefuseMessage,
  intensityEnforcesSealRefusal,
  SEAL_COMMITMENT_SCHEMA,
  type SealCommitmentFinding,
  type SealCommitmentReport,
  type SealCommitmentFindingId,
  type SealCommitmentSeverity,
} from "./engine/seal-commitment-lint.js";
export {
  lintWasmParamCarrierBuffer,
  lintWasmParamCarrierFile,
  discoverAndLintWasmParamCarriers,
  wasmParamCarrierRefuseMessage,
  intensityEnforcesWasmParamRefusal,
  buildTestWasmWithParamCarrier,
  WASM_PARAM_CARRIER_SCHEMA,
  type WasmParamCarrierFinding,
  type WasmParamCarrierReport,
  type WasmParamCarrierFindingId,
  type WasmParamCarrierSeverity,
} from "./engine/wasm-param-carrier-lint.js";
export {
  lintWasmXorMaskSidecarBuffer,
  lintWasmXorMaskSidecarFile,
  discoverAndLintWasmXorMaskSidecars,
  buildTestWasmWithXorMaskSidecar,
  wasmXorMaskSidecarRefuseMessage,
  intensityEnforcesWasmXorMaskSidecarRefusal,
  WASM_XOR_MASK_SIDECAR_SCHEMA,
  type WasmXorMaskSidecarFinding,
  type WasmXorMaskSidecarReport,
  type WasmXorMaskSidecarFindingId,
  type WasmXorMaskSidecarSeverity,
} from "./engine/wasm-xor-mask-sidecar-lint.js";
export {
  lintWasmSealXorKnownPlaintextBuffer,
  lintWasmSealXorKnownPlaintextFile,
  discoverAndLintWasmSealXorKnownPlaintext,
  buildTestWasmWithSealXorKnownPlaintext,
  wasmSealXorKnownPlaintextRefuseMessage,
  intensityEnforcesWasmSealXorKnownPlaintextRefusal,
  WASM_SEAL_XOR_KNOWN_PLAINTEXT_SCHEMA,
  type WasmSealXorKnownPlaintextFinding,
  type WasmSealXorKnownPlaintextReport,
  type WasmSealXorKnownPlaintextFindingId,
  type WasmSealXorKnownPlaintextSeverity,
} from "./engine/wasm-seal-xor-known-plaintext-lint.js";
export {
  lintPanelDeriveAbiSource,
  lintPanelDeriveAbiFile,
  discoverAndLintPanelDerive,
  rewriteStablePanelDeriveSymbols,
  panelDeriveSeedRoot,
  panelDeriveReplacementName,
  intensityRewritesPanelDerive,
  PANEL_DERIVE_ABI_SCHEMA,
  type PanelDeriveFinding,
  type PanelDeriveAbiReport,
  type PanelDeriveFindingId,
  type PanelDeriveSeverity,
  type PanelDeriveRewriteResult,
} from "./engine/panel-derive-abi-lint.js";
export {
  parseWasmExportSectionPayload,
  renameWasmExports,
  shuffleWasmExportSectionPayload,
  looksLikeInternalWasmExport,
  createWasmCustomSection,
  readWasmCustomSectionContent,
  stripWasmCustomSectionByName,
  appendWasmCustomSection,
  type WasmExportEntry,
  type WasmExportRename,
} from "./shields/formats/wasm.js";

export {
  planSidecarEntanglement,
  computeSidecarBindingDigest,
  generateSidecarJsPreamble,
  generateSidecarPythonPreamble,
  generateSidecarWasmCustomSection,
  generateSidecarWasmLoaderSnippet,
  generateSidecarBunCompanionNote,
  generateSidecarAsarArchiveNote,
  generateSidecarAsarMainJsPreamble,
  generateSidecarPycMarshalNote,
  generateSidecarPycLoaderSnippet,
  prependPycSidecarLoaderHook,
  entanglePycLoaderWithSidecars,
  computePycSidecarCodeIdentity,
  isPythonPycLoaderFilename,
  sourceMentionsPycModule,
  isSafePythonPycLoader,
  selectPythonPycLoader,
  listSameDirPythonPycLoaderCandidates,
  listPycLoaderSearchDirectories,
  discoverPythonPycLoader,
  isPycSidecarLoaderHookWired,
  pycModuleStemFromBasename,
  relativePycPathFromLoader,
  PYC_SIDECAR_LOADER_MARKER,
  generateSidecarGgufLoaderSnippet,
  prependGgufSidecarLoaderHook,
  entangleGgufLoaderWithSidecars,
  computeGgufSidecarCodeIdentity,
  sourceMentionsGgufFile,
  isSafePythonGgufLoader,
  selectPythonGgufLoader,
  listSameDirPythonGgufLoaderCandidates,
  listGgufLoaderSearchDirectories,
  discoverPythonGgufLoader,
  isGgufSidecarLoaderHookWired,
  relativeGgufPathFromLoader,
  GGUF_SIDECAR_LOADER_MARKER,
  generateSidecarSafetensorsLoaderSnippet,
  prependSafetensorsSidecarLoaderHook,
  entangleSafetensorsLoaderWithSidecars,
  computeSafetensorsSidecarCodeIdentity,
  sourceMentionsSafetensorsFile,
  isSafePythonSafetensorsLoader,
  selectPythonSafetensorsLoader,
  listSameDirPythonSafetensorsLoaderCandidates,
  listSafetensorsLoaderSearchDirectories,
  discoverPythonSafetensorsLoader,
  isSafetensorsSidecarLoaderHookWired,
  relativeSafetensorsPathFromLoader,
  SAFETENSORS_SIDECAR_LOADER_MARKER,
  generateSidecarSqliteLoaderSnippet,
  prependSqliteSidecarLoaderHook,
  entangleSqliteLoaderWithSidecars,
  computeSqliteSidecarCodeIdentity,
  sourceMentionsSqliteFile,
  isSafePythonSqliteLoader,
  selectPythonSqliteLoader,
  listSameDirPythonSqliteLoaderCandidates,
  listSqliteLoaderSearchDirectories,
  discoverPythonSqliteLoader,
  isSqliteSidecarLoaderHookWired,
  relativeSqlitePathFromLoader,
  SQLITE_SIDECAR_LOADER_MARKER,
  generateSidecarGgufMetadataNote,
  asarMemberPathFromMain,
  selectAsarMainJsMember,
  prependAsarMainJsPreamble,
  bindSidecarEntanglement,
  bindPythonSidecarEntanglement,
  bindWasmSidecarEntanglement,
  bindBunSidecarEntanglement,
  bindAsarSidecarEntanglement,
  bindPycSidecarEntanglement,
  bindGgufSidecarEntanglement,
  generateSidecarSafetensorsMetadataNote,
  generateSidecarDexStringPoolNote,
  generateSidecarSqliteSchemaComment,
  bindSafetensorsSidecarEntanglement,
  bindDexSidecarEntanglement,
  bindSqliteSidecarEntanglement,
  entangleJsEntryWithSidecars,
  entanglePythonEntryWithSidecars,
  entangleWasmEntryWithSidecars,
  entangleWasmLoaderWithSidecars,
  prependWasmSidecarLoaderHook,
  isNodeWasmJsLoaderFilename,
  sourceMentionsWasmBasename,
  isSafeNodeWasmJsLoader,
  selectNodeWasmJsLoader,
  listSameDirNodeWasmJsLoaderCandidates,
  discoverNodeWasmJsLoader,
  isWasmSidecarLoaderHookWired,
  listStaticEsmModuleSpecifiers,
  esmStaticImportsAreNodeBuiltinsOnly,
  detectWasmJsLoaderCarrier,
  type WasmJsLoaderCarrier,
  isBrowserWasmJsLoaderFilename,
  isSafeBrowserWasmJsLoader,
  selectBrowserWasmJsLoader,
  discoverBrowserWasmJsLoader,
  detectBrowserWasmLoaderCarrier,
  type BrowserWasmJsLoaderCarrier,
  type BrowserWasmJsLoaderCandidate,
  entangleBunEntryWithSidecars,
  entangleAsarEntryWithSidecars,
  entangleAsarMainJsWithSidecars,
  entanglePycEntryWithSidecars,
  entangleGgufEntryWithSidecars,
  entangleSafetensorsEntryWithSidecars,
  entangleDexEntryWithSidecars,
  entangleSqliteEntryWithSidecars,
  verifyWasmSidecarCustomSection,
  computeWasmSidecarCodeIdentity,
  verifyBunSidecarCompanionNote,
  verifyAsarSidecarArchiveNote,
  verifyPycSidecarMarshalNote,
  extractPycSidecarMarshalNote,
  stripPycSidecarMarshalNote,
  verifyGgufSidecarMetadataNote,
  extractGgufSidecarMetadataNote,
  stripGgufSidecarMetadataNote,
  verifySafetensorsSidecarMetadataNote,
  extractSafetensorsSidecarMetadataNote,
  stripSafetensorsSidecarMetadataNote,
  verifyDexSidecarStringPoolNote,
  extractDexSidecarStringPoolNote,
  stripDexSidecarStringPoolNote,
  verifySqliteSidecarSchemaComment,
  extractSqliteSidecarSchemaComment,
  stripSqliteSidecarSchemaComment,
  stripWasmSidecarCustomSection,
  SIDECAR_ENTANGLE_SCHEMA,
  derivePublicSidecarSeedTag,
  WASM_SIDECAR_SECTION_NAME,
  WASM_SIDECAR_LOADER_MARKER,
  BUN_SIDECAR_COMPANION_SUFFIX,
  BUN_SIDECAR_COMPANION_KIND,
  ASAR_SIDECAR_ARCHIVE_NOTE_PATH,
  ASAR_SIDECAR_ARCHIVE_NOTE_KIND,
  ASAR_SIDECAR_MAIN_JS_MARKER,
  PYC_SIDECAR_MARSHAL_MARKER,
  PYC_SIDECAR_MARSHAL_KIND,
  GGUF_SIDECAR_METADATA_KEY,
  GGUF_SIDECAR_METADATA_KIND,
  SAFETENSORS_SIDECAR_METADATA_KEY,
  SAFETENSORS_SIDECAR_METADATA_KIND,
  DEX_SIDECAR_METADATA_KEY,
  DEX_SIDECAR_METADATA_KIND,
  SQLITE_SIDECAR_METADATA_KEY,
  SQLITE_SIDECAR_METADATA_KIND,
  SQLITE_SIDECAR_VIEW_NAME,
  type SidecarEntanglePlan,
  type SidecarEntanglePlanOptions,
  type SidecarBindingPart,
  type SidecarBindingDigest,
  type SidecarBindingMode,
  type SidecarJsInjectOptions,
  type SidecarJsInjectResult,
  type SidecarJsBindResult,
  type SidecarPythonInjectOptions,
  type SidecarPythonInjectResult,
  type SidecarPythonBindResult,
  type SidecarWasmInjectOptions,
  type SidecarWasmInjectResult,
  type SidecarWasmBindResult,
  type SidecarWasmLoaderInjectOptions,
  type SidecarWasmLoaderInjectResult,
  type WasmSidecarNote,
  type WasmSidecarVerifyOptions,
  type WasmSidecarVerifyResult,
  type SidecarBunInjectOptions,
  type SidecarBunInjectResult,
  type SidecarBunBindResult,
  type BunSidecarCompanionNote,
  type BunSidecarVerifyOptions,
  type BunSidecarVerifyResult,
  type SidecarAsarInjectOptions,
  type SidecarAsarInjectResult,
  type SidecarAsarBindResult,
  type SidecarAsarMainJsInjectOptions,
  type SidecarAsarMainJsInjectResult,
  type AsarSidecarArchiveNote,
  type AsarSidecarVerifyOptions,
  type AsarSidecarVerifyResult,
  type SidecarPycInjectOptions,
  type SidecarPycInjectResult,
  type SidecarPycBindResult,
  type PycSidecarMarshalNote,
  type PycSidecarVerifyOptions,
  type PycSidecarVerifyResult,
  type SidecarGgufInjectOptions,
  type SidecarGgufInjectResult,
  type SidecarGgufBindResult,
  type GgufSidecarMetadataNote,
  type GgufSidecarVerifyOptions,
  type GgufSidecarVerifyResult,
  type SidecarSafetensorsInjectOptions,
  type SidecarSafetensorsInjectResult,
  type SidecarSafetensorsBindResult,
  type SafetensorsSidecarMetadataNote,
  type SafetensorsSidecarVerifyOptions,
  type SafetensorsSidecarVerifyResult,
  type SidecarDexInjectOptions,
  type SidecarDexInjectResult,
  type SidecarDexBindResult,
  type DexSidecarMetadataNote,
  type DexSidecarVerifyOptions,
  type DexSidecarVerifyResult,
} from "./shields/runtime/sidecar-entangle.js";
export {
  generateSidecarWasmBrowserLoaderSnippet,
  entangleWasmBrowserLoaderWithSidecars,
  type BrowserWasmLoaderCarrier,
  type SidecarWasmBrowserLoaderInjectOptions,
  type SidecarWasmBrowserLoaderInjectResult,
} from "./shields/runtime/wasm-browser-sidecar-loader.js";

export {
  recommendOpaqueSeedBinding,
} from "./shields/tarpit/opaque-predicates.js";

