export interface RedteamBlaModules {
  readonly buildMappedGoFlutterElfFixture: (...args: unknown[]) => Buffer;
  readonly protectNativeBinary: (...args: unknown[]) => Record<string, unknown>;
  readonly resolveElf64SectionNames: (...args: unknown[]) => unknown;
  readonly validateElf64Layout: (...args: unknown[]) => unknown;
  readonly protectErlangBeamBuffer: (...args: unknown[]) => Record<string, unknown>;
  readonly protectEvmBytecodeBuffer: (...args: unknown[]) => Record<string, unknown>;
  readonly protectPcapCaptureBuffer: (...args: unknown[]) => Record<string, unknown>;
  readonly protectGpuPtxText: (...args: unknown[]) => Record<string, unknown>;
  readonly buildSafetensorsBuffer: (...args: unknown[]) => Buffer;
  readonly protectSafetensorsBuffer: (...args: unknown[]) => Record<string, unknown>;
  readonly protectGgufBuffer: (...args: unknown[]) => Record<string, unknown>;
  readonly packAsarBuffer: (...args: unknown[]) => Buffer;
  readonly unpackAsarBuffer: (...args: unknown[]) => unknown[];
  readonly protectWasmBinary: (...args: unknown[]) => Record<string, unknown>;
  readonly inspectWasmBinary: (...args: unknown[]) => unknown;
  readonly protectSqliteBuffer: (...args: unknown[]) => Record<string, unknown>;
  readonly buildSampleSqliteDatabase: (...args: unknown[]) => Buffer;
  readonly inspectSqliteBuffer: (...args: unknown[]) => unknown;
  readonly inspectElectronFusesBuffer: (...args: unknown[]) => unknown;
  readonly planAsarHeaderAmplification: (...args: unknown[]) => Record<string, unknown>;
  readonly planWasmInterfaceBudgetExhaustion: (...args: unknown[]) => Record<string, unknown>;
  readonly SeededPrng: new (seed: string) => unknown;
  readonly REA_INTERNAL_LIMITS: Readonly<Record<string, unknown>>;
  readonly BLA_VERSION: string;
  readonly transformJavaScriptWithBlaShield: (...args: unknown[]) => Record<string, unknown>;
}

export function loadBla(): Promise<RedteamBlaModules>;
