/**
 * Optional native LongMemory adapter.
 *
 * This integration is opt-in and does not load the optional dependency unless a
 * caller enables it explicitly. The default code path is unchanged.
 *
 * Runtime setup (only needed when enabling this provider):
 * - Node.js >= 20 for the official `longmemory` package (ESM-only)
 * - `npm install longmemory@2.1.6` in the consuming project
 *
 * Enabling:
 * - pass `{ enabled: true }`, or
 * - set `BLA_LONGMEMORY=1` (explicit `enabled: false` still disables it)
 *
 * Persistent tenant-scoped storage:
 * ```ts
 * const memory = await createLongMemoryProvider({
 *   enabled: true,
 *   tenantId: 'acme',
 *   userId: 'alice',
 *   dbPath: './longmemory.db',
 * });
 * ```
 *
 * Without `dbPath`, the official in-memory store is used. Each provider
 * instance is scoped to one tenant/user pair.
 */

export interface LongMemoryOptions {
  /** Explicit opt-in. When omitted, `BLA_LONGMEMORY=1` enables the provider. */
  enabled?: boolean;
  /** Non-empty tenant identifier used for persistent store isolation. */
  tenantId: string;
  /** Non-empty user identifier passed to ingest and persistent store setup. */
  userId: string;
  /** Optional SQLite path. When set, uses the official persistent sqlite store. */
  dbPath?: string;
  /** Per-operation timeout in milliseconds. Defaults to 10_000. */
  timeoutMs?: number;
}

export interface LongMemoryProvider {
  readonly tenantId: string;
  readonly userId: string;
  /** Ingest text for this provider's user. */
  ingest(text: string): Promise<void>;
  /** Recall relevant evidence using the official strict mode. */
  recall(text: string): Promise<unknown>;
  /** Close the underlying LongMemory store. */
  close(): Promise<void>;
}

const DEFAULT_TIMEOUT_MS = 10_000;

function isModuleNotFound(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error.code === 'ERR_MODULE_NOT_FOUND' || error.code === 'MODULE_NOT_FOUND')
  );
}

async function loadCreateMemory(): Promise<
  (options?: {
    store: 'sqlite';
    db_path: string;
    tenant_id: string;
    user_id: string;
  }) => Promise<{
    ingest(input: { user_id: string; text: string }): Promise<unknown>;
    recall(input: { text: string; mode: 'strict' }): Promise<unknown>;
    close(): Promise<unknown>;
  }>
> {
  let module: typeof import('longmemory');
  try {
    module = await import('longmemory');
  } catch (error) {
    if (isModuleNotFound(error)) {
      throw new Error(
        'LongMemory is enabled but the optional "longmemory" package is not installed. ' +
          'Requires Node.js >= 20. Run: npm install longmemory@2.1.6',
      );
    }
    throw error;
  }

  if (typeof module.createMemory !== 'function') {
    throw new Error('Installed "longmemory" package does not export createMemory as expected.');
  }

  return module.createMemory as unknown as (
    options?: {
      store: 'sqlite';
      db_path: string;
      tenant_id: string;
      user_id: string;
    },
  ) => Promise<{
    ingest(input: { user_id: string; text: string }): Promise<unknown>;
    recall(input: { text: string; mode: 'strict' }): Promise<unknown>;
    close(): Promise<unknown>;
  }>;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, operation: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`LongMemory ${operation} timed out after ${timeoutMs}ms.`));
    }, timeoutMs);
  });

  return Promise.race([promise, timeout]).finally(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
}

/** Whether the optional provider is enabled by option or environment. */
export function isLongMemoryEnabled(enabled?: boolean): boolean {
  if (enabled === false) return false;
  if (enabled === true) return true;
  return process.env.BLA_LONGMEMORY === '1';
}

/**
 * Create an opt-in LongMemory provider.
 *
 * Returns `null` without importing the optional package when disabled. When
 * enabled, only the verified SDK surface is used: `createMemory`, `ingest`,
 * `recall`, and `close`.
 */
export async function createLongMemoryProvider(
  options: LongMemoryOptions,
): Promise<LongMemoryProvider | null> {
  if (!isLongMemoryEnabled(options.enabled)) return null;

  const tenantId = options.tenantId.trim();
  const userId = options.userId.trim();
  if (!tenantId) throw new Error('LongMemory requires a non-empty tenantId.');
  if (!userId) throw new Error('LongMemory requires a non-empty userId.');

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error('LongMemory timeoutMs must be a positive finite number.');
  }

  const createMemory = await loadCreateMemory();
  const sdkOptions = options.dbPath
    ? ({
        store: 'sqlite' as const,
        db_path: options.dbPath,
        tenant_id: tenantId,
        user_id: userId,
      })
    : undefined;

  const memory = await withTimeout(
    Promise.resolve().then(() => (sdkOptions ? createMemory(sdkOptions) : createMemory())),
    timeoutMs,
    'createMemory',
  );

  return {
    tenantId,
    userId,
    async ingest(text: string): Promise<void> {
      if (!text.trim()) throw new Error('LongMemory ingest text must not be empty.');
      await withTimeout(
        Promise.resolve().then(() => memory.ingest({ user_id: userId, text })),
        timeoutMs,
        'ingest',
      );
    },
    async recall(text: string): Promise<unknown> {
      if (!text.trim()) throw new Error('LongMemory recall text must not be empty.');
      return withTimeout(
        Promise.resolve().then(() => memory.recall({ text, mode: 'strict' })),
        timeoutMs,
        'recall',
      );
    },
    async close(): Promise<void> {
      await withTimeout(
        Promise.resolve().then(() => memory.close()),
        timeoutMs,
        'close',
      );
    },
  };
}
