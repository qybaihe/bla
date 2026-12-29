import { afterEach, describe, expect, it } from "vitest";
import { createLongMemoryProvider, isLongMemoryEnabled } from "../src/memory/longmemory.js";

const originalEnv = process.env.BLA_LONGMEMORY;

afterEach(() => {
  if (originalEnv === undefined) {
    delete process.env.BLA_LONGMEMORY;
  } else {
    process.env.BLA_LONGMEMORY = originalEnv;
  }
});

describe("optional LongMemory provider", () => {
  it("is disabled by default and returns null", async () => {
    delete process.env.BLA_LONGMEMORY;

    expect(isLongMemoryEnabled()).toBe(false);
    await expect(createLongMemoryProvider({ tenantId: "acme", userId: "alice" })).resolves.toBeNull();
  });

  it("lets an explicit enabled:false override BLA_LONGMEMORY=1", async () => {
    process.env.BLA_LONGMEMORY = "1";

    expect(isLongMemoryEnabled(true)).toBe(true);
    expect(isLongMemoryEnabled(false)).toBe(false);
    await expect(
      createLongMemoryProvider({ enabled: false, tenantId: "acme", userId: "alice" }),
    ).resolves.toBeNull();
  });

  it("validates tenant, user, and timeout before loading the SDK", async () => {
    await expect(
      createLongMemoryProvider({ enabled: true, tenantId: "  ", userId: "alice" }),
    ).rejects.toThrow("non-empty tenantId");
    await expect(
      createLongMemoryProvider({ enabled: true, tenantId: "acme", userId: "  " }),
    ).rejects.toThrow("non-empty userId");
    await expect(
      createLongMemoryProvider({ enabled: true, tenantId: "acme", userId: "alice", timeoutMs: 0 }),
    ).rejects.toThrow("timeoutMs");
  });

  it("ingests, recalls, and closes with the official native package", async () => {
    const provider = await createLongMemoryProvider({
      enabled: true,
      tenantId: "test-tenant",
      userId: "alice",
    });

    expect(provider).not.toBeNull();
    if (!provider) throw new Error("Expected LongMemory provider to be enabled.");

    try {
      await provider.ingest("I prefer TypeScript");
      await expect(provider.ingest("   ")).rejects.toThrow("must not be empty");

      const result = await provider.recall("What language?");
      expect(result).toBeDefined();
      expect(JSON.stringify(result)).toContain("TypeScript");
      await expect(provider.recall("   ")).rejects.toThrow("must not be empty");
    } finally {
      await provider.close();
    }
  }, 30_000);
});
