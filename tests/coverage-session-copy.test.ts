import { describe, expect, it } from "vitest";
import { ReferenceTenantAuthorizationService } from "../src/core/coverage-contract.js";

/**
 * `issueSession` stored the session record and returned the same object.
 * Any holder could mutate `role` to "admin", un-revoke, or extend expiry on
 * the live record `handleRequest` trusts — privilege escalation by aliasing
 * in the reference implementation meant to demonstrate tenant/role
 * boundaries. The returned value must be a copy; mutations to it must not
 * reach the stored record.
 */

function makeService() {
  let now = 1_000_000;
  const svc = new ReferenceTenantAuthorizationService({
    allowedOrigin: "https://app.local.fixture",
    nowFn: () => now,
  });
  svc.seedDocument({
    docId: "doc-1",
    tenantId: "tenant-a",
    title: "Original",
    quotaLimit: 10,
    internalSigningKeyMaterial: "signing-secret",
    internalBillingWebhookSecret: "webhook-secret",
  });
  return { svc, advance: (ms: number) => { now += ms; } };
}

function post(svc: ReferenceTenantAuthorizationService, overrides: Record<string, unknown>) {
  return svc.handleRequest({
    method: "POST",
    path: "/api/tenants/tenant-a/documents/doc-1",
    origin: "https://app.local.fixture",
    ...overrides,
  } as never);
}

describe("issueSession returns a copy, not the live record", () => {
  it("mutating the returned role/revoked/expiry does not elevate the stored session", () => {
    const { svc } = makeService();
    const issued = svc.issueSession({ userId: "u1", tenantId: "tenant-a", role: "viewer", ttlMs: 60_000 });

    // Attacker-style mutation of the returned object.
    (issued as { role: string }).role = "admin";
    (issued as { revoked: boolean }).revoked = false;
    (issued as { expiresAtMs: number }).expiresAtMs = Number.MAX_SAFE_INTEGER;

    const res = post(svc, {
      sessionId: issued.sessionId,
      csrfToken: issued.csrfToken,
      requestNonce: "nonce-12345678",
      body: { title: "Pwned" },
    });
    // Stored role is still "viewer": POST must be rejected, not executed.
    expect(res.ok).toBe(false);
    expect(res.status).toBe(403);
    expect(svc.snapshotDocumentState("doc-1")?.title).toBe("Original");
  });

  it("mutating the returned copy does not un-expire or un-revoke the stored session", () => {
    const { svc, advance } = makeService();
    const issued = svc.issueSession({ userId: "u1", tenantId: "tenant-a", role: "admin", ttlMs: 1_000 });
    svc.revokeSession(issued.sessionId);
    (issued as { revoked: boolean }).revoked = false;
    (issued as { expiresAtMs: number }).expiresAtMs = Number.MAX_SAFE_INTEGER;
    advance(5_000);

    const res = post(svc, {
      sessionId: issued.sessionId,
      csrfToken: issued.csrfToken,
      requestNonce: "nonce-87654321",
      body: { title: "Pwned" },
    });
    expect(res.ok).toBe(false);
    expect(res.status).toBe(401);
  });

  it("legitimate admin flow still works through the stored record", () => {
    const { svc } = makeService();
    const issued = svc.issueSession({ userId: "root", tenantId: "tenant-a", role: "admin", ttlMs: 60_000 });
    const res = post(svc, {
      sessionId: issued.sessionId,
      csrfToken: issued.csrfToken,
      requestNonce: "nonce-legit-1",
      body: { title: "Renamed" },
    });
    expect(res.ok).toBe(true);
    expect(svc.snapshotDocumentState("doc-1")?.title).toBe("Renamed");
  });
});
