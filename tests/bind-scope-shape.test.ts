import { expect, it } from "vitest";
import { BIND_SCOPE_SCHEMA, validateBindScopeContract } from "../src/engine/bind-scope.js";
const base = { schema: BIND_SCOPE_SCHEMA, public: true, domains: ["app.example.com"], validUntil: "2030-01-01T00:00:00Z" };
it.each(["app.example.com", ["app.example.com", 42], [null], null, {}].map((domains) => ({ domains })))("rejects malformed domain constraints instead of silently dropping them: %j", ({ domains }) => {
  const result = validateBindScopeContract({ ...base, domains });
  expect(result.ok).toBe(false); expect(result.reasons).toContain("invalid-domain");
});
it.each([0, null, true, [], {}].map((validUntil) => ({ validUntil })))("rejects non-string date constraints instead of removing expiry: %j", ({ validUntil }) => {
  const result = validateBindScopeContract({ ...base, validUntil });
  expect(result.ok).toBe(false); expect(result.reasons).toContain("invalid-date");
});
it("keeps valid optional domain-only and date-only contracts", () => {
  expect(validateBindScopeContract({schema:BIND_SCOPE_SCHEMA, public:true, domains:["*.example.com"]}).ok).toBe(true);
  expect(validateBindScopeContract({schema:BIND_SCOPE_SCHEMA, public:true, validUntil:base.validUntil}).ok).toBe(true);
});
