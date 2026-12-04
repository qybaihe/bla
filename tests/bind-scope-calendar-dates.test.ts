import { expect, it } from "vitest";
import { BIND_SCOPE_SCHEMA, evaluateBindTime, validateBindScopeContract } from "../src/engine/bind-scope.js";
const validate=(validFrom:string)=>validateBindScopeContract({schema:BIND_SCOPE_SCHEMA,public:true,validFrom});
it.each(["2026-02-30", "2025-02-29", "12/04/2026", "December 4, 2026", "2026-12-04T09:00:00"])("rejects impossible or timezone-ambiguous contract date %s", value => {
  expect(validate(value)).toMatchObject({ok:false,reasons:expect.arrayContaining(["invalid-date"])});
});
it.each(["2024-02-29", "2026-12-04", "2026-12-04T09:00:00Z", "2026-12-04T17:00:00+08:00", "2026-12-04T09:00:00.123Z"])("accepts deterministic ISO contract date %s", value => {
  expect(validate(value).ok).toBe(true);
  expect(evaluateBindTime(Date.parse(value),value,value)).toBe(true);
});
it.each([Number.NaN,Number.POSITIVE_INFINITY,Number.NEGATIVE_INFINITY])("refuses a non-finite current time: %s", now => {
  expect(evaluateBindTime(now,"2026-01-01","2027-01-01")).toBe(false);
});
