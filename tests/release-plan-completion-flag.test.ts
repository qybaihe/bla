import { describe, expect, it } from "vitest";
import { planNpmPublishRetry } from "../src/core/release-plan.js";

/**
 * `planNpmPublishRetry` exists for the half-published dual release: the primary
 * `bla-agents` publish succeeded and the `bla-shield` alias did not. It returned
 * `requiresPublish: true` and, unconditionally, `allCompletedAfterPlan: true`,
 * so a retry orchestrator that ran the plan and then read the returned object
 * saw a finished release even though the alias publish had only just started.
 */

describe("npm publish retry plan completion flag", () => {
  it("does not claim completion while a publish is still planned", () => {
    const plan = planNpmPublishRetry({ primaryPublished: true, aliasPublished: false });

    expect(plan.requiresPublish).toBe(true);
    expect(plan.aliasAction).toBe("publish");
    expect(plan.allCompletedAfterPlan).toBe(false);
  });

  it("claims completion only when the plan has nothing left to publish", () => {
    const plan = planNpmPublishRetry({ primaryPublished: true, aliasPublished: true });

    expect(plan.requiresPublish).toBe(false);
    expect(plan.allCompletedAfterPlan).toBe(true);
  });

  it("stays consistent for a first publish of both packages", () => {
    const plan = planNpmPublishRetry({ primaryPublished: false });

    expect(plan.requiresPublish).toBe(true);
    expect(plan.allCompletedAfterPlan).toBe(false);
  });
});