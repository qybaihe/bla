import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintReleaseHygieneFile } from "../src/engine/release-hygiene-lint.js";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-release-hygiene-cred-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("release-hygiene flags credentials embedded in dotenv connection URLs", () => {
  it("reports a DATABASE_URL that carries a user and password", () => {
    const dir = tempDir();
    const file = join(dir, ".env");
    writeFileSync(file, "DATABASE_URL=postgres://service_user:s3cr3t@db.internal/app\n", "utf8");

    const report = lintReleaseHygieneFile(file);
    expect(report.findings.map((f) => f.kind)).toContain("leaked-dotenv-secrets");
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("reports a quoted connection URL in a .envrc", () => {
    const dir = tempDir();
    const file = join(dir, ".envrc");
    writeFileSync(file, 'export DATABASE_URL="mysql://app:s3cr3t@db.internal/app"\n', "utf8");

    const report = lintReleaseHygieneFile(file);
    expect(report.findings.map((f) => f.kind)).toContain("leaked-dotenv-secrets");
  });

  it("still ignores ordinary non-secret assignments", () => {
    const dir = tempDir();
    const file = join(dir, ".env");
    writeFileSync(
      file,
      "# template only\nNODE_ENV=production\nexport PATH=$PATH:/opt/bin\n",
      "utf8",
    );

    const report = lintReleaseHygieneFile(file);
    expect(report.findings).toHaveLength(0);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });

  it("does not refuse local-dev placeholder passwords or variable-interpolated URLs", () => {
    const dir = tempDir();
    const file = join(dir, ".env");
    writeFileSync(
      file,
      [
        "DATABASE_URL=postgres://user:pass@localhost:5432/app",
        "POSTGRES_URL=postgres://postgres:postgres@localhost:5432/app",
        "MYSQL_URL=mysql://root:root@127.0.0.1:3306/test",
        "COMPOSE_DB_URL=postgres://${DB_USER}:${DB_PASS}@db:5432/app",
        'QUOTED_DB_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@postgres:5432/app"',
        "export REDIS_URL=redis://:$REDIS_PASSWORD@localhost:6379",
        "",
      ].join("\n"),
      "utf8",
    );

    const report = lintReleaseHygieneFile(file);
    expect(report.findings).toHaveLength(0);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });
});
