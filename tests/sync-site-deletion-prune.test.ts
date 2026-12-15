import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { syncSite } from "../scripts/sync-site.mjs";

/**
 * The sync copied `website/` over a fresh clone with `cpSync(force)` but
 * never pruned: removing a page in `website/` left it published on
 * bla-site forever (the clone still had it, nothing staged its deletion).
 * Deletions must be detected, reported in dry-run, and pushed.
 */

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe("site sync prunes deletions", () => {
  it("reports and pushes the removal of a website file", () => {
    const sandbox = makeTempDir("bla-sync-site-del-");
    const bareRepo = path.join(sandbox, "origin.git");
    const seedWorktree = path.join(sandbox, "seed");
    const websiteDir = path.join(sandbox, "website");
    const tmpBase = path.join(sandbox, "tmpbase");
    fs.mkdirSync(websiteDir, { recursive: true });
    fs.mkdirSync(tmpBase, { recursive: true });

    const gitEnv: NodeJS.ProcessEnv = {
      ...process.env,
      GIT_AUTHOR_NAME: "BLA Test",
      GIT_AUTHOR_EMAIL: "test@bla.local",
      GIT_COMMITTER_NAME: "BLA Test",
      GIT_COMMITTER_EMAIL: "test@bla.local",
    };
    const git = (args: string[], cwd?: string): string =>
      execFileSync("git", args, { cwd, env: gitEnv, encoding: "utf8", stdio: "pipe" });

    git(["init", "--bare", bareRepo]);
    git(["--git-dir", bareRepo, "symbolic-ref", "HEAD", "refs/heads/main"]);
    git(["clone", pathToFileURL(bareRepo).href, seedWorktree]);
    git(["checkout", "-b", "main"], seedWorktree);
    fs.writeFileSync(path.join(seedWorktree, "index.html"), "<h1>v1</h1>\n");
    fs.writeFileSync(path.join(seedWorktree, "old-page.html"), "<p>retired</p>\n");
    fs.writeFileSync(path.join(seedWorktree, "README.md"), "# bla-site repo docs\n");
    fs.writeFileSync(path.join(seedWorktree, "CNAME"), "bla.tools\n");
    fs.mkdirSync(path.join(seedWorktree, "old-dir"));
    fs.writeFileSync(path.join(seedWorktree, "old-dir", "page.html"), "<p>retired dir</p>\n");
    git(["add", "-A"], seedWorktree);
    git(["commit", "-m", "initial"], seedWorktree);
    git(["push", "origin", "main"], seedWorktree);

    // website/ no longer contains old-page.html or old-dir/, and never held the site repo's README/CNAME.
    fs.writeFileSync(path.join(websiteDir, "index.html"), "<h1>v1</h1>\n");

    const repoUrl = pathToFileURL(bareRepo).href;
    const dry = syncSite({ websiteDir, repoUrl, tmpBaseDir: tmpBase, dryRun: true, quiet: true, gitEnv });
    expect(dry.action).toBe("dry-run");
    expect([...dry.changedPaths]).toContain("old-page.html");
    expect([...dry.changedPaths]).not.toContain("README.md");
    expect([...dry.changedPaths]).not.toContain("CNAME");

    const pushed = syncSite({ websiteDir, repoUrl, tmpBaseDir: tmpBase, dryRun: false, quiet: true, gitEnv });
    expect(pushed.action).toBe("pushed");
    expect(() =>
      git(["--git-dir", bareRepo, "show", "refs/heads/main:old-page.html"]),
    ).toThrow();
    expect(() =>
      git(["--git-dir", bareRepo, "show", "refs/heads/main:old-dir/page.html"]),
    ).toThrow();
    expect(git(["--git-dir", bareRepo, "show", "refs/heads/main:index.html"])).toBe("<h1>v1</h1>\n");
    expect(git(["--git-dir", bareRepo, "show", "refs/heads/main:README.md"])).toBe("# bla-site repo docs\n");
    expect(git(["--git-dir", bareRepo, "show", "refs/heads/main:CNAME"])).toBe("bla.tools\n");
  });
});
