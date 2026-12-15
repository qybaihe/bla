const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function coreTuple(version) {
  const match = SEMVER_RE.exec(version);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

/**
 * `SEAL.json#blaVersion` is the BLA engine version that actually produced the
 * committed `hardened/` bytes. Published CrackMe bundles require private
 * release secrets to rebuild, so a historical producer version is expected and
 * honest; only a malformed version or one newer than the current package is a
 * seal error.
 */
export function sealProducerVersionError(sealVersion, pkgVersion) {
  if (typeof sealVersion !== "string" || !SEMVER_RE.test(sealVersion)) {
    return `SEAL blaVersion ${String(sealVersion)} is not a valid semver producer version`;
  }
  const got = coreTuple(sealVersion);
  const current = typeof pkgVersion === "string" ? coreTuple(pkgVersion) : null;
  if (got && current) {
    for (let i = 0; i < 3; i++) {
      if (got[i] > current[i]) {
        return `SEAL blaVersion ${sealVersion} is newer than package.json ${pkgVersion}`;
      }
      if (got[i] < current[i]) break;
    }
  }
  return null;
}
