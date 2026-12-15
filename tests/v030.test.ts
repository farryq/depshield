import { describe, expect, it } from "vitest";
import { findTyposquatMatch, lintPackageJson, lintPackageLock } from "../src/auditor.js";

describe("depshield v0.3.0 Levenshtein typosquatting & lockfile supply-chain audit", () => {
  it("detects 1-edit typosquats against top npm packages without false positives", () => {
    expect(findTyposquatMatch("lodasz")).toBe("lodash");
    expect(findTyposquatMatch("exprees")).toBe("express");
    expect(findTyposquatMatch("lodash")).toBeNull();
    expect(findTyposquatMatch("@farryq/repoguard")).toBeNull();

    const pkg = JSON.stringify({ name: "app", license: "MIT", engines: { node: ">=18" }, dependencies: { exprees: "^4.18.0" } });
    expect(lintPackageJson(pkg).some((f) => f.rule === "DEP004-SUSPECTED-TYPOSQUAT")).toBe(true);
  });

  it("audits package-lock.json for HTTP URLs, untrusted registries, and missing integrity", () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "app" },
        "node_modules/good": { resolved: "https://registry.npmjs.org/good/-/good-1.0.0.tgz", integrity: "sha512-abc" },
        "node_modules/bad-http": { resolved: "http://evil.test/pkg.tgz", integrity: "sha512-abc" },
        "node_modules/bad-reg": { resolved: "https://evil-mirror.test/pkg.tgz" },
      },
    });
    const findings = lintPackageLock(lock);
    expect(findings.some((f) => f.rule === "DEP008-LOCKFILE-HTTP-RESOLVED")).toBe(true);
    expect(findings.some((f) => f.rule === "DEP009-LOCKFILE-UNTRUSTED-REGISTRY")).toBe(true);
    expect(findings.some((f) => f.rule === "DEP010-LOCKFILE-MISSING-INTEGRITY")).toBe(true);
    expect(findings.some((f) => f.message.includes("node_modules/good"))).toBe(false);
  });
});
