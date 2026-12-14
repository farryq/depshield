import { describe, expect, it } from "vitest";
import { lintPackageJson } from "../src/auditor.js";

describe("depshield v0.2.0 rules", () => {
  it("flags DEP006-DEVTOOL-IN-PROD-DEPS and DEP007-MISSING-LICENSE-FIELD", () => {
    const f = lintPackageJson(JSON.stringify({ name: "x", version: "1.0.0", engines: { node: ">=18" }, dependencies: { vitest: "^3.0.0" } }));
    expect(f.some((x) => x.rule === "DEP006-DEVTOOL-IN-PROD-DEPS")).toBe(true);
    expect(f.some((x) => x.rule === "DEP007-MISSING-LICENSE-FIELD")).toBe(true);
  });
});
