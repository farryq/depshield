import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("depshield", () => {
  it("catches unpinned versions, external URLs, typosquats, suspicious postinstall & missing engines", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("DEP001-UNPINNED-VERSION-RANGE")).toBe(true);
    expect(rules.has("DEP002-NON-REGISTRY-URL")).toBe(true);
    expect(rules.has("DEP003-SUSPICIOUS-LIFECYCLE-SCRIPT")).toBe(true);
    expect(rules.has("DEP004-SUSPECTED-TYPOSQUAT")).toBe(true);
    expect(rules.has("DEP005-MISSING-ENGINES-FIELD")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
