import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;
const ROOT = new URL("..", import.meta.url).pathname;

function run(args) {
  try {
    const stdout = execFileSync("node", [CLI, ...args], {
      cwd: ROOT,
      encoding: "utf8",
    });
    return { code: 0, stdout, stderr: "" };
  } catch (err) {
    return {
      code: err.status ?? 1,
      stdout: err.stdout?.toString() ?? "",
      stderr: err.stderr?.toString() ?? "",
    };
  }
}

test("scan exposed example: EXPOSED, exit 1, names the publish token", () => {
  const { code, stdout } = run(["scan", "examples/exposed-repo"]);
  assert.equal(code, 1);
  assert.match(stdout, /verdict: EXPOSED/);
  assert.match(stdout, /NPM_TOKEN/);
  assert.match(stdout, /PWN_REQUEST_CHECKOUT/);
});

test("scan clean example: CONTAINED, exit 0", () => {
  const { code, stdout } = run(["scan", "examples/clean-repo"]);
  assert.equal(code, 0);
  assert.match(stdout, /verdict: CONTAINED/);
});

test("scan --fail-on never reports but exits 0", () => {
  const { code, stdout } = run([
    "scan",
    "examples/exposed-repo",
    "--fail-on",
    "never",
  ]);
  assert.equal(code, 0);
  assert.match(stdout, /verdict: EXPOSED/);
});

test("scan --json is parseable and carries findings", () => {
  const { stdout } = run(["scan", "examples/exposed-repo", "--json"]);
  const doc = JSON.parse(stdout);
  assert.equal(doc.verdict, "EXPOSED");
  assert.ok(doc.findings.length >= 3);
  assert.ok(doc.inventory.some((e) => e.name === "NPM_TOKEN"));
});

test("scan writes SARIF and markdown summary", () => {
  const dir = mkdtempSync(join(tmpdir(), "cireach-"));
  const sarifPath = join(dir, "out.sarif");
  const summaryPath = join(dir, "summary.md");
  const { code } = run([
    "scan",
    "examples/exposed-repo",
    "--sarif",
    sarifPath,
    "--summary",
    summaryPath,
    "--fail-on",
    "never",
  ]);
  assert.equal(code, 0);
  const sarif = JSON.parse(readFileSync(sarifPath, "utf8"));
  assert.equal(sarif.version, "2.1.0");
  assert.ok(sarif.runs[0].results.length >= 3);
  assert.match(readFileSync(summaryPath, "utf8"), /EXPOSED/);
});

test("inventory lists credentials with worst trust", () => {
  const { code, stdout } = run(["inventory", "examples/exposed-repo"]);
  assert.equal(code, 0);
  assert.match(stdout, /NPM_TOKEN \| publish \| untrusted/);
});

test("explain traces one credential; unknown name exits 2", () => {
  const ok = run(["explain", "NPM_TOKEN", "examples/exposed-repo"]);
  assert.equal(ok.code, 0);
  assert.match(ok.stdout, /pull_request_target \(untrusted\)/);
  const missing = run(["explain", "NOPE_TOKEN", "examples/exposed-repo"]);
  assert.equal(missing.code, 2);
});

test("scan of a directory without workflows exits 2 (UNKNOWN)", () => {
  const dir = mkdtempSync(join(tmpdir(), "cireach-empty-"));
  const { code, stderr } = run(["scan", dir]);
  assert.equal(code, 2);
  assert.match(stderr, /UNKNOWN/);
});

test("dogfood: scanning this repo is not EXPOSED", () => {
  const { code, stdout } = run(["scan", "."]);
  assert.equal(code, 0);
  assert.doesNotMatch(stdout, /verdict: EXPOSED/);
});

test("action.yml exists and declares the gate inputs", () => {
  const action = readFileSync(join(ROOT, "action.yml"), "utf8");
  assert.match(action, /fail-on:/);
  assert.match(action, /using: composite/);
  assert.ok(existsSync(join(ROOT, "demo", "transcript.txt")));
});

test("CLI usage errors exit 64: missing flag values and extra positionals", () => {
  for (const args of [
    ["scan", "examples/clean-repo", "--sarif"],
    ["scan", "examples/clean-repo", "--summary"],
    ["scan", "examples/clean-repo", "--fail-on"],
    ["scan", "examples/clean-repo", "--sarif", "--json"],
    ["scan", "examples/clean-repo", "--sarif="],
    ["scan", "examples/clean-repo", "extra-positional"],
    ["inventory", "examples/clean-repo", "extra-positional"],
    ["inventory", "examples/clean-repo", "--sarif", "out.sarif"],
    ["explain", "NPM_TOKEN", "examples/exposed-repo", "extra"],
    ["explain"],
    ["scan", "examples/clean-repo", "--bogus"],
  ]) {
    const { code } = run(args);
    assert.equal(code, 64, args.join(" "));
  }
});

test("CLI --flag=value form works and explain is case-insensitive", () => {
  const scan = run(["scan", "examples/exposed-repo", "--fail-on=never"]);
  assert.equal(scan.code, 0);
  const explain = run(["explain", "npm_token", "examples/exposed-repo"]);
  assert.equal(explain.code, 0);
  assert.match(explain.stdout, /NPM_TOKEN/);
});

test("CI composite smoke covers the exposed example and asserts the gate fires", () => {
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  // Clean smoke passes through the composite action.
  assert.match(ci, /composite action smoke test \(clean example\)/);
  assert.match(ci, /path: examples\/clean-repo/);
  // Exposed smoke runs the same action on the exposed fixture,
  // tolerates the expected failure, and asserts on the step
  // outcome so a gate that stops firing turns CI red.
  assert.match(ci, /composite action smoke test \(exposed example must fail\)/);
  assert.match(ci, /path: examples\/exposed-repo/);
  assert.match(ci, /continue-on-error: true/);
  assert.match(ci, /steps\.cireach-exposed-smoke\.outcome != 'failure'/);
});
