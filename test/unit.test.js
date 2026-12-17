import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseWorkflow,
  analyze,
  buildInventory,
  verdictOf,
  triggerTrust,
  secretClass,
  findSecretRefs,
} from "../dist/core.js";
import { parseYaml, YamlUnsupported } from "../dist/yaml.js";

function scanOne(yaml, file = ".github/workflows/test.yml") {
  const wf = parseWorkflow(file, yaml);
  const findings = analyze([wf]);
  return { wf, findings, verdict: verdictOf([wf], findings) };
}

function rules(findings) {
  return findings.map((f) => f.rule);
}

test("yaml: nested maps, lists of maps, block scalars, flow values", () => {
  const doc = parseYaml(
    [
      "name: CI",
      "on:",
      "  push:",
      "    branches: [main, 'release/*']",
      "  pull_request:",
      "permissions: { contents: read }",
      "jobs:",
      "  test:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "      - name: script",
      "        run: |",
      "          echo one",
      "          # not a comment inside block scalar",
      "          echo two",
      "      - run: echo done # trailing comment",
    ].join("\n"),
  );
  assert.equal(doc.name, "CI");
  assert.deepEqual(doc.on.push.branches, ["main", "release/*"]);
  assert.equal(doc.on.pull_request, null);
  assert.equal(doc.permissions.contents, "read");
  const steps = doc.jobs.test.steps;
  assert.equal(steps[0].uses, "actions/checkout@v4");
  assert.match(steps[1].run, /# not a comment/);
  assert.equal(steps[2].run, "echo done");
});

test("yaml: sequence at same indent as parent key", () => {
  const doc = parseYaml("on:\n- push\n- pull_request\n");
  assert.deepEqual(doc.on, ["push", "pull_request"]);
});

test("yaml: anchors raise YamlUnsupported instead of guessing", () => {
  assert.throws(() => parseYaml("x: &anchor 1\ny: *anchor\n"), YamlUnsupported);
});

test("trigger trust table", () => {
  assert.equal(triggerTrust("pull_request_target"), "untrusted");
  assert.equal(triggerTrust("issue_comment"), "untrusted");
  assert.equal(triggerTrust("workflow_run"), "untrusted");
  assert.equal(triggerTrust("pull_request"), "fork");
  assert.equal(triggerTrust("release"), "trusted");
  assert.equal(triggerTrust("push"), "trusted");
  assert.equal(triggerTrust("some_new_event"), "unknown");
});

test("secret classes", () => {
  assert.equal(secretClass("NPM_TOKEN"), "publish");
  assert.equal(secretClass("SIGNING_PRIVATE_KEY"), "publish");
  assert.equal(secretClass("AWS_SECRET_ACCESS_KEY"), "cloud");
  assert.equal(secretClass("CHAT_WEBHOOK"), "other");
});

test("secret refs: dot and bracket forms", () => {
  assert.deepEqual(
    findSecretRefs("${{ secrets.FOO }} and ${{ secrets['BAR'] }}"),
    ["FOO", "BAR"],
  );
});

test("pwn request: pull_request_target + head checkout + token is EXPOSED", () => {
  const { findings, verdict } = scanOne(
    [
      "on: pull_request_target",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  preview:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: ${{ github.event.pull_request.head.sha }}",
      "      - env:",
      "          TOKEN: ${{ secrets.NPM_TOKEN }}",
      "        run: npm publish --tag preview",
    ].join("\n"),
  );
  assert.equal(verdict, "EXPOSED");
  assert.ok(rules(findings).includes("SECRET_ON_UNTRUSTED_TRIGGER"));
  assert.ok(rules(findings).includes("PWN_REQUEST_CHECKOUT"));
});

test("fork pull_request with no secrets is CONTAINED", () => {
  const { findings, verdict } = scanOne(
    [
      "on: pull_request",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  test:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "      - run: npm test",
    ].join("\n"),
  );
  assert.equal(verdict, "CONTAINED");
  assert.equal(findings.length, 0);
});

test("release + environment + OIDC shape is CONTAINED", () => {
  const { verdict } = scanOne(
    [
      "on:",
      "  release:",
      "    types: [published]",
      "permissions:",
      "  contents: read",
      "  id-token: write",
      "jobs:",
      "  publish:",
      "    runs-on: ubuntu-latest",
      "    environment: npm-publish",
      "    steps:",
      "      - run: npm publish --provenance",
    ].join("\n"),
  );
  assert.equal(verdict, "CONTAINED");
});

test("publish key on branch push without environment is REVIEW", () => {
  const { findings, verdict } = scanOne(
    [
      "on:",
      "  push:",
      "    branches: [main]",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  release:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - env:",
      "          TOKEN: ${{ secrets.PYPI_API_TOKEN }}",
      "        run: twine upload dist/*",
    ].join("\n"),
  );
  assert.equal(verdict, "REVIEW");
  assert.ok(rules(findings).includes("PUBLISH_KEY_BROAD_TRIGGER"));
});

test("publish key on tag-only push with environment is CONTAINED", () => {
  const { verdict } = scanOne(
    [
      "on:",
      "  push:",
      "    tags: ['v*']",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  release:",
      "    runs-on: ubuntu-latest",
      "    environment: release",
      "    steps:",
      "      - env:",
      "          TOKEN: ${{ secrets.PYPI_API_TOKEN }}",
      "        run: twine upload dist/*",
    ].join("\n"),
  );
  assert.equal(verdict, "CONTAINED");
});

test("secrets: inherit on untrusted trigger is EXPOSED", () => {
  const { findings, verdict } = scanOne(
    [
      "on: issue_comment",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  call:",
      "    uses: octo-org/shared/.github/workflows/deploy.yml@main",
      "    secrets: inherit",
    ].join("\n"),
  );
  assert.equal(verdict, "EXPOSED");
  assert.ok(rules(findings).includes("SECRETS_INHERIT"));
});

test("secret to unpinned third-party action is REVIEW; pinned SHA is clean", () => {
  const base = (uses) =>
    [
      "on: workflow_dispatch",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  notify:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      `      - uses: ${uses}`,
      "        with:",
      "          webhook: ${{ secrets.CHAT_WEBHOOK }}",
    ].join("\n");
  const unpinned = scanOne(base("some-vendor/notify-action@v2"));
  assert.ok(rules(unpinned.findings).includes("SECRET_TO_UNPINNED_ACTION"));
  const pinned = scanOne(
    base("some-vendor/notify-action@0123456789abcdef0123456789abcdef01234567"),
  );
  assert.equal(pinned.verdict, "CONTAINED");
});

test("secret interpolated in run: is REVIEW", () => {
  const { findings } = scanOne(
    [
      "on: workflow_dispatch",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  sign:",
      "    runs-on: ubuntu-latest",
      "    environment: release",
      "    steps:",
      '      - run: ./sign.sh "${{ secrets.SIGNING_PRIVATE_KEY }}"',
    ].join("\n"),
  );
  assert.ok(rules(findings).includes("SECRET_IN_RUN"));
});

test("undeclared permissions on untrusted trigger is REVIEW, not guessed", () => {
  const { findings, verdict } = scanOne(
    [
      "on: pull_request_target",
      "jobs:",
      "  label:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - run: echo label",
    ].join("\n"),
  );
  assert.equal(verdict, "REVIEW");
  assert.ok(rules(findings).includes("TOKEN_PERMISSIONS_UNDECLARED"));
});

test("id-token write on untrusted trigger is EXPOSED", () => {
  const { findings, verdict } = scanOne(
    [
      "on: issue_comment",
      "permissions:",
      "  id-token: write",
      "jobs:",
      "  deploy:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - run: echo deploy",
    ].join("\n"),
  );
  assert.equal(verdict, "EXPOSED");
  assert.ok(rules(findings).includes("WRITE_TOKEN_UNTRUSTED"));
});

test("self-hosted runner on pull_request is EXPOSED", () => {
  const { findings, verdict } = scanOne(
    [
      "on: pull_request",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  test:",
      "    runs-on: [self-hosted, linux]",
      "    steps:",
      "      - run: npm test",
    ].join("\n"),
  );
  assert.equal(verdict, "EXPOSED");
  assert.ok(rules(findings).includes("SELF_HOSTED_UNTRUSTED"));
});

test("inventory ranks worst trust first and tracks environment gate", () => {
  const wf = parseWorkflow(
    ".github/workflows/a.yml",
    [
      "on: [pull_request_target, release]",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  one:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - env:",
      "          A: ${{ secrets.NPM_TOKEN }}",
      "          B: ${{ secrets.CHAT_WEBHOOK }}",
      "        run: echo ok",
    ].join("\n"),
  );
  const inventory = buildInventory([wf]);
  assert.equal(inventory[0].worstTrust, "untrusted");
  assert.equal(inventory[0].environmentGated, false);
  assert.deepEqual(inventory.map((e) => e.name).sort(), [
    "CHAT_WEBHOOK",
    "NPM_TOKEN",
  ]);
});

test("unparseable workflow is REVIEW with WORKFLOW_UNPARSED", () => {
  const { findings, verdict } = scanOne("on: push\njobs: &anchor {}\n");
  assert.equal(verdict, "REVIEW");
  assert.ok(rules(findings).includes("WORKFLOW_UNPARSED"));
});
