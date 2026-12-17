import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  parseWorkflow,
  analyze,
  buildInventory,
  verdictOf,
  triggerTrust,
  secretClass,
  findSecretRefs,
  parseGuard,
  ALL_SECRETS,
} from "../dist/core.js";
import { parseYaml, YamlUnsupported } from "../dist/yaml.js";

function scanOne(yaml, file = ".github/workflows/test.yml", root) {
  const wf = parseWorkflow(file, yaml);
  const findings = analyze([wf], root);
  return { wf, findings, verdict: verdictOf([wf], findings) };
}

function jobYaml(trigger, jobLines, topLines = []) {
  return [
    `on: ${trigger}`,
    "permissions:",
    "  contents: read",
    ...topLines,
    "jobs:",
    "  main:",
    ...jobLines.map((l) => `    ${l}`),
  ].join("\n");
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

// --- Regression tests from the independent council probe (2026-12-17).
// Every case below previously produced a false CONTAINED (or a false
// EXPOSED) verdict; they must never regress.

test("HIGH-1: toJSON(secrets) on pull_request_target is EXPOSED as (all secrets)", () => {
  const { findings, verdict, wf } = scanOne(
    jobYaml("pull_request_target", [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - env:",
      "      ALL: ${{ toJSON(secrets) }}",
      "    run: echo ok",
    ]),
  );
  assert.equal(verdict, "EXPOSED");
  assert.ok(rules(findings).includes("SECRET_ON_UNTRUSTED_TRIGGER"));
  const inventory = buildInventory([wf]);
  assert.deepEqual(
    inventory.map((e) => e.name),
    [ALL_SECRETS],
  );
});

test("HIGH-1: dynamic secrets[matrix.name] reaches every secret", () => {
  const { findings, verdict } = scanOne(
    jobYaml("issue_comment", [
      "runs-on: ubuntu-latest",
      "strategy:",
      "  matrix:",
      "    name: [NPM_TOKEN]",
      "steps:",
      "  - env:",
      "      T: ${{ secrets[matrix.name] }}",
      "    run: echo ok",
    ]),
  );
  assert.equal(verdict, "EXPOSED");
  assert.ok(findings.some((f) => f.secret === ALL_SECRETS));
});

test("HIGH-1: secret passed via with: to a reusable workflow is collected", () => {
  const { findings, verdict } = scanOne(
    jobYaml("pull_request_target", [
      "uses: octo-org/octo-repo/.github/workflows/reuse.yml@main",
      "with:",
      "  token: ${{ secrets.NPM_TOKEN }}",
    ]),
  );
  assert.equal(verdict, "EXPOSED");
  assert.ok(
    findings.some(
      (f) =>
        f.rule === "SECRET_ON_UNTRUSTED_TRIGGER" && f.secret === "NPM_TOKEN",
    ),
  );
});

test("HIGH-1: toJSON(secrets) passed via with: to a reusable workflow", () => {
  const { verdict } = scanOne(
    jobYaml("pull_request_target", [
      "uses: octo-org/octo-repo/.github/workflows/reuse.yml@main",
      "with:",
      "  all: ${{ toJSON(secrets) }}",
    ]),
  );
  assert.equal(verdict, "EXPOSED");
});

test("HIGH-1: secrets in container credentials, container env, services credentials, step name", () => {
  const cases = [
    [
      "runs-on: ubuntu-latest",
      "container:",
      "  image: node:22",
      "  credentials:",
      "    username: bot",
      "    password: ${{ secrets.REGISTRY_PASSWORD }}",
      "steps:",
      "  - run: echo ok",
    ],
    [
      "runs-on: ubuntu-latest",
      "container:",
      "  image: node:22",
      "  env:",
      "    TOKEN: ${{ secrets.NPM_TOKEN }}",
      "steps:",
      "  - run: echo ok",
    ],
    [
      "runs-on: ubuntu-latest",
      "services:",
      "  db:",
      "    image: postgres:16",
      "    credentials:",
      "      username: bot",
      "      password: ${{ secrets.DB_PASSWORD }}",
      "steps:",
      "  - run: echo ok",
    ],
    [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - name: deploy with ${{ secrets.NPM_TOKEN }}",
      "    run: echo ok",
    ],
    [
      "runs-on: ubuntu-latest",
      "defaults:",
      "  run:",
      "    shell: bash",
      "env:",
      "  TOKEN: ${{ secrets.NPM_TOKEN }}",
      "steps:",
      "  - run: echo ok",
    ],
  ];
  for (const jobLines of cases) {
    const { verdict } = scanOne(jobYaml("pull_request_target", jobLines));
    assert.equal(verdict, "EXPOSED", jobLines.join(" / "));
  }
});

test("secret refs: case-insensitive names normalise, github_token is GITHUB_TOKEN", () => {
  assert.deepEqual(
    findSecretRefs(
      "${{ secrets.github_token }} ${{ Secrets.Npm_Token }} ${{ secrets['pypi_token'] }}",
    ),
    ["GITHUB_TOKEN", "NPM_TOKEN", "PYPI_TOKEN"],
  );
  assert.deepEqual(findSecretRefs("${{ toJSON(secrets) }}"), [ALL_SECRETS]);
  assert.deepEqual(findSecretRefs("${{ secrets[inputs.name] }}"), [
    ALL_SECRETS,
  ]);
  assert.deepEqual(findSecretRefs("echo secrets.NPM_TOKEN as text"), []);
  const { verdict } = scanOne(
    jobYaml("pull_request_target", [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - env:",
      "      T: ${{ secrets.github_token }}",
      "    run: echo ok",
    ]),
  );
  assert.equal(verdict, "CONTAINED");
});

test("HIGH-2: named environment on branch push is REVIEW, protection unknown", () => {
  const yaml = [
    "on:",
    "  push:",
    "    branches: [main]",
    "permissions:",
    "  contents: read",
    "jobs:",
    "  release:",
    "    runs-on: ubuntu-latest",
    "    environment: production",
    "    steps:",
    "      - env:",
    "          TOKEN: ${{ secrets.NPM_TOKEN }}",
    "        run: npm publish",
  ].join("\n");
  const { findings, verdict, wf } = scanOne(yaml);
  assert.equal(verdict, "REVIEW");
  const finding = findings.find((f) => f.rule === "PUBLISH_KEY_BROAD_TRIGGER");
  assert.ok(finding);
  assert.match(finding.message, /protection rules are not visible/);
  const inventory = buildInventory([wf]);
  assert.equal(inventory[0].environmentNamed, true);
  assert.equal(inventory[0].environmentGated, false);
});

test("every documented write scope counts on untrusted triggers", () => {
  for (const scope of [
    "attestations",
    "discussions",
    "models",
    "pages",
    "repository-projects",
    "contents",
    "packages",
    "actions",
    "deployments",
    "security-events",
    "pull-requests",
    "issues",
    "statuses",
    "checks",
    "id-token",
  ]) {
    const { findings, verdict } = scanOne(
      [
        "on: pull_request_target",
        "permissions:",
        `  ${scope}: write`,
        "jobs:",
        "  main:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - run: echo ok",
      ].join("\n"),
    );
    assert.notEqual(verdict, "CONTAINED", scope);
    assert.ok(rules(findings).includes("WRITE_TOKEN_UNTRUSTED"), scope);
  }
});

test("contents:write on pull_request_target is EXPOSED-grade", () => {
  const { findings, verdict } = scanOne(
    [
      "on: pull_request_target",
      "permissions:",
      "  contents: write",
      "jobs:",
      "  main:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - run: echo ok",
    ].join("\n"),
  );
  assert.equal(verdict, "EXPOSED");
  const finding = findings.find((f) => f.rule === "WRITE_TOKEN_UNTRUSTED");
  assert.equal(finding.severity, "error");
});

test("watch/fork/check_run/check_suite/status are not trusted", () => {
  for (const event of ["watch", "fork", "check_run", "check_suite", "status"]) {
    assert.equal(triggerTrust(event), "unknown", event);
    const { findings, verdict } = scanOne(
      jobYaml(event, [
        "runs-on: ubuntu-latest",
        "steps:",
        "  - env:",
        "      T: ${{ secrets.NPM_TOKEN }}",
        "    run: echo ok",
      ]),
    );
    assert.equal(verdict, "REVIEW", event);
    const finding = findings.find((f) => f.rule === "UNKNOWN_TRIGGER_TRUST");
    assert.ok(finding, event);
    assert.match(finding.message, /human call/);
  }
});

test("runs-on group-only on pull_request is REVIEW, not silent", () => {
  const { findings, verdict } = scanOne(
    jobYaml("pull_request", [
      "runs-on:",
      "  group: my-runners",
      "steps:",
      "  - run: npm test",
    ]),
  );
  assert.equal(verdict, "REVIEW");
  assert.ok(rules(findings).includes("SELF_HOSTED_UNTRUSTED"));
});

test("runs-on matrix label is not a false self-hosted REVIEW", () => {
  const { verdict } = scanOne(
    jobYaml("pull_request", [
      "strategy:",
      "  matrix:",
      "    os: [ubuntu-latest, windows-latest]",
      "runs-on: ${{ matrix.os }}",
      "steps:",
      "  - run: npm test",
    ]),
  );
  assert.equal(verdict, "CONTAINED");
});

test("workflow with no jobs or no triggers is REVIEW", () => {
  const noJobs = scanOne("on: push\npermissions:\n  contents: read\n");
  assert.equal(noJobs.verdict, "REVIEW");
  assert.ok(rules(noJobs.findings).includes("WORKFLOW_UNPARSED"));
  const noTrigger = scanOne(
    "name: x\njobs:\n  main:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
  );
  assert.equal(noTrigger.verdict, "REVIEW");
  assert.ok(rules(noTrigger.findings).includes("WORKFLOW_UNPARSED"));
});

test("pwn via gh pr checkout and fetch of pull head under pull_request_target", () => {
  for (const run of [
    "gh pr checkout ${{ github.event.pull_request.number }}",
    "git fetch origin pull/${{ github.event.pull_request.number }}/head && git checkout FETCH_HEAD",
    "git fetch origin refs/pull/12/head",
  ]) {
    const { findings, verdict } = scanOne(
      jobYaml("pull_request_target", [
        "runs-on: ubuntu-latest",
        "steps:",
        "  - uses: actions/checkout@v4",
        `  - run: ${run}`,
        "  - env:",
        "      T: ${{ secrets.NPM_TOKEN }}",
        "    run: npm publish",
      ]),
    );
    assert.equal(verdict, "EXPOSED", run);
    assert.ok(rules(findings).includes("PWN_REQUEST_CHECKOUT"), run);
  }
});

test("secret to docker:// action without digest pin is REVIEW; digest pin is clean", () => {
  const base = (uses) =>
    jobYaml("workflow_dispatch", [
      "runs-on: ubuntu-latest",
      "steps:",
      `  - uses: ${uses}`,
      "    with:",
      "      token: ${{ secrets.CHAT_WEBHOOK }}",
    ]);
  const unpinned = scanOne(base("docker://alpine:3.20"));
  assert.equal(unpinned.verdict, "REVIEW");
  assert.ok(rules(unpinned.findings).includes("SECRET_TO_UNPINNED_ACTION"));
  const pinned = scanOne(
    base(
      "docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ),
  );
  assert.equal(pinned.verdict, "CONTAINED");
});

test("secret to local composite action is scanned, never silently exempt", () => {
  const yaml = jobYaml("workflow_dispatch", [
    "runs-on: ubuntu-latest",
    "steps:",
    "  - uses: ./.github/actions/deploy",
    "    with:",
    "      token: ${{ secrets.NPM_TOKEN }}",
  ]);
  // Without a repository root the composite cannot be proven clean.
  const noRoot = scanOne(yaml);
  assert.equal(noRoot.verdict, "REVIEW");
  assert.ok(rules(noRoot.findings).includes("LOCAL_ACTION_UNSCANNED"));
  // Clean composite on disk: scanned and contained.
  const root = mkdtempSync(join(tmpdir(), "cireach-local-"));
  mkdirSync(join(root, ".github/actions/deploy"), { recursive: true });
  writeFileSync(
    join(root, ".github/actions/deploy/action.yml"),
    [
      "name: deploy",
      "inputs:",
      "  token:",
      "    required: true",
      "runs:",
      "  using: composite",
      "  steps:",
      "    - shell: bash",
      "      run: echo deploy",
    ].join("\n"),
  );
  assert.equal(scanOne(yaml, undefined, root).verdict, "CONTAINED");
  // Composite handing inputs to an unpinned action: REVIEW.
  writeFileSync(
    join(root, ".github/actions/deploy/action.yml"),
    [
      "name: deploy",
      "runs:",
      "  using: composite",
      "  steps:",
      "    - uses: some-vendor/deploy-action@v1",
    ].join("\n"),
  );
  const dirty = scanOne(yaml, undefined, root);
  assert.equal(dirty.verdict, "REVIEW");
  assert.ok(rules(dirty.findings).includes("LOCAL_ACTION_UNSCANNED"));
});

test("OIDC cloud role on branch push without environment is REVIEW", () => {
  const { findings, verdict } = scanOne(
    [
      "on:",
      "  push:",
      "    branches: [main]",
      "permissions:",
      "  contents: read",
      "  id-token: write",
      "jobs:",
      "  deploy:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: aws-actions/configure-aws-credentials@v4",
      "        with:",
      "          role-to-assume: arn:aws:iam::000000000000:role/deploy",
      "          aws-region: us-east-1",
      "      - run: ./deploy.sh",
    ].join("\n"),
  );
  assert.equal(verdict, "REVIEW");
  assert.ok(rules(findings).includes("OIDC_CLOUD_ROLE_BROAD_TRIGGER"));
});

test("OIDC cloud role on release with environment is CONTAINED; on pull_request_target is EXPOSED", () => {
  const shape = (trigger, extra) =>
    [
      `on: ${trigger}`,
      "permissions:",
      "  contents: read",
      "  id-token: write",
      "jobs:",
      "  deploy:",
      "    runs-on: ubuntu-latest",
      ...extra,
      "    steps:",
      "      - uses: google-github-actions/auth@v2",
      "        with:",
      "          workload_identity_provider: projects/1/locations/global/workloadIdentityPools/p/providers/gh",
      "      - run: ./deploy.sh",
    ].join("\n");
  assert.equal(
    scanOne(shape("release", ["    environment: production"])).verdict,
    "CONTAINED",
  );
  assert.equal(scanOne(shape("pull_request_target", [])).verdict, "EXPOSED");
});

test("author_association guard removes false EXPOSED; unproven guard is REVIEW", () => {
  const guarded = scanOne(
    jobYaml("issue_comment", [
      "if: github.event.comment.author_association == 'MEMBER'",
      "runs-on: ubuntu-latest",
      "steps:",
      "  - env:",
      "      T: ${{ secrets.NPM_TOKEN }}",
      "    run: echo ok",
    ]),
  );
  assert.notEqual(guarded.verdict, "EXPOSED");
  assert.ok(rules(guarded.findings).includes("GUARD_RECOGNIZED"));
  const orGuard = scanOne(
    jobYaml("issue_comment", [
      "if: github.event.comment.author_association == 'MEMBER' || github.event.comment.author_association == 'OWNER'",
      "runs-on: ubuntu-latest",
      "steps:",
      "  - env:",
      "      T: ${{ secrets.NPM_TOKEN }}",
      "    run: echo ok",
    ]),
  );
  assert.notEqual(orGuard.verdict, "EXPOSED");
  const bypass = scanOne(
    jobYaml("issue_comment", [
      "if: github.event.comment.author_association == 'MEMBER' || contains(github.event.comment.body, '/deploy')",
      "runs-on: ubuntu-latest",
      "steps:",
      "  - env:",
      "      T: ${{ secrets.NPM_TOKEN }}",
      "    run: echo ok",
    ]),
  );
  assert.equal(bypass.verdict, "REVIEW");
  assert.ok(rules(bypass.findings).includes("SECRET_GUARD_UNPROVEN"));
  const actorGuard = scanOne(
    jobYaml("issue_comment", [
      "if: github.actor == 'release-bot'",
      "runs-on: ubuntu-latest",
      "steps:",
      "  - env:",
      "      T: ${{ secrets.NPM_TOKEN }}",
      "    run: echo ok",
    ]),
  );
  assert.equal(actorGuard.verdict, "REVIEW");
  assert.equal(parseGuard("false"), "never");
  assert.equal(
    parseGuard("github.event.issue.author_association == 'COLLABORATOR'"),
    "trusted-actors",
  );
});

test("if: false job never runs and is not EXPOSED", () => {
  const { findings, verdict } = scanOne(
    jobYaml("pull_request_target", [
      "if: false",
      "runs-on: ubuntu-latest",
      "steps:",
      "  - env:",
      "      T: ${{ secrets.NPM_TOKEN }}",
      "    run: echo ok",
    ]),
  );
  assert.equal(verdict, "CONTAINED");
  assert.ok(rules(findings).includes("JOB_NEVER_RUNS"));
});

test("expanded publish/cloud classes: VAULT, JFROG, SONAR, ARTIFACTORY, NEXUS, CODECOV", () => {
  assert.equal(secretClass("VAULT_TOKEN"), "cloud");
  assert.equal(secretClass("JFROG_ACCESS_TOKEN"), "publish");
  assert.equal(secretClass("SONAR_TOKEN"), "publish");
  assert.equal(secretClass("ARTIFACTORY_API_KEY"), "publish");
  assert.equal(secretClass("NEXUS_PASSWORD"), "publish");
  assert.equal(secretClass("CODECOV_TOKEN"), "publish");
  const { verdict } = scanOne(
    [
      "on:",
      "  push:",
      "    branches: [main]",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  main:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - env:",
      "          T: ${{ secrets.VAULT_TOKEN }}",
      "        run: echo ok",
    ].join("\n"),
  );
  assert.equal(verdict, "REVIEW");
});
