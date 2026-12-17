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
  // Without trigger context the actor object cannot be proven.
  assert.equal(
    parseGuard("github.event.issue.author_association == 'COLLABORATOR'"),
    "unproven",
  );
  assert.equal(
    parseGuard("github.event.issue.author_association == 'COLLABORATOR'", [
      "issues",
    ]),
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

// --- Regression tests from the independent council round 2 probe
// (2026-12-17 evening): HIGH-3 guard bypasses and the medium cases.

function guardedSecretYaml(trigger, guard, extraJobLines = []) {
  return jobYaml(trigger, [
    `if: ${guard}`,
    "runs-on: ubuntu-latest",
    ...extraJobLines,
    "steps:",
    "  - env:",
    "      T: ${{ secrets.NPM_TOKEN }}",
    "    run: echo ok",
  ]);
}

test("HIGH-3: wrong-object author_association guard is REVIEW, never CONTAINED", () => {
  const cases = [
    // Outsider comments on a member's issue.
    ["issue_comment", "github.event.issue.author_association == 'MEMBER'"],
    // Outsider reviews a member's pull request.
    [
      "pull_request_review_comment",
      "github.event.pull_request.author_association == 'MEMBER'",
    ],
    // Outsider comments on a member's discussion.
    [
      "discussion_comment",
      "github.event.discussion.author_association == 'MEMBER'",
    ],
    // Reviewer is the review author, not the pull request author.
    [
      "pull_request_review",
      "github.event.pull_request.author_association == 'OWNER'",
    ],
    // Comment object does not exist as actor on pull_request_target.
    [
      "pull_request_target",
      "github.event.comment.author_association == 'MEMBER'",
    ],
    // No provable actor object on workflow_run at all.
    [
      "workflow_run",
      "github.event.workflow_run.author_association == 'MEMBER'",
    ],
  ];
  for (const [trigger, guard] of cases) {
    const { findings, verdict } = scanOne(guardedSecretYaml(trigger, guard));
    assert.equal(verdict, "REVIEW", `${trigger} ${guard}`);
    assert.ok(rules(findings).includes("SECRET_GUARD_UNPROVEN"), trigger);
    assert.ok(!rules(findings).includes("GUARD_RECOGNIZED"), trigger);
  }
});

test("HIGH-3: negated and comparison-wrapped guards are REVIEW", () => {
  const guards = [
    "(github.event.comment.author_association == 'MEMBER') == false",
    "${{ !(github.event.comment.author_association == 'MEMBER') }}",
    "github.event.comment.author_association != 'NONE'",
    "github.event.comment.author_association == 'MEMBER' == false",
    "github.event.comment.author_association != github.event.issue.author_association",
    "contains(github.event.comment.body, 'MEMBER') && github.event.comment.author_association != github.event.issue.author_association",
    "contains(github.event.comment.author_association, 'MEMBER')",
    'contains(fromJSON(\'["MEMBER", "CONTRIBUTOR"]\'), github.event.comment.author_association)',
    "github.event.comment.author_association == 'CONTRIBUTOR'",
    "github.event.comment.author_association == 'MEMBER' || github.event.comment.author_association == 'NONE'",
    "github.event.comment.author_association == 'MEMBER' || contains(github.event.comment.body, 'MEMBER')",
  ];
  for (const guard of guards) {
    const { findings, verdict } = scanOne(
      guardedSecretYaml("issue_comment", guard),
    );
    assert.equal(verdict, "REVIEW", guard);
    assert.ok(rules(findings).includes("SECRET_GUARD_UNPROVEN"), guard);
  }
});

test("HIGH-3: wrong-object guard with secrets: inherit is REVIEW, not silent", () => {
  const { findings, verdict } = scanOne(
    jobYaml("issue_comment", [
      "if: github.event.issue.author_association == 'MEMBER'",
      "uses: octo-org/shared/.github/workflows/deploy.yml@main",
      "secrets: inherit",
    ]),
  );
  assert.equal(verdict, "REVIEW");
  assert.ok(rules(findings).includes("SECRETS_INHERIT"));
});

test("HIGH-3: correct-object guards stay recognised per trigger", () => {
  const cases = [
    ["issue_comment", "github.event.comment.author_association == 'MEMBER'"],
    [
      "discussion_comment",
      "github.event.comment.author_association == 'OWNER'",
    ],
    [
      "pull_request_review_comment",
      "'COLLABORATOR' == github.event.comment.author_association",
    ],
    [
      "pull_request_review",
      "github.event.review.author_association == 'MEMBER'",
    ],
    [
      "pull_request_target",
      "github.event.pull_request.author_association == 'MEMBER'",
    ],
    ["issues", "github.event.issue.author_association == 'MEMBER'"],
    ["discussion", "github.event.discussion.author_association == 'OWNER'"],
    // Exact contains(fromJSON([...]), actor) form, every value trusted.
    [
      "issue_comment",
      'contains(fromJSON(\'["MEMBER", "OWNER"]\'), github.event.comment.author_association)',
    ],
    // Extra conjuncts only narrow a proven branch.
    [
      "issue_comment",
      "github.event.comment.author_association == 'MEMBER' && contains(github.event.comment.body, '/deploy')",
    ],
    // Bracket form of the property.
    ["issue_comment", "github.event.comment['author_association'] == 'MEMBER'"],
  ];
  for (const [trigger, guard] of cases) {
    const { findings, verdict } = scanOne(guardedSecretYaml(trigger, guard));
    assert.notEqual(verdict, "EXPOSED", `${trigger} ${guard}`);
    assert.ok(rules(findings).includes("GUARD_RECOGNIZED"), trigger);
    assert.ok(!rules(findings).includes("SECRET_GUARD_UNPROVEN"), trigger);
  }
  // Multi-trigger: the guard must be provable for every trigger.
  const mixed = scanOne(
    [
      "on: [issue_comment, pull_request_target]",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  main:",
      "    if: github.event.comment.author_association == 'MEMBER'",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - env:",
      "          T: ${{ secrets.NPM_TOKEN }}",
      "        run: echo ok",
    ].join("\n"),
  );
  assert.equal(mixed.verdict, "REVIEW");
  assert.ok(rules(mixed.findings).includes("SECRET_GUARD_UNPROVEN"));
});

test("guard placement: step guard does not cover job/workflow env secrets", () => {
  // Secret in step env behind a correct step guard: recognised.
  const stepGuarded = scanOne(
    jobYaml("issue_comment", [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - if: github.event.comment.author_association == 'MEMBER'",
      "    env:",
      "      T: ${{ secrets.NPM_TOKEN }}",
      "    run: echo ok",
    ]),
  );
  assert.ok(rules(stepGuarded.findings).includes("GUARD_RECOGNIZED"));
  // Secret in job env is issued to the job even if the step is guarded.
  const jobEnv = scanOne(
    jobYaml("issue_comment", [
      "runs-on: ubuntu-latest",
      "env:",
      "  T: ${{ secrets.NPM_TOKEN }}",
      "steps:",
      "  - if: github.event.comment.author_association == 'MEMBER'",
      "    run: echo ok",
    ]),
  );
  assert.equal(jobEnv.verdict, "EXPOSED");
  // Secret in workflow env likewise.
  const workflowEnv = scanOne(
    [
      "on: issue_comment",
      "permissions:",
      "  contents: read",
      "env:",
      "  T: ${{ secrets.NPM_TOKEN }}",
      "jobs:",
      "  main:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - if: github.event.comment.author_association == 'MEMBER'",
      "        run: echo ok",
    ].join("\n"),
  );
  assert.equal(workflowEnv.verdict, "EXPOSED");
  // Wrong-object step guard: REVIEW.
  const wrongStep = scanOne(
    jobYaml("issue_comment", [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - if: github.event.issue.author_association == 'MEMBER'",
      "    env:",
      "      T: ${{ secrets.NPM_TOKEN }}",
      "    run: echo ok",
    ]),
  );
  assert.equal(wrongStep.verdict, "REVIEW");
  assert.ok(rules(wrongStep.findings).includes("SECRET_GUARD_UNPROVEN"));
});

test("OIDC: hand-rolled mint and bare id-token on broad triggers are REVIEW", () => {
  const shape = (triggerLines, stepLines, extra = []) =>
    [
      ...triggerLines,
      "permissions:",
      "  contents: read",
      "  id-token: write",
      "jobs:",
      "  deploy:",
      "    runs-on: ubuntu-latest",
      ...extra,
      "    steps:",
      ...stepLines,
    ].join("\n");
  const branchPush = ["on:", "  push:", "    branches: [main]"];
  // curl mint with audience, no known cloud action.
  const curlMint = scanOne(
    shape(branchPush, [
      '      - run: curl -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=prod"',
    ]),
  );
  assert.equal(curlMint.verdict, "REVIEW");
  assert.ok(rules(curlMint.findings).includes("OIDC_TOKEN_BROAD_TRIGGER"));
  // Pinned oidc-exchange action with an audience input.
  const exchange = scanOne(
    shape(branchPush, [
      "      - uses: some-vendor/oidc-exchange@0123456789abcdef0123456789abcdef01234567",
      "        with:",
      "          audience: prod",
    ]),
  );
  assert.equal(exchange.verdict, "REVIEW");
  assert.ok(rules(exchange.findings).includes("OIDC_TOKEN_BROAD_TRIGGER"));
  // Bare id-token: write, no evidence at all, branch push.
  const bare = scanOne(shape(branchPush, ["      - run: echo hi"]));
  assert.equal(bare.verdict, "REVIEW");
  assert.ok(rules(bare.findings).includes("OIDC_TOKEN_BROAD_TRIGGER"));
  // Schedule and unknown triggers too, environment does not prove it.
  const scheduled = scanOne(
    shape(
      ["on:", "  schedule:", "    - cron: '0 0 * * *'"],
      ["      - run: echo hi"],
    ),
  );
  assert.equal(scheduled.verdict, "REVIEW");
  const withEnv = scanOne(
    shape(
      branchPush,
      ["      - run: echo hi"],
      ["    environment: production"],
    ),
  );
  assert.equal(withEnv.verdict, "REVIEW");
  // Narrow triggers stay contained: release and tag push.
  assert.equal(
    scanOne(shape(["on: release"], ["      - run: echo hi"])).verdict,
    "CONTAINED",
  );
  assert.equal(
    scanOne(
      shape(["on:", "  push:", "    tags: ['v*']"], ["      - run: echo hi"]),
    ).verdict,
    "CONTAINED",
  );
});

test("runs-on expression labels are REVIEW unless matrix proves hosted", () => {
  const shape = (runsOn, extra = []) =>
    jobYaml("pull_request", [
      ...extra,
      `runs-on: ${runsOn}`,
      "steps:",
      "  - run: npm test",
    ]);
  for (const label of [
    "${{ vars.RUNNER_LABEL }}",
    "${{ inputs.runner }}",
    "${{ needs.pick.outputs.runner }}",
    "${{ matrix.os }}",
  ]) {
    const { findings, verdict } = scanOne(shape(label));
    assert.equal(verdict, "REVIEW", label);
    assert.ok(rules(findings).includes("SELF_HOSTED_UNTRUSTED"), label);
  }
  // Matrix axis with a custom label value: REVIEW.
  const customMatrix = scanOne(
    shape("${{ matrix.os }}", [
      "strategy:",
      "  matrix:",
      "    os: [ubuntu-latest, gpu-runner]",
    ]),
  );
  assert.equal(customMatrix.verdict, "REVIEW");
  // Matrix axis proven hosted stays contained (also covered above).
  const hostedMatrix = scanOne(
    shape("${{ matrix.os }}", [
      "strategy:",
      "  matrix:",
      "    os: [ubuntu-24.04, macos-15, windows-2025]",
    ]),
  );
  assert.equal(hostedMatrix.verdict, "CONTAINED");
  // Self-hosted on an unknown trigger (watch) is REVIEW, not silent.
  const watch = scanOne(
    jobYaml("watch", [
      "runs-on: [self-hosted, linux]",
      "steps:",
      "  - run: echo hi",
    ]),
  );
  assert.equal(watch.verdict, "REVIEW");
  assert.ok(rules(watch.findings).includes("SELF_HOSTED_UNTRUSTED"));
});

test("pwn: literal refs/pull head and head sha via env are caught", () => {
  const literal = scanOne(
    jobYaml("pull_request_target", [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - uses: actions/checkout@v4",
      "    with:",
      "      ref: refs/pull/123/head",
      "  - run: npm test",
    ]),
  );
  assert.equal(literal.verdict, "REVIEW");
  assert.ok(rules(literal.findings).includes("PWN_REQUEST_CHECKOUT"));
  const viaJobEnv = scanOne(
    jobYaml("pull_request_target", [
      "runs-on: ubuntu-latest",
      "env:",
      "  HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
      "steps:",
      "  - uses: actions/checkout@v4",
      "    with:",
      "      ref: ${{ env.HEAD_SHA }}",
      "  - run: npm test",
    ]),
  );
  assert.ok(rules(viaJobEnv.findings).includes("PWN_REQUEST_CHECKOUT"));
  const viaStepEnvRun = scanOne(
    jobYaml("pull_request_target", [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - env:",
      "      HEAD_REF: ${{ github.head_ref }}",
      "    run: git fetch origin $HEAD_REF && git checkout FETCH_HEAD",
    ]),
  );
  assert.ok(rules(viaStepEnvRun.findings).includes("PWN_REQUEST_CHECKOUT"));
  // Echoing a head-derived env var is not a checkout.
  const echoOnly = scanOne(
    jobYaml("pull_request_target", [
      "runs-on: ubuntu-latest",
      "env:",
      "  HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
      "steps:",
      "  - run: echo $HEAD_SHA",
    ]),
  );
  assert.ok(!rules(echoOnly.findings).includes("PWN_REQUEST_CHECKOUT"));
});

test("github.token to unpinned action with write scope is REVIEW", () => {
  const shape = (perms, uses, tokenExpr) =>
    [
      "on:",
      "  push:",
      "    branches: [main]",
      "permissions:",
      ...perms,
      "jobs:",
      "  main:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      `      - uses: ${uses}`,
      "        with:",
      `          token: ${tokenExpr}`,
    ].join("\n");
  const write = scanOne(
    shape(
      ["  contents: write"],
      "some-vendor/release-action@v1",
      "${{ github.token }}",
    ),
  );
  assert.equal(write.verdict, "REVIEW");
  assert.ok(rules(write.findings).includes("TOKEN_TO_UNPINNED_ACTION"));
  const secretToken = scanOne(
    shape(
      ["  contents: write"],
      "docker://some-vendor/tool:latest",
      "${{ secrets.GITHUB_TOKEN }}",
    ),
  );
  assert.ok(rules(secretToken.findings).includes("TOKEN_TO_UNPINNED_ACTION"));
  // Read-only token to an unpinned action, and write token to a
  // pinned action, are not flagged by this rule.
  const readOnly = scanOne(
    shape(
      ["  contents: read"],
      "some-vendor/release-action@v1",
      "${{ github.token }}",
    ),
  );
  assert.ok(!rules(readOnly.findings).includes("TOKEN_TO_UNPINNED_ACTION"));
  const pinned = scanOne(
    shape(
      ["  contents: write"],
      "some-vendor/release-action@0123456789abcdef0123456789abcdef01234567",
      "${{ github.token }}",
    ),
  );
  assert.ok(!rules(pinned.findings).includes("TOKEN_TO_UNPINNED_ACTION"));
  // toJSON(github) serialises the token too.
  assert.deepEqual(findSecretRefs("${{ toJSON(github) }}"), ["GITHUB_TOKEN"]);
  assert.deepEqual(findSecretRefs("${{ github.token }}"), ["GITHUB_TOKEN"]);
});

test("secret via job outputs reaches needs consumers; source guard covers it", () => {
  const shape = (sourceGuard) =>
    [
      "on: issue_comment",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  produce:",
      ...(sourceGuard ? [`    if: ${sourceGuard}`] : []),
      "    runs-on: ubuntu-latest",
      "    outputs:",
      "      token: ${{ secrets.NPM_TOKEN }}",
      "    steps:",
      "      - run: echo ok",
      "  consume:",
      "    needs: produce",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - env:",
      "          T: ${{ needs.produce.outputs.token }}",
      "        run: echo ok",
    ].join("\n");
  const unguarded = scanOne(shape(null));
  assert.ok(
    unguarded.findings.some(
      (f) => f.rule === "SECRET_ON_UNTRUSTED_TRIGGER" && f.job === "consume",
    ),
  );
  const guarded = scanOne(
    shape("github.event.comment.author_association == 'MEMBER'"),
  );
  assert.notEqual(guarded.verdict, "EXPOSED");
  assert.ok(
    !guarded.findings.some((f) => f.rule === "SECRET_ON_UNTRUSTED_TRIGGER"),
  );
});

test("secret hand-offs: docker step env, dynamic uses, reusable ref, docker composite", () => {
  const dockerEnv = scanOne(
    jobYaml("workflow_dispatch", [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - uses: docker://alpine:3.20",
      "    env:",
      "      T: ${{ secrets.CHAT_WEBHOOK }}",
    ]),
  );
  assert.ok(rules(dockerEnv.findings).includes("SECRET_TO_UNPINNED_ACTION"));
  const dynamicUses = scanOne(
    jobYaml("workflow_dispatch", [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - uses: ${{ matrix.action }}",
      "    with:",
      "      token: ${{ secrets.CHAT_WEBHOOK }}",
    ]),
  );
  assert.ok(rules(dynamicUses.findings).includes("SECRET_TO_UNPINNED_ACTION"));
  const reusable = scanOne(
    jobYaml("workflow_dispatch", [
      "uses: octo-org/shared/.github/workflows/deploy.yml@main",
      "secrets:",
      "  token: ${{ secrets.NPM_TOKEN }}",
    ]),
  );
  assert.ok(rules(reusable.findings).includes("SECRET_TO_UNPINNED_ACTION"));
  // Local docker composite action image is not scanned: REVIEW.
  const root = mkdtempSync(join(tmpdir(), "cireach-docker-"));
  mkdirSync(join(root, ".github/actions/tool"), { recursive: true });
  writeFileSync(
    join(root, ".github/actions/tool/action.yml"),
    ["name: tool", "runs:", "  using: docker", "  image: Dockerfile"].join(
      "\n",
    ),
  );
  const dockerComposite = scanOne(
    jobYaml("workflow_dispatch", [
      "runs-on: ubuntu-latest",
      "steps:",
      "  - uses: ./.github/actions/tool",
      "    with:",
      "      token: ${{ secrets.NPM_TOKEN }}",
    ]),
    undefined,
    root,
  );
  assert.equal(dockerComposite.verdict, "REVIEW");
  assert.ok(rules(dockerComposite.findings).includes("LOCAL_ACTION_UNSCANNED"));
});

test("runs-on matrix include values and env override untainting", () => {
  const includeHosted = scanOne(
    jobYaml("pull_request", [
      "strategy:",
      "  matrix:",
      "    include:",
      "      - os: ubuntu-latest",
      "      - os: windows-latest",
      "runs-on: ${{ matrix.os }}",
      "steps:",
      "  - run: npm test",
    ]),
  );
  assert.equal(includeHosted.verdict, "CONTAINED");
  const includeCustom = scanOne(
    jobYaml("pull_request", [
      "strategy:",
      "  matrix:",
      "    os: [ubuntu-latest]",
      "    include:",
      "      - os: gpu-runner",
      "runs-on: ${{ matrix.os }}",
      "steps:",
      "  - run: npm test",
    ]),
  );
  assert.equal(includeCustom.verdict, "REVIEW");
  // Step env redefining the variable to a literal ref untaints it.
  const overridden = scanOne(
    jobYaml("pull_request_target", [
      "runs-on: ubuntu-latest",
      "env:",
      "  HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
      "steps:",
      "  - uses: actions/checkout@v4",
      "    env:",
      "      HEAD_SHA: main",
      "    with:",
      "      ref: ${{ env.HEAD_SHA }}",
    ]),
  );
  assert.ok(!rules(overridden.findings).includes("PWN_REQUEST_CHECKOUT"));
});

// --- Regression tests from the independent council round 3 probe
// (2026-12-17 evening): inherit to a movable ref, double-quoted
// guard literals, and their relatives.

test("inherit to unpinned reusable ref warns even behind a correct guard", () => {
  const shape = (uses, extra = []) =>
    jobYaml("issue_comment", [
      "if: github.event.comment.author_association == 'MEMBER'",
      ...(uses === null ? [] : [`uses: ${uses}`]),
      "secrets: inherit",
      ...extra,
    ]);
  // Movable refs: branch, tag, short SHA, no ref, dynamic, missing.
  for (const uses of [
    "octo-org/shared/.github/workflows/deploy.yml@main",
    "octo-org/shared/.github/workflows/deploy.yml@v1",
    "octo-org/shared/.github/workflows/deploy.yml@0123456",
    "octo-org/shared/.github/workflows/deploy.yml",
    "${{ matrix.workflow }}",
    null,
  ]) {
    const { findings, verdict } = scanOne(shape(uses));
    assert.equal(verdict, "REVIEW", String(uses));
    assert.ok(
      rules(findings).includes("SECRETS_INHERIT_UNPINNED_REF"),
      String(uses),
    );
    // The guard still suppresses the plain inherit finding; only
    // the movable-ref supply-chain warning remains.
    assert.ok(!rules(findings).includes("SECRETS_INHERIT"), String(uses));
  }
  // Full-SHA pin and local workflow: immovable, guard holds.
  for (const uses of [
    "octo-org/shared/.github/workflows/deploy.yml@0123456789abcdef0123456789abcdef01234567",
    "./.github/workflows/deploy.yml",
  ]) {
    const { findings, verdict } = scanOne(shape(uses));
    assert.equal(verdict, "CONTAINED", uses);
    assert.ok(!rules(findings).includes("SECRETS_INHERIT_UNPINNED_REF"), uses);
  }
  // A local path with a ref is not a valid local reusable call and
  // proves nothing about the code that receives the secrets.
  const localRef = scanOne(shape("./.github/workflows/deploy.yml@main"));
  assert.equal(localRef.verdict, "REVIEW");
  assert.ok(rules(localRef.findings).includes("SECRETS_INHERIT_UNPINNED_REF"));
});

test("inherit unpinned relatives: unguarded, trusted trigger, keyword variants", () => {
  // Unguarded on an untrusted trigger: both findings, EXPOSED.
  const unguarded = scanOne(
    jobYaml("issue_comment", [
      "uses: octo-org/shared/.github/workflows/deploy.yml@main",
      "secrets: inherit",
    ]),
  );
  assert.equal(unguarded.verdict, "EXPOSED");
  assert.ok(rules(unguarded.findings).includes("SECRETS_INHERIT"));
  assert.ok(rules(unguarded.findings).includes("SECRETS_INHERIT_UNPINNED_REF"));
  // Trusted trigger, no guard: movable ref still warns, like a
  // secret handed to an unpinned action on workflow_dispatch.
  const trusted = scanOne(
    jobYaml("workflow_dispatch", [
      "uses: octo-org/shared/.github/workflows/deploy.yml@main",
      "secrets: inherit",
    ]),
  );
  assert.equal(trusted.verdict, "REVIEW");
  assert.ok(rules(trusted.findings).includes("SECRETS_INHERIT_UNPINNED_REF"));
  // Pinned on a trusted trigger: only the plain inherit warning.
  const pinned = scanOne(
    jobYaml("workflow_dispatch", [
      "uses: octo-org/shared/.github/workflows/deploy.yml@0123456789abcdef0123456789abcdef01234567",
      "secrets: inherit",
    ]),
  );
  assert.ok(rules(pinned.findings).includes("SECRETS_INHERIT"));
  assert.ok(!rules(pinned.findings).includes("SECRETS_INHERIT_UNPINNED_REF"));
  // Keyword variants are never dropped: quoted and upper-case
  // inherit behind a correct guard to a movable ref still warn.
  for (const keyword of ['"inherit"', "INHERIT"]) {
    const { findings, verdict } = scanOne(
      jobYaml("issue_comment", [
        "if: github.event.comment.author_association == 'MEMBER'",
        "uses: octo-org/shared/.github/workflows/deploy.yml@main",
        `secrets: ${keyword}`,
      ]),
    );
    assert.equal(verdict, "REVIEW", keyword);
    assert.ok(
      rules(findings).includes("SECRETS_INHERIT_UNPINNED_REF"),
      keyword,
    );
  }
  // Named secrets to a movable reusable ref behind a correct guard
  // keep warning through SECRET_TO_UNPINNED_ACTION (guard proves
  // the actor, not the provenance).
  const named = scanOne(
    jobYaml("issue_comment", [
      "if: github.event.comment.author_association == 'MEMBER'",
      "uses: octo-org/shared/.github/workflows/deploy.yml@main",
      "secrets:",
      "  token: ${{ secrets.NPM_TOKEN }}",
    ]),
  );
  assert.equal(named.verdict, "REVIEW");
  assert.ok(rules(named.findings).includes("SECRET_TO_UNPINNED_ACTION"));
});

test("guard string literals must be single-quoted (GitHub expression syntax)", () => {
  // Both directions, directly on parseGuard.
  assert.equal(
    parseGuard("github.event.comment.author_association == 'MEMBER'", [
      "issue_comment",
    ]),
    "trusted-actors",
  );
  assert.equal(
    parseGuard('github.event.comment.author_association == "MEMBER"', [
      "issue_comment",
    ]),
    "unproven",
  );
  // Double-quoted variants are invalid GitHub expression syntax:
  // value, reversed value, bracket property, fromJSON argument,
  // and a double-quoted extra conjunct next to a provable term.
  const unproven = [
    'github.event.comment.author_association == "MEMBER"',
    '"MEMBER" == github.event.comment.author_association',
    "github.event.comment[\"author_association\"] == 'MEMBER'",
    "contains(fromJSON(\"['MEMBER']\"), github.event.comment.author_association)",
    'contains(fromJSON(\'["MEMBER"]\'), github.event.comment["author_association"])',
    "github.event.comment.author_association == 'MEMBER' && contains(github.event.comment.body, \"/deploy\")",
    "github.event.comment.author_association == `MEMBER`",
  ];
  for (const guard of unproven) {
    assert.equal(parseGuard(guard, ["issue_comment"]), "unproven", guard);
    const { findings, verdict } = scanOne(
      guardedSecretYaml("issue_comment", guard),
    );
    assert.equal(verdict, "REVIEW", guard);
    assert.ok(rules(findings).includes("SECRET_GUARD_UNPROVEN"), guard);
    assert.ok(!rules(findings).includes("GUARD_RECOGNIZED"), guard);
  }
  // Single-quoted forms stay proven, including the JSON double
  // quotes inside the single-quoted fromJSON argument and a
  // single-quoted extra conjunct.
  const proven = [
    "github.event.comment.author_association == 'MEMBER'",
    "github.event.comment['author_association'] == 'MEMBER'",
    'contains(fromJSON(\'["MEMBER", "OWNER"]\'), github.event.comment.author_association)',
    "github.event.comment.author_association == 'MEMBER' && contains(github.event.comment.body, '/deploy')",
  ];
  for (const guard of proven) {
    assert.equal(parseGuard(guard, ["issue_comment"]), "trusted-actors", guard);
    const { findings, verdict } = scanOne(
      guardedSecretYaml("issue_comment", guard),
    );
    assert.notEqual(verdict, "EXPOSED", guard);
    assert.ok(rules(findings).includes("GUARD_RECOGNIZED"), guard);
    assert.ok(!rules(findings).includes("SECRET_GUARD_UNPROVEN"), guard);
  }
});
