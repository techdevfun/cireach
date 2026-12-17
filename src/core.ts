/**
 * cireach core: credential reachability for GitHub Actions workflows.
 *
 * The question this answers, per secret: which triggers can reach it,
 * who can fire those triggers, and what else shares the job. It never
 * reads secret values and never calls the network; it models what the
 * workflow files declare. Anything the files cannot prove (repository
 * default token permissions, environment protection rules) is reported
 * as REVIEW, never guessed.
 */
import { readdirSync, readFileSync, existsSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import {
  parseYaml,
  asMap,
  asList,
  asString,
  YamlUnsupported,
  type YamlValue,
} from "./yaml.js";

export type Trust = "untrusted" | "fork" | "trusted" | "unknown";
export type Severity = "error" | "warning" | "info";
export type Verdict = "EXPOSED" | "REVIEW" | "CONTAINED" | "UNKNOWN";

/**
 * Triggers an outsider can fire while repository secrets are still
 * issued to the run. pull_request_target, issue_comment and friends
 * execute in the base repository context with secrets available.
 */
const UNTRUSTED_TRIGGERS = new Set([
  "pull_request_target",
  "issue_comment",
  "issues",
  "discussion",
  "discussion_comment",
  "pull_request_review",
  "pull_request_review_comment",
  "workflow_run",
]);

/**
 * pull_request runs fork code, but GitHub withholds repository
 * secrets from fork runs and downgrades GITHUB_TOKEN to read-only.
 * The residual risks are self-hosted runners and same-repo branches.
 */
const FORK_TRIGGERS = new Set(["pull_request"]);

const TRUSTED_TRIGGERS = new Set([
  "push",
  "release",
  "workflow_dispatch",
  "workflow_call",
  "schedule",
  "merge_group",
  "repository_dispatch",
  "create",
  "delete",
  "deployment",
  "deployment_status",
  "label",
  "milestone",
  "gollum",
  "page_build",
  "registry_package",
  "status",
  "check_run",
  "check_suite",
  "watch",
  "fork",
  "public",
  "project",
  "project_card",
  "project_column",
  "personal_access_token_request",
]);

export function triggerTrust(event: string): Trust {
  if (UNTRUSTED_TRIGGERS.has(event)) return "untrusted";
  if (FORK_TRIGGERS.has(event)) return "fork";
  if (TRUSTED_TRIGGERS.has(event)) return "trusted";
  return "unknown";
}

/** Secret-name classes whose blast radius is "publish as us". */
const PUBLISH_CLASS =
  /(NPM|PYPI|DOCKER|SIGN|RELEASE|PUBLISH|REGISTRY|CARGO|GEM|NUGET|MAVEN|GRADLE|APPLE|PLAY_STORE|APP_STORE|PRIVATE_KEY|SSH_KEY|DEPLOY)/i;
const CLOUD_CLASS = /^(AWS_|AZURE_|GCP_|GOOGLE_|KUBECONFIG|TF_|TERRAFORM)/i;

export function secretClass(name: string): "publish" | "cloud" | "other" {
  if (PUBLISH_CLASS.test(name)) return "publish";
  if (CLOUD_CLASS.test(name)) return "cloud";
  return "other";
}

export interface TriggerInfo {
  event: string;
  trust: Trust;
  /** push limited to tags (publish-shaped) vs branches (broad). */
  tagOnly: boolean;
}

export interface SecretUse {
  name: string;
  context: "env" | "with" | "run" | "if" | "other";
  stepUses: string | null;
}

export interface JobInfo {
  id: string;
  workflowFile: string;
  secrets: SecretUse[];
  inheritsSecrets: boolean;
  reusableUses: string | null;
  environment: string | null;
  runsOn: string[];
  permissions: { [k: string]: string } | string | null;
  checkoutUntrustedRef: boolean;
}

export interface WorkflowInfo {
  file: string;
  name: string;
  triggers: TriggerInfo[];
  permissions: { [k: string]: string } | string | null;
  jobs: JobInfo[];
  parseError: string | null;
  raw: string;
}

export interface Finding {
  rule: string;
  severity: Severity;
  secret: string | null;
  workflow: string;
  job: string | null;
  trigger: string | null;
  line: number | null;
  message: string;
  fix: string;
}

export interface SecretReach {
  name: string;
  class: "publish" | "cloud" | "other";
  workflows: string[];
  jobs: string[];
  triggers: { event: string; trust: Trust }[];
  worstTrust: Trust;
  environmentGated: boolean;
}

export interface ScanResult {
  root: string;
  workflows: WorkflowInfo[];
  findings: Finding[];
  inventory: SecretReach[];
  verdict: Verdict;
}

const SECRET_RE =
  /\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}|\$\{\{\s*secrets\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]\s*\}\}/g;

export function findSecretRefs(text: string): string[] {
  const names: string[] = [];
  for (const match of text.matchAll(SECRET_RE)) {
    const name = match[1] ?? match[2];
    if (name) names.push(name);
  }
  return names;
}

function collectSecrets(
  value: YamlValue | undefined,
  context: SecretUse["context"],
  stepUses: string | null,
  out: SecretUse[],
): void {
  if (typeof value === "string") {
    for (const name of findSecretRefs(value)) {
      out.push({ name, context, stepUses });
    }
  } else if (Array.isArray(value)) {
    for (const item of value) collectSecrets(item, context, stepUses, out);
  } else if (value && typeof value === "object") {
    for (const item of Object.values(value)) {
      collectSecrets(item, context, stepUses, out);
    }
  }
}

function parsePermissions(
  value: YamlValue | undefined,
): { [k: string]: string } | string | null {
  const s = asString(value);
  if (s !== null) return s;
  const map = asMap(value);
  if (!map) return null;
  const out: { [k: string]: string } = {};
  for (const [k, v] of Object.entries(map)) {
    const val = asString(v);
    if (val !== null) out[k] = val;
  }
  return out;
}

function parseTriggers(onValue: YamlValue | undefined): TriggerInfo[] {
  const events: { event: string; config: YamlValue }[] = [];
  const single = asString(onValue);
  if (single !== null) events.push({ event: single, config: null });
  for (const item of asList(onValue)) {
    const s = asString(item);
    if (s !== null) events.push({ event: s, config: null });
  }
  const map = asMap(onValue);
  if (map) {
    for (const [event, config] of Object.entries(map)) {
      events.push({ event, config });
    }
  }
  return events.map(({ event, config }) => {
    let tagOnly = false;
    const cfg = asMap(config);
    if (event === "push" && cfg) {
      const hasTags =
        cfg["tags"] !== undefined || cfg["tags-ignore"] !== undefined;
      const hasBranches =
        cfg["branches"] !== undefined || cfg["branches-ignore"] !== undefined;
      tagOnly = hasTags && !hasBranches;
    }
    return { event, trust: triggerTrust(event), tagOnly };
  });
}

function parseJob(
  id: string,
  raw: YamlValue,
  workflowFile: string,
  workflowEnv: YamlValue | undefined,
): JobInfo {
  const job = asMap(raw) ?? {};
  const secrets: SecretUse[] = [];
  collectSecrets(workflowEnv, "env", null, secrets);
  collectSecrets(job["env"], "env", null, secrets);
  collectSecrets(job["if"], "if", null, secrets);
  collectSecrets(job["outputs"], "other", null, secrets);

  let checkoutUntrustedRef = false;
  for (const stepRaw of asList(job["steps"])) {
    const step = asMap(stepRaw);
    if (!step) continue;
    const uses = asString(step["uses"]);
    collectSecrets(step["env"], "env", uses, secrets);
    collectSecrets(step["with"], "with", uses, secrets);
    collectSecrets(step["run"], "run", uses, secrets);
    collectSecrets(step["if"], "if", uses, secrets);
    if (uses && /^actions\/checkout(@|$)/.test(uses)) {
      const withMap = asMap(step["with"]);
      const ref = withMap ? asString(withMap["ref"]) : null;
      if (
        ref &&
        /(pull_request\.head|github\.head_ref|workflow_run\.head)/.test(ref)
      ) {
        checkoutUntrustedRef = true;
      }
    }
  }

  const reusableUses = asString(job["uses"]);
  let inheritsSecrets = false;
  const jobSecrets = job["secrets"];
  if (asString(jobSecrets) === "inherit") {
    inheritsSecrets = true;
  } else {
    collectSecrets(jobSecrets, "with", reusableUses, secrets);
  }

  const envRaw = job["environment"];
  const environment =
    asString(envRaw) ?? asString(asMap(envRaw)?.["name"]) ?? null;

  const runsOn: string[] = [];
  const runsOnRaw = job["runs-on"];
  const runsOnStr = asString(runsOnRaw);
  if (runsOnStr !== null) runsOn.push(runsOnStr);
  for (const item of asList(runsOnRaw)) {
    const s = asString(item);
    if (s !== null) runsOn.push(s);
  }
  const runsOnMap = asMap(runsOnRaw);
  if (runsOnMap) {
    for (const item of asList(runsOnMap["labels"])) {
      const s = asString(item);
      if (s !== null) runsOn.push(s);
    }
    const label = asString(runsOnMap["label"]);
    if (label !== null) runsOn.push(label);
  }

  return {
    id,
    workflowFile,
    secrets,
    inheritsSecrets,
    reusableUses,
    environment,
    runsOn,
    permissions: parsePermissions(job["permissions"]),
    checkoutUntrustedRef,
  };
}

export function parseWorkflow(file: string, raw: string): WorkflowInfo {
  try {
    const doc = asMap(parseYaml(raw));
    if (!doc) {
      return {
        file,
        name: file,
        triggers: [],
        permissions: null,
        jobs: [],
        parseError: "workflow is not a mapping",
        raw,
      };
    }
    // YAML 1.1 parsers read the key `on` as boolean true; ours keeps
    // the string, but accept both spellings defensively.
    const onValue = doc["on"] ?? doc["true"];
    const jobsMap = asMap(doc["jobs"]) ?? {};
    const jobs = Object.entries(jobsMap).map(([id, jobRaw]) =>
      parseJob(id, jobRaw, file, doc["env"]),
    );
    return {
      file,
      name: asString(doc["name"]) ?? file,
      triggers: parseTriggers(onValue),
      permissions: parsePermissions(doc["permissions"]),
      jobs,
      parseError: null,
      raw,
    };
  } catch (err) {
    const message =
      err instanceof YamlUnsupported
        ? `${err.message} (line ${err.line})`
        : err instanceof Error
          ? err.message
          : String(err);
    return {
      file,
      name: file,
      triggers: [],
      permissions: null,
      jobs: [],
      parseError: message,
      raw,
    };
  }
}

function lineOf(raw: string, needle: string): number | null {
  const idx = raw.indexOf(needle);
  if (idx < 0) return null;
  return raw.slice(0, idx).split("\n").length;
}

const WRITE_SCOPES = [
  "contents",
  "packages",
  "id-token",
  "actions",
  "deployments",
  "security-events",
  "pull-requests",
  "issues",
  "statuses",
  "checks",
];

function writeScopes(
  perms: { [k: string]: string } | string | null,
): string[] | null {
  if (perms === null) return null; // undeclared: repository default
  if (typeof perms === "string") {
    if (perms === "write-all") return [...WRITE_SCOPES];
    return [];
  }
  return WRITE_SCOPES.filter((scope) => perms[scope] === "write");
}

function isPinnedSha(uses: string): boolean {
  const at = uses.lastIndexOf("@");
  if (at < 0) return false;
  return /^[0-9a-f]{40}$/i.test(uses.slice(at + 1));
}

function isFirstParty(uses: string): boolean {
  return uses.startsWith("actions/") || uses.startsWith("github/");
}

const GITHUB_HOSTED = /^(ubuntu|windows|macos)-/;

export function analyze(workflows: WorkflowInfo[]): Finding[] {
  const findings: Finding[] = [];
  const add = (f: Finding) => findings.push(f);

  for (const wf of workflows) {
    if (wf.parseError) {
      add({
        rule: "WORKFLOW_UNPARSED",
        severity: "warning",
        secret: null,
        workflow: wf.file,
        job: null,
        trigger: null,
        line: null,
        message: `could not parse workflow (${wf.parseError}); reachability unknown`,
        fix: "simplify the YAML construct named above, or audit this workflow by hand",
      });
      continue;
    }
    const untrusted = wf.triggers.filter((t) => t.trust === "untrusted");
    const fork = wf.triggers.filter((t) => t.trust === "fork");
    const unknown = wf.triggers.filter((t) => t.trust === "unknown");

    for (const job of wf.jobs) {
      const secretNames = [...new Set(job.secrets.map((s) => s.name))];
      const realSecrets = secretNames.filter((n) => n !== "GITHUB_TOKEN");
      const perms = job.permissions ?? wf.permissions;
      const writes = writeScopes(perms);

      if (job.inheritsSecrets) {
        add({
          rule: "SECRETS_INHERIT",
          severity: untrusted.length > 0 ? "error" : "warning",
          secret: null,
          workflow: wf.file,
          job: job.id,
          trigger: untrusted[0]?.event ?? null,
          line: lineOf(wf.raw, "secrets: inherit"),
          message: `job "${job.id}" passes every repository secret to reusable workflow ${job.reusableUses ?? "(unknown)"} via secrets: inherit`,
          fix: "pass only the named secrets the called workflow needs",
        });
      }

      for (const name of realSecrets) {
        for (const trigger of untrusted) {
          add({
            rule: "SECRET_ON_UNTRUSTED_TRIGGER",
            severity: "error",
            secret: name,
            workflow: wf.file,
            job: job.id,
            trigger: trigger.event,
            line: lineOf(wf.raw, `secrets.${name}`),
            message: `secret ${name} is issued to job "${job.id}", which an outsider can fire via ${trigger.event}`,
            fix: "move secret-bearing work to a trusted trigger (push, release, workflow_dispatch) or gate it behind an environment with required reviewers",
          });
        }
        const cls = secretClass(name);
        if (cls === "publish" || cls === "cloud") {
          const broad = wf.triggers.filter(
            (t) =>
              t.trust === "untrusted" ||
              (t.event === "push" && !t.tagOnly) ||
              t.event === "schedule",
          );
          if (broad.length > 0 && job.environment === null) {
            add({
              rule: "PUBLISH_KEY_BROAD_TRIGGER",
              severity: "warning",
              secret: name,
              workflow: wf.file,
              job: job.id,
              trigger: broad[0]?.event ?? null,
              line: lineOf(wf.raw, `secrets.${name}`),
              message: `${cls} credential ${name} is reachable from ${broad.map((t) => t.event).join(", ")} with no environment gate on job "${job.id}"`,
              fix: "prefer OIDC trusted publishing; otherwise restrict to release/tag triggers and add an environment with required reviewers",
            });
          }
        }
      }

      if (
        job.checkoutUntrustedRef &&
        wf.triggers.some((t) => t.event === "pull_request_target")
      ) {
        add({
          rule: "PWN_REQUEST_CHECKOUT",
          severity:
            realSecrets.length > 0 || job.inheritsSecrets ? "error" : "warning",
          secret: realSecrets[0] ?? null,
          workflow: wf.file,
          job: job.id,
          trigger: "pull_request_target",
          line: lineOf(wf.raw, "pull_request.head"),
          message: `job "${job.id}" checks out the pull request head under pull_request_target, running untrusted code next to repository secrets`,
          fix: "check out the base ref only, or split into a pull_request workflow (no secrets) plus a workflow_run publisher that never executes PR code",
        });
      }

      for (const use of job.secrets) {
        if (use.context === "run" && use.name !== "GITHUB_TOKEN") {
          add({
            rule: "SECRET_IN_RUN",
            severity: "warning",
            secret: use.name,
            workflow: wf.file,
            job: job.id,
            trigger: null,
            line: lineOf(wf.raw, `secrets.${use.name}`),
            message: `secret ${use.name} is interpolated directly into a run: script in job "${job.id}"`,
            fix: "pass it through env: so it is not baked into the script text and process list",
          });
        }
        if (
          use.stepUses &&
          !isFirstParty(use.stepUses) &&
          !use.stepUses.startsWith("./") &&
          !use.stepUses.startsWith("docker://") &&
          !isPinnedSha(use.stepUses) &&
          use.name !== "GITHUB_TOKEN"
        ) {
          add({
            rule: "SECRET_TO_UNPINNED_ACTION",
            severity: "warning",
            secret: use.name,
            workflow: wf.file,
            job: job.id,
            trigger: null,
            line: lineOf(wf.raw, use.stepUses),
            message: `secret ${use.name} is handed to third-party action ${use.stepUses}, which is not pinned to a full commit SHA`,
            fix: "pin the action to a full 40-character commit SHA so a moved tag cannot swap the code that receives the secret",
          });
        }
      }

      if (untrusted.length > 0) {
        if (writes === null) {
          add({
            rule: "TOKEN_PERMISSIONS_UNDECLARED",
            severity: "warning",
            secret: "GITHUB_TOKEN",
            workflow: wf.file,
            job: job.id,
            trigger: untrusted[0]?.event ?? null,
            line: null,
            message: `job "${job.id}" declares no permissions and is reachable via ${untrusted.map((t) => t.event).join(", ")}; the GITHUB_TOKEN scope falls back to the repository default, which this scan cannot see`,
            fix: "declare permissions: contents: read (or narrower) at workflow or job level",
          });
        } else if (writes.length > 0) {
          add({
            rule: "WRITE_TOKEN_UNTRUSTED",
            severity: writes.includes("id-token") ? "error" : "warning",
            secret: "GITHUB_TOKEN",
            workflow: wf.file,
            job: job.id,
            trigger: untrusted[0]?.event ?? null,
            line: lineOf(wf.raw, "permissions"),
            message: `job "${job.id}" holds write scopes (${writes.join(", ")}) on outsider-fireable trigger ${untrusted.map((t) => t.event).join(", ")}`,
            fix: "drop write scopes from jobs on untrusted triggers; do writes in a separate trusted-trigger job",
          });
        }
      }

      const selfHosted = job.runsOn.some(
        (label) => label === "self-hosted" || !GITHUB_HOSTED.test(label),
      );
      if (selfHosted && (fork.length > 0 || untrusted.length > 0)) {
        const literal = job.runsOn.includes("self-hosted");
        add({
          rule: "SELF_HOSTED_UNTRUSTED",
          severity: literal ? "error" : "warning",
          secret: null,
          workflow: wf.file,
          job: job.id,
          trigger: (untrusted[0] ?? fork[0])?.event ?? null,
          line: lineOf(wf.raw, "runs-on"),
          message: `job "${job.id}" runs on ${job.runsOn.join(", ")} and is reachable via ${[...untrusted, ...fork].map((t) => t.event).join(", ")}; fork or outsider code would execute on that runner`,
          fix: "use GitHub-hosted runners for untrusted triggers, or require approval for fork runs and use ephemeral runners",
        });
      }

      for (const trigger of unknown) {
        if (realSecrets.length > 0) {
          add({
            rule: "UNKNOWN_TRIGGER_TRUST",
            severity: "warning",
            secret: realSecrets[0] ?? null,
            workflow: wf.file,
            job: job.id,
            trigger: trigger.event,
            line: null,
            message: `trigger ${trigger.event} is not in cireach's trust table and job "${job.id}" holds secrets; reachability needs a human call`,
            fix: "check who can fire this event in GitHub's docs; if outsiders can, treat it as untrusted",
          });
        }
      }
    }
  }

  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = [f.rule, f.secret, f.workflow, f.job, f.trigger].join("|");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

const TRUST_RANK: Record<Trust, number> = {
  untrusted: 3,
  unknown: 2,
  fork: 1,
  trusted: 0,
};

export function buildInventory(workflows: WorkflowInfo[]): SecretReach[] {
  const byName = new Map<string, SecretReach>();
  for (const wf of workflows) {
    for (const job of wf.jobs) {
      const names = new Set(job.secrets.map((s) => s.name));
      if (job.inheritsSecrets) names.add("(all, via inherit)");
      for (const name of names) {
        let entry = byName.get(name);
        if (!entry) {
          entry = {
            name,
            class: secretClass(name),
            workflows: [],
            jobs: [],
            triggers: [],
            worstTrust: "trusted",
            environmentGated: true,
          };
          byName.set(name, entry);
        }
        if (!entry.workflows.includes(wf.file)) entry.workflows.push(wf.file);
        const jobLabel = `${wf.file}:${job.id}`;
        if (!entry.jobs.includes(jobLabel)) entry.jobs.push(jobLabel);
        for (const trigger of wf.triggers) {
          if (!entry.triggers.some((t) => t.event === trigger.event)) {
            entry.triggers.push({ event: trigger.event, trust: trigger.trust });
          }
          if (TRUST_RANK[trigger.trust] > TRUST_RANK[entry.worstTrust]) {
            entry.worstTrust = trigger.trust;
          }
        }
        if (job.environment === null) entry.environmentGated = false;
      }
    }
  }
  return [...byName.values()].sort((a, b) =>
    TRUST_RANK[b.worstTrust] !== TRUST_RANK[a.worstTrust]
      ? TRUST_RANK[b.worstTrust] - TRUST_RANK[a.worstTrust]
      : a.name.localeCompare(b.name),
  );
}

export function verdictOf(
  workflows: WorkflowInfo[],
  findings: Finding[],
): Verdict {
  if (workflows.length === 0) return "UNKNOWN";
  if (findings.some((f) => f.severity === "error")) return "EXPOSED";
  if (findings.some((f) => f.severity === "warning")) return "REVIEW";
  if (workflows.some((w) => w.parseError)) return "REVIEW";
  return "CONTAINED";
}

export function loadWorkflows(root: string): WorkflowInfo[] {
  const dir = join(root, ".github", "workflows");
  if (!existsSync(dir) || !statSync(dir).isDirectory()) return [];
  return readdirSync(dir)
    .filter((f) => /\.ya?ml$/i.test(f))
    .sort()
    .map((f) => {
      const full = join(dir, f);
      return parseWorkflow(
        relative(root, full) || f,
        readFileSync(full, "utf8"),
      );
    });
}

export function scanRepo(root: string): ScanResult {
  const workflows = loadWorkflows(root);
  const findings = analyze(workflows);
  return {
    root,
    workflows,
    findings,
    inventory: buildInventory(workflows),
    verdict: verdictOf(workflows, findings),
  };
}
