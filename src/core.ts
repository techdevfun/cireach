/**
 * cireach core: credential reachability for GitHub Actions workflows.
 *
 * The question this answers, per secret: which triggers can reach it,
 * who can fire those triggers, and what else shares the job. It never
 * reads secret values and never calls the network; it models what the
 * workflow files declare. Anything the files cannot prove (repository
 * default token permissions, environment protection rules, who can
 * fire an unmodelled trigger) is reported as REVIEW, never guessed.
 *
 * Secret references are collected from every string value in the
 * workflow and job trees (env, with, run, if, container and service
 * credentials, step names, reusable-workflow inputs, and anywhere
 * else), including whole-context forms such as toJSON(secrets) and
 * dynamic indexing such as secrets[matrix.name], which can reach
 * every secret and are inventoried as "(all secrets)".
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
 * An if: guard on a job or step. "trusted-actors" means the guard
 * provably limits the run to MEMBER/OWNER/COLLABORATOR actors: a
 * direct equality (or the exact contains(fromJSON([...]), ...) form)
 * on the author_association of the object that IS the actor for
 * every trigger of the workflow (comment for issue_comment, and so
 * on; see ACTOR_OBJECT). Any other actor-related shape - wrong
 * object for the trigger, negation or comparison wrapping such as
 * "(... == 'MEMBER') == false" or "!=", an unanchored contains(),
 * a double-quoted string literal (GitHub expressions only accept
 * single-quoted strings, so == "MEMBER" is not valid syntax and
 * proves nothing), a value outside MEMBER/OWNER/COLLABORATOR, or
 * an author guard on
 * a trigger with no provable actor object - is "unproven", which
 * downgrades EXPOSED to REVIEW rather than silently trusting it.
 * "never" means if: false.
 */
export type Guard = "trusted-actors" | "never" | "unproven" | null;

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

/**
 * Triggers only people with write access (or GitHub itself, on a
 * schedule or release) can fire. Anything not listed here or above
 * is "unknown" and surfaces as REVIEW when a job holds credentials:
 * watch (anyone can star), fork (anyone can fork), check_run,
 * check_suite and status (fired by apps and other workflows, whose
 * provenance the workflow file cannot prove) are deliberately NOT
 * trusted.
 */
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
  "page_build",
  "registry_package",
  "public",
  "project",
  "project_card",
  "project_column",
  "personal_access_token_request",
  "branch_protection_rule",
]);

const UNKNOWN_TRIGGER_REASONS: Record<string, string> = {
  watch: "anyone can star the repository and fire it",
  fork: "anyone can fork the repository and fire it",
  check_run:
    "it is fired by check runs from apps and other workflows, whose provenance the workflow file cannot prove",
  check_suite:
    "it is fired by check suites from apps and other workflows, whose provenance the workflow file cannot prove",
  status:
    "it is fired by commit statuses set by apps and integrations, whose provenance the workflow file cannot prove",
  gollum: "wiki edits may be open to people without write access",
};

export function triggerTrust(event: string): Trust {
  if (UNTRUSTED_TRIGGERS.has(event)) return "untrusted";
  if (FORK_TRIGGERS.has(event)) return "fork";
  if (TRUSTED_TRIGGERS.has(event)) return "trusted";
  return "unknown";
}

/** Secret-name classes whose blast radius is "publish as us". */
const PUBLISH_CLASS =
  /(NPM|PYPI|DOCKER|SIGN|RELEASE|PUBLISH|REGISTRY|CARGO|GEM|NUGET|MAVEN|GRADLE|APPLE|PLAY_STORE|APP_STORE|PRIVATE_KEY|SSH_KEY|DEPLOY|JFROG|SONAR|ARTIFACTORY|NEXUS|CODECOV|SNYK|DOCKERHUB|QUAY|GHCR|HOMEBREW|COCOAPODS|FASTLANE|GPG|PGP|COSIGN|SIGSTORE|HARBOR|CHOCOLATEY)/i;
const CLOUD_CLASS =
  /^(AWS_|AZURE_|GCP_|GOOGLE_|KUBECONFIG|TF_|TERRAFORM)|(^|_)(VAULT|CONSUL|NOMAD|OPENSTACK|DIGITALOCEAN|LINODE|VULTR|HEROKU|NETLIFY|VERCEL|CLOUDFLARE|FASTLY|AKAMAI|DATABRICKS|SNOWFLAKE|DATABASE|MYSQL|POSTGRES|REDIS|MONGO)/i;

export const ALL_SECRETS = "(all secrets)";

export function secretClass(name: string): "publish" | "cloud" | "other" {
  if (name.startsWith("(")) return "publish"; // every secret, incl. publish keys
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
  guard: Guard;
}

export interface JobInfo {
  id: string;
  workflowFile: string;
  secrets: SecretUse[];
  inheritsSecrets: boolean;
  reusableUses: string | null;
  /** Environment name as declared; protection rules are not visible. */
  environment: string | null;
  runsOn: string[];
  runsOnGroup: string | null;
  permissions: { [k: string]: string } | string | null;
  checkoutUntrustedRef: boolean;
  checkoutEvidence: string | null;
  guard: Guard;
  stepUsesList: string[];
  /** Every string key and value in the job tree, for evidence rules. */
  strings: string[];
  /** strategy.matrix axis -> literal string values, or null if dynamic. */
  matrixLabels: { [axis: string]: string[] | null };
  /** Job output name -> secret names its value can carry (needs.*). */
  outputSecrets: { [output: string]: string[] };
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
  /**
   * True only when every job names an environment. Protection rules
   * are never visible in workflow files, so a named environment is
   * not a proven gate; see environmentGated.
   */
  environmentNamed: boolean;
  /** Always false: cireach can never prove an environment gate. */
  environmentGated: boolean;
  /** Every use sits behind a recognised trusted-actor if: guard. */
  guarded: boolean;
}

export interface ScanResult {
  root: string;
  workflows: WorkflowInfo[];
  findings: Finding[];
  inventory: SecretReach[];
  verdict: Verdict;
}

/** Extract ${{ }} expression bodies, ignoring }} inside quotes. */
function expressionBodies(text: string): string[] {
  const bodies: string[] = [];
  let i = 0;
  for (;;) {
    const start = text.indexOf("${{", i);
    if (start < 0) return bodies;
    let j = start + 3;
    let quote: string | null = null;
    let end = -1;
    while (j < text.length - 1) {
      const ch = text[j] ?? "";
      if (quote !== null) {
        if (ch === quote) quote = null;
      } else if (ch === "'" || ch === '"') {
        quote = ch;
      } else if (ch === "}" && text[j + 1] === "}") {
        end = j;
        break;
      }
      j += 1;
    }
    if (end < 0) {
      bodies.push(text.slice(start + 3));
      return bodies;
    }
    bodies.push(text.slice(start + 3, end));
    i = end + 2;
  }
}
const SECRET_REF_RE =
  /\btojson\s*\(\s*secrets\s*\)|(?<![A-Za-z0-9_.])secrets\s*\.\s*\*|(?<![A-Za-z0-9_.])secrets\s*\[\s*([^\]]*?)\s*\]|(?<![A-Za-z0-9_.])secrets\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)/gi;
const QUOTED_NAME_RE = /^['"]([A-Za-z_][A-Za-z0-9_]*)['"]$/;

const TOKEN_REF_RE =
  /(?<![A-Za-z0-9_.])github\s*\.\s*token\b|(?<![A-Za-z0-9_.])github\s*\[\s*['"]token['"]\s*\]|\btojson\s*\(\s*github\s*\)/i;

/**
 * Find secret references inside ${{ }} expressions. Secret names are
 * case-insensitive on GitHub, so names are normalised to upper case
 * (secrets.github_token is GITHUB_TOKEN, not a repository secret).
 * Whole-context and dynamic forms yield "(all secrets)".
 * github.token (and toJSON(github), which serialises the whole
 * github context including the token) yield GITHUB_TOKEN so token
 * hand-offs to unpinned actions are modelled too.
 */
export function findSecretRefs(text: string): string[] {
  const names: string[] = [];
  for (const body of expressionBodies(text)) {
    if (TOKEN_REF_RE.test(body)) names.push("GITHUB_TOKEN");
    for (const match of body.matchAll(SECRET_REF_RE)) {
      if (match[2] !== undefined) {
        names.push(match[2].toUpperCase());
      } else if (match[1] !== undefined) {
        const quoted = QUOTED_NAME_RE.exec(match[1].trim());
        names.push(quoted?.[1] ? quoted[1].toUpperCase() : ALL_SECRETS);
      } else {
        names.push(ALL_SECRETS);
      }
    }
  }
  return names;
}

function collectStrings(value: YamlValue | undefined, out: string[]): void {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      out.push(key);
      collectStrings(item, out);
    }
  }
}

interface WalkState {
  context: SecretUse["context"];
  stepUses: string | null;
  guard: Guard;
  /** Workflow trigger events, so step guards are judged per trigger. */
  triggers: string[];
}

/**
 * Walk every string value in a tree, attributing secret references
 * to the step or reusable workflow that receives them so unpinned
 * and run-interpolation rules keep working.
 */
function collectSecrets(
  value: YamlValue | undefined,
  state: WalkState,
  out: SecretUse[],
): void {
  if (typeof value === "string") {
    for (const name of findSecretRefs(value)) {
      out.push({
        name,
        context: state.context,
        stepUses: state.stepUses,
        guard: state.guard,
      });
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectSecrets(item, state, out);
    return;
  }
  if (!value || typeof value !== "object") return;
  const map = value as { [k: string]: YamlValue };
  const stepUses = asString(map["uses"]);
  const isStep = stepUses !== null || typeof map["run"] === "string";
  for (const [key, item] of Object.entries(map)) {
    if (key === "steps" && Array.isArray(item)) {
      for (const stepRaw of item) {
        const step = asMap(stepRaw);
        const uses = step ? asString(step["uses"]) : null;
        const stepGuard = step ? parseGuard(step["if"], state.triggers) : null;
        collectSecrets(
          stepRaw,
          {
            context: "other",
            stepUses: uses,
            guard: combineGuards(state.guard, stepGuard),
            triggers: state.triggers,
          },
          out,
        );
      }
      continue;
    }
    const context: SecretUse["context"] =
      key === "env"
        ? "env"
        : key === "with" || key === "secrets"
          ? "with"
          : key === "run"
            ? "run"
            : key === "if"
              ? "if"
              : state.context === "run"
                ? "other"
                : state.context;
    collectSecrets(
      item,
      {
        context,
        stepUses: isStep && stepUses !== null ? stepUses : state.stepUses,
        guard: state.guard,
        triggers: state.triggers,
      },
      out,
    );
  }
}

const TRUSTED_ASSOCIATIONS = ["MEMBER", "OWNER", "COLLABORATOR"];

/**
 * The event object whose author IS the actor who fired the trigger.
 * A guard on any other object proves nothing: on issue_comment an
 * outsider can comment on a member's issue, so
 * github.event.issue.author_association == 'MEMBER' still runs for
 * outsiders. Triggers absent from this table have no author object
 * cireach can prove (workflow_run, push, schedule, ...), so an
 * author_association guard there is unproven, never trusted.
 * pull_request is included because its author is the actor; the
 * fork-secret withholding is modelled separately by trigger trust.
 */
const ACTOR_OBJECT: Record<string, string> = {
  issue_comment: "comment",
  discussion_comment: "comment",
  pull_request_review_comment: "comment",
  pull_request_review: "review",
  pull_request: "pull_request",
  pull_request_target: "pull_request",
  issues: "issue",
  discussion: "discussion",
};

/** Split on a top-level operator, respecting quotes and parentheses. */
function splitTopLevel(expr: string, op: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let last = 0;
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i] ?? "";
    if (quote !== null) {
      if (ch === quote) {
        // GitHub escapes a quote inside a string by doubling it.
        if (expr[i + 1] === quote) i += 1;
        else quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "(" || ch === "[") depth += 1;
    else if (ch === ")" || ch === "]") depth -= 1;
    else if (depth === 0 && expr.startsWith(op, i)) {
      parts.push(expr.slice(last, i));
      i += op.length - 1;
      last = i + 1;
    }
  }
  parts.push(expr.slice(last));
  return parts;
}

/** Strip parentheses that wrap the whole term, nothing else. */
function stripOuterParens(term: string): string {
  let t = term.trim();
  for (;;) {
    if (!t.startsWith("(") || !t.endsWith(")")) return t;
    let depth = 0;
    let quote: string | null = null;
    let wraps = true;
    for (let i = 0; i < t.length; i += 1) {
      const ch = t[i] ?? "";
      if (quote !== null) {
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"') quote = ch;
      else if (ch === "(") depth += 1;
      else if (ch === ")") {
        depth -= 1;
        if (depth === 0 && i < t.length - 1) wraps = false;
      }
    }
    if (!wraps || depth !== 0) return t;
    t = t.slice(1, -1).trim();
  }
}

/**
 * One anchored, provable guard term for a given actor object:
 *   github.event.<object>.author_association == 'MEMBER' (or OWNER /
 *   COLLABORATOR, either operand order, bracket form allowed), or
 *   contains(fromJSON('["MEMBER", ...]'),
 *            github.event.<object>.author_association)
 * with every listed value trusted. String literals must be
 * single-quoted, the only form GitHub expression syntax accepts:
 * a double-quoted value, bracket property or fromJSON argument is
 * invalid syntax there and proves nothing (the double quotes
 * inside the fromJSON argument are JSON, inside a single-quoted
 * literal, and stay valid). The match is anchored to the whole
 * term, so negation, "== false", "!=", comparisons against
 * another object, substring contains() and values outside the
 * trusted set all fail and the guard is unproven.
 */
function isProvableGuardTerm(term: string, actorObject: string): boolean {
  const t = stripOuterParens(term);
  const path =
    `github\\s*\\.\\s*event\\s*\\.\\s*${actorObject}\\s*` +
    `(?:\\.\\s*author_association|\\[\\s*'author_association'\\s*\\])`;
  const value = `'(MEMBER|OWNER|COLLABORATOR)'`;
  const equality = new RegExp(
    `^(?:${path}\\s*==\\s*${value}|${value}\\s*==\\s*${path})$`,
    "i",
  );
  if (equality.test(t)) return true;
  const contains = new RegExp(
    `^contains\\s*\\(\\s*fromjson\\s*\\(\\s*'((?:[^']|'')*)'\\s*\\)\\s*,\\s*${path}\\s*\\)$`,
    "i",
  );
  const match = contains.exec(t);
  if (!match?.[1]) return false;
  try {
    const listed: unknown = JSON.parse(match[1].replace(/''/g, "'"));
    return (
      Array.isArray(listed) &&
      listed.length > 0 &&
      listed.every(
        (v) =>
          typeof v === "string" &&
          TRUSTED_ASSOCIATIONS.includes(v.toUpperCase()),
      )
    );
  } catch {
    return false;
  }
}

/**
 * True when the expression contains a double-quoted string literal
 * outside any single-quoted literal. GitHub expression syntax only
 * accepts single-quoted strings, so such an expression is invalid
 * and a guard written that way proves nothing, even when a provable
 * conjunct sits next to it. Double quotes inside a single-quoted
 * literal (the JSON in contains(fromJSON('["MEMBER"]'), ...)) are
 * not string delimiters in the expression and do not count.
 */
function hasDoubleQuotedStringLiteral(expr: string): boolean {
  let inSingle = false;
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i] ?? "";
    if (inSingle) {
      if (ch === "'") {
        // GitHub escapes a quote inside a string by doubling it.
        if (expr[i + 1] === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') return true;
  }
  return false;
}

/**
 * Classify an if: condition for a workflow with the given triggers.
 * Trusted only when every || branch, for every trigger, contains a
 * provable term on that trigger's actor object as a conjunct (a
 * conjunction only narrows, so extra && conditions cannot widen a
 * proven branch; a branch with no proven conjunct proves nothing).
 * Any other actor-related shape is "unproven" (REVIEW), never
 * silently trusted. Without trigger context nothing is provable.
 */
export function parseGuard(
  value: YamlValue | undefined,
  triggers: string[] = [],
): Guard {
  const raw = asString(value);
  if (raw === null) {
    if (value === false) return "never";
    return null;
  }
  const expr = raw
    .trim()
    .replace(/^\$\{\{/, "")
    .replace(/\}\}$/, "")
    .trim();
  if (/^false$/i.test(expr)) return "never";
  if (/author_association/i.test(expr)) {
    if (triggers.length === 0) return "unproven";
    if (hasDoubleQuotedStringLiteral(expr)) return "unproven";
    const branches = splitTopLevel(expr, "||");
    const provable = triggers.every((trigger) => {
      const actorObject = ACTOR_OBJECT[trigger];
      if (actorObject === undefined) return false;
      return branches.every((branch) =>
        splitTopLevel(branch, "&&").some((term) =>
          isProvableGuardTerm(term, actorObject),
        ),
      );
    });
    return provable ? "trusted-actors" : "unproven";
  }
  if (/github\.(actor|triggering_actor)|event\.sender/i.test(expr)) {
    return "unproven";
  }
  return null;
}

function combineGuards(a: Guard, b: Guard): Guard {
  if (a === "never" || b === "never") return "never";
  if (a === "trusted-actors" || b === "trusted-actors") {
    return "trusted-actors";
  }
  if (a === "unproven" || b === "unproven") return "unproven";
  return null;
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

const PWN_RUN_PATTERNS: { re: RegExp; evidence: string }[] = [
  { re: /\bgh\s+pr\s+checkout\b/, evidence: "gh pr checkout" },
  { re: /refs\/pull\/[^\n;]*?\/head\b/, evidence: "refs/pull/.../head" },
  { re: /\bpull\/[^\n;]*?\/head\b/, evidence: "pull/.../head" },
  { re: /pull_request\.head/, evidence: "pull_request.head" },
  { re: /github\.head_ref/, evidence: "github.head_ref" },
];

function parseJob(
  id: string,
  raw: YamlValue,
  workflowFile: string,
  workflowLevel: { [k: string]: YamlValue },
  triggers: string[],
): JobInfo {
  const job = asMap(raw) ?? {};
  const guard = parseGuard(job["if"], triggers);
  const reusableUses = asString(job["uses"]);
  const secrets: SecretUse[] = [];
  // Workflow-level values (env, run-name, defaults, ...) are issued
  // to every job; the whole job tree is then walked value by value.
  collectSecrets(
    workflowLevel,
    { context: "other", stepUses: null, guard, triggers },
    secrets,
  );
  collectSecrets(
    job,
    { context: "other", stepUses: reusableUses, guard, triggers },
    secrets,
  );

  // Env vars whose value is derived from the pull request head.
  // Passing the head sha/ref through env: does not launder it: a
  // checkout of ${{ env.HEAD_SHA }} or $HEAD_SHA is still a pwn
  // request. Workflow/job env taints every step; step env its step.
  const HEAD_DERIVED =
    /(pull_request\.head|github\.head_ref|workflow_run\.head|refs\/pull\/[^\s'"]*\/(?:head|merge)\b)/;
  const envTaint = (envValue: YamlValue | undefined): Map<string, boolean> => {
    const taint = new Map<string, boolean>();
    const envMap = asMap(envValue);
    if (envMap) {
      for (const [name, value] of Object.entries(envMap)) {
        const text = asString(value);
        taint.set(name, text !== null && HEAD_DERIVED.test(text));
      }
    }
    return taint;
  };
  // Later scopes override earlier ones: a step env that redefines
  // the variable to a literal ref untaints it for that step.
  const mergeTaint = (...maps: Map<string, boolean>[]): Set<string> => {
    const merged = new Map<string, boolean>();
    for (const map of maps) {
      for (const [name, tainted] of map) merged.set(name, tainted);
    }
    return new Set(
      [...merged.entries()].filter(([, t]) => t).map(([name]) => name),
    );
  };
  const workflowTaint = envTaint(workflowLevel["env"]);
  const jobTaint = envTaint(job["env"]);
  const referencesTainted = (text: string, tainted: Set<string>): boolean =>
    [...tainted].some((name) =>
      new RegExp(`env\\.${name}\\b|\\$\\{?${name}\\b|\\$${name}\\b`).test(text),
    );

  let checkoutUntrustedRef = false;
  let checkoutEvidence: string | null = null;
  const stepUsesList: string[] = [];
  for (const stepRaw of asList(job["steps"])) {
    const step = asMap(stepRaw);
    if (!step) continue;
    const uses = asString(step["uses"]);
    if (uses) stepUsesList.push(uses);
    const tainted = mergeTaint(workflowTaint, jobTaint, envTaint(step["env"]));
    if (uses && /^actions\/checkout(@|$)/.test(uses)) {
      const withMap = asMap(step["with"]);
      const ref = withMap ? asString(withMap["ref"]) : null;
      const repo = withMap ? asString(withMap["repository"]) : null;
      const probe = `${ref ?? ""} ${repo ?? ""}`;
      if (HEAD_DERIVED.test(probe)) {
        checkoutUntrustedRef = true;
        checkoutEvidence = /refs\/pull\//.test(probe)
          ? "refs/pull/.../head"
          : "pull_request.head";
      } else if (referencesTainted(probe, tainted)) {
        checkoutUntrustedRef = true;
        checkoutEvidence = "pull_request.head (via env)";
      }
    }
    const run = asString(step["run"]);
    if (run) {
      for (const { re, evidence } of PWN_RUN_PATTERNS) {
        if (re.test(run)) {
          checkoutUntrustedRef = true;
          checkoutEvidence = evidence;
        }
      }
      if (
        referencesTainted(run, tainted) &&
        /\b(git\s+(checkout|fetch|clone|pull|switch|restore)|gh\s+pr\s+checkout)\b/.test(
          run,
        )
      ) {
        checkoutUntrustedRef = true;
        checkoutEvidence = "pull_request.head (via env)";
      }
    }
  }

  // Conservative: any case/whitespace variant of the inherit
  // keyword is treated as passing every secret, never dropped.
  const inheritsSecrets =
    asString(job["secrets"])?.trim().toLowerCase() === "inherit";

  const envRaw = job["environment"];
  const environment =
    asString(envRaw) ?? asString(asMap(envRaw)?.["name"]) ?? null;

  const runsOn: string[] = [];
  let runsOnGroup: string | null = null;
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
    runsOnGroup = asString(runsOnMap["group"]);
  }

  const strings: string[] = [];
  collectStrings(job, strings);
  collectStrings(workflowLevel, strings);

  // Matrix axes, so runs-on: ${{ matrix.os }} can be proven
  // GitHub-hosted only when every literal value is a hosted label.
  const matrixLabels: { [axis: string]: string[] | null } = {};
  const matrix = asMap(asMap(job["strategy"])?.["matrix"]);
  if (matrix) {
    for (const [axis, value] of Object.entries(matrix)) {
      if (axis === "include" || axis === "exclude") continue;
      const items = asList(value);
      const labels = items.map((item) => asString(item));
      matrixLabels[axis] =
        items.length > 0 && labels.every((l) => l !== null)
          ? (labels as string[])
          : null;
    }
    // include entries can add axis values (or define the axis).
    for (const entryRaw of asList(matrix["include"])) {
      const entry = asMap(entryRaw);
      if (!entry) continue;
      for (const [axis, value] of Object.entries(entry)) {
        const label = asString(value);
        if (label === null) {
          if (axis in matrixLabels) matrixLabels[axis] = null;
          continue;
        }
        const existing = matrixLabels[axis];
        if (existing === undefined) matrixLabels[axis] = [label];
        else if (existing !== null && !existing.includes(label)) {
          existing.push(label);
        }
      }
    }
  }

  // Secrets a job output can carry to needs.<job>.outputs consumers:
  // a direct secret reference in the output value, or a step output
  // from a job that holds secrets (the step can echo what it held).
  const outputSecrets: { [output: string]: string[] } = {};
  const outputsMap = asMap(job["outputs"]);
  if (outputsMap) {
    const jobSecretNames = [
      ...new Set(
        secrets.map((u) => u.name).filter((n) => n !== "GITHUB_TOKEN"),
      ),
    ];
    for (const [output, value] of Object.entries(outputsMap)) {
      const text = asString(value) ?? "";
      const names = new Set(findSecretRefs(text));
      if (/steps\.[A-Za-z0-9_-]+\.outputs\./.test(text)) {
        for (const name of jobSecretNames) names.add(name);
      }
      names.delete("GITHUB_TOKEN");
      if (names.size > 0) outputSecrets[output] = [...names];
    }
  }

  return {
    id,
    workflowFile,
    secrets,
    inheritsSecrets,
    reusableUses,
    environment,
    runsOn,
    runsOnGroup,
    permissions: parsePermissions(job["permissions"]),
    checkoutUntrustedRef,
    checkoutEvidence,
    guard,
    stepUsesList,
    strings,
    matrixLabels,
    outputSecrets,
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
    const triggers = parseTriggers(onValue);
    const jobsMap = asMap(doc["jobs"]) ?? {};
    // Workflow-level values outside jobs/on/permissions (env,
    // run-name, defaults, concurrency) reach every job. The `on`
    // subtree only declares triggers and workflow_call inputs, where
    // the secrets context is not available, so it is not collected.
    const workflowLevel: { [k: string]: YamlValue } = {};
    for (const [key, value] of Object.entries(doc)) {
      if (
        key !== "jobs" &&
        key !== "on" &&
        key !== "true" &&
        key !== "permissions"
      ) {
        workflowLevel[key] = value;
      }
    }
    const triggerEvents = triggers.map((t) => t.event);
    const jobs = Object.entries(jobsMap).map(([id, jobRaw]) =>
      parseJob(id, jobRaw, file, workflowLevel, triggerEvents),
    );
    // A secret carried through a job output reaches every consumer
    // of needs.<job>.outputs.<name>. Either gate blocks it: the
    // source job's guard (it never produces the output for an
    // outsider) or the consumer's own guard.
    const byId = new Map(jobs.map((j) => [j.id, j]));
    for (const job of jobs) {
      for (const text of job.strings) {
        for (const match of text.matchAll(
          /needs\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)/g,
        )) {
          const source = match[1] ? byId.get(match[1]) : undefined;
          const names =
            source && match[2] ? source.outputSecrets[match[2]] : undefined;
          if (!source || !names) continue;
          for (const name of names) {
            job.secrets.push({
              name,
              context: "other",
              stepUses: null,
              guard: combineGuards(source.guard, job.guard),
            });
          }
        }
      }
    }
    let parseError: string | null = null;
    if (triggers.length === 0) {
      parseError = "workflow declares no triggers (on:)";
    } else if (jobs.length === 0) {
      parseError = "workflow declares no jobs";
    } else if (
      Object.values(jobsMap).some((jobRaw) => asMap(jobRaw) === null)
    ) {
      parseError = "a job entry is not a mapping";
    }
    return {
      file,
      name: asString(doc["name"]) ?? file,
      triggers,
      permissions: parsePermissions(doc["permissions"]),
      jobs,
      parseError,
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

function lineOfSecret(raw: string, name: string): number | null {
  if (name.startsWith("(")) {
    return (
      lineOf(raw, "toJSON(secrets") ??
      lineOf(raw, "tojson(secrets") ??
      lineOf(raw, "secrets[") ??
      lineOf(raw, "secrets: inherit")
    );
  }
  return (
    lineOf(raw, `secrets.${name}`) ??
    lineOf(raw, `secrets.${name.toLowerCase()}`) ??
    lineOf(raw, `secrets['${name}']`) ??
    lineOf(raw, `secrets["${name}"]`)
  );
}

/**
 * Every GITHUB_TOKEN permission scope GitHub documents, in a stable
 * order for messages. Any other key declared with write is also
 * counted, so a scope GitHub adds later cannot slip past silently.
 */
const KNOWN_WRITE_SCOPES = [
  "actions",
  "attestations",
  "checks",
  "contents",
  "deployments",
  "discussions",
  "id-token",
  "issues",
  "models",
  "packages",
  "pages",
  "pull-requests",
  "repository-projects",
  "security-events",
  "statuses",
];

function writeScopes(
  perms: { [k: string]: string } | string | null,
): string[] | null {
  if (perms === null) return null; // undeclared: repository default
  if (typeof perms === "string") {
    if (perms === "write-all") return [...KNOWN_WRITE_SCOPES];
    return [];
  }
  const declared = Object.entries(perms)
    .filter(([, value]) => value === "write")
    .map(([scope]) => scope);
  return declared.sort((a, b) => {
    const ia = KNOWN_WRITE_SCOPES.indexOf(a);
    const ib = KNOWN_WRITE_SCOPES.indexOf(b);
    if (ia >= 0 && ib >= 0) return ia - ib;
    if (ia >= 0) return -1;
    if (ib >= 0) return 1;
    return a.localeCompare(b);
  });
}

/** Write scopes that can publish or mint credentials: EXPOSED-grade. */
const CRITICAL_WRITE_SCOPES = new Set([
  "id-token",
  "contents",
  "packages",
  "pages",
  "attestations",
]);

function isPinnedSha(uses: string): boolean {
  if (uses.startsWith("docker://")) {
    return /@sha256:[0-9a-f]{64}$/i.test(uses);
  }
  const at = uses.lastIndexOf("@");
  if (at < 0) return false;
  return /^[0-9a-f]{40}$/i.test(uses.slice(at + 1));
}

function isFirstParty(uses: string): boolean {
  return uses.startsWith("actions/") || uses.startsWith("github/");
}

function isLocal(uses: string): boolean {
  return uses.startsWith("./") || uses.startsWith("../");
}

/**
 * A reusable-workflow reference whose code cannot move under the
 * caller: a local workflow in this repository (pinned by the same
 * commit, and GitHub forbids a ref on it), or a remote workflow
 * pinned to a full 40-character commit SHA. A branch, tag, short
 * SHA, missing ref, dynamic expression or missing uses: proves
 * nothing about which code will receive the secrets.
 */
function isProvenPinnedReusableRef(uses: string | null): boolean {
  if (uses === null) return false;
  const u = uses.trim();
  if (u.includes("${{")) return false;
  if (/^\.\/\.github\/workflows\/[^@\s]+\.ya?ml$/i.test(u)) {
    return true;
  }
  return /^[^@\s/]+\/[^@\s/]+\/[^@\s]+\.ya?ml@[0-9a-f]{40}$/i.test(u);
}

const GITHUB_HOSTED = /^(ubuntu|windows|macos)-/;

const CLOUD_AUTH_ACTIONS =
  /^(aws-actions\/configure-aws-credentials|google-github-actions\/auth|azure\/login|hashicorp\/vault-action)(@|$)/i;
/** Evidence a step mints/exchanges an OIDC token by hand. */
const OIDC_MINT_EVIDENCE =
  /(ACTIONS_ID_TOKEN_REQUEST|audience|oidc|getIDToken|id[_-]?token)/i;
const CLOUD_ROLE_EVIDENCE =
  /(role-to-assume|role_arn|role-arn|workload_identity_provider|workload-identity|service_account|service-account|azure[_-]?client[_-]?id|vault[_-]?role|AWS_ROLE|GCP_WORKLOAD|AZURE_CLIENT)/i;

/**
 * Scan a local composite action one level deep: it receives the
 * secret as an input, so what matters is whether it hands inputs to
 * an unpinned third-party or docker action, or nests another local
 * action cireach does not recurse into. Returns a problem string,
 * or null when the composite looks clean.
 */
function localActionProblem(root: string, uses: string): string | null {
  const dir = join(root, uses);
  if (/\.ya?ml$/i.test(uses)) {
    // Local reusable workflow: scanned as a workflow in its own
    // right when it lives under .github/workflows.
    return existsSync(dir)
      ? null
      : "the local reusable workflow file was not found";
  }
  const actionFile = ["action.yml", "action.yaml"]
    .map((f) => join(dir, f))
    .find((f) => existsSync(f));
  if (!actionFile) return "no action.yml/action.yaml was found to scan";
  let doc: { [k: string]: YamlValue } | null;
  try {
    doc = asMap(parseYaml(readFileSync(actionFile, "utf8")));
  } catch {
    return "its action file could not be parsed";
  }
  if (!doc) return "its action file is not a mapping";
  const runs = asMap(doc["runs"]);
  if (asString(runs?.["using"]) === "docker") {
    return "it is a docker action whose image cireach does not scan";
  }
  for (const stepRaw of asList(runs?.["steps"])) {
    const step = asMap(stepRaw);
    const stepUses = step ? asString(step["uses"]) : null;
    if (!stepUses) continue;
    if (isLocal(stepUses)) {
      return `it nests local action ${stepUses}, which cireach does not recurse into`;
    }
    if (!isFirstParty(stepUses) && !isPinnedSha(stepUses)) {
      return `it hands inputs to unpinned action ${stepUses}`;
    }
  }
  return null;
}

function effectiveGuard(uses: SecretUse[]): Guard {
  const live = uses.filter((u) => u.guard !== "never");
  if (live.length === 0) return "never";
  if (live.some((u) => u.guard === null)) return null;
  if (live.some((u) => u.guard === "unproven")) return "unproven";
  return "trusted-actors";
}

export function analyze(workflows: WorkflowInfo[], root?: string): Finding[] {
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
        message: `could not fully model workflow (${wf.parseError}); reachability unknown`,
        fix: "simplify the YAML construct named above, or audit this workflow by hand",
      });
      continue;
    }
    const untrusted = wf.triggers.filter((t) => t.trust === "untrusted");
    const fork = wf.triggers.filter((t) => t.trust === "fork");
    const unknown = wf.triggers.filter((t) => t.trust === "unknown");

    for (const job of wf.jobs) {
      if (job.guard === "never") {
        add({
          rule: "JOB_NEVER_RUNS",
          severity: "info",
          secret: null,
          workflow: wf.file,
          job: job.id,
          trigger: null,
          line: lineOf(wf.raw, "if: false"),
          message: `job "${job.id}" is guarded by if: false and never runs; its credentials are unreachable as written`,
          fix: "remove the dead job, or re-audit before removing the guard",
        });
        continue;
      }
      const usesByName = new Map<string, SecretUse[]>();
      for (const use of job.secrets) {
        const list = usesByName.get(use.name) ?? [];
        list.push(use);
        usesByName.set(use.name, list);
      }
      const secretNames = [...usesByName.keys()];
      const realSecrets = secretNames.filter(
        (n) =>
          n !== "GITHUB_TOKEN" &&
          effectiveGuard(usesByName.get(n) ?? []) !== "never",
      );
      const perms = job.permissions ?? wf.permissions;
      const writes = writeScopes(perms);
      const jobGuarded = job.guard === "trusted-actors";

      if (job.inheritsSecrets && !jobGuarded) {
        add({
          rule: "SECRETS_INHERIT",
          severity:
            untrusted.length > 0
              ? job.guard === "unproven"
                ? "warning"
                : "error"
              : "warning",
          secret: "(all, via inherit)",
          workflow: wf.file,
          job: job.id,
          trigger: untrusted[0]?.event ?? null,
          line: lineOf(wf.raw, "secrets: inherit"),
          message: `job "${job.id}" passes every repository secret to reusable workflow ${job.reusableUses ?? "(unknown)"} via secrets: inherit`,
          fix: "pass only the named secrets the called workflow needs",
        });
      }
      // A trusted-actor guard proves who fires the job, not whose
      // code receives the secrets: secrets: inherit to a reusable
      // workflow at a movable ref is a supply-chain hand-off even
      // behind a recognised guard, exactly like a secret handed to
      // an unpinned action. Only a local workflow or a full-SHA
      // pin is proven immovable.
      if (job.inheritsSecrets && !isProvenPinnedReusableRef(job.reusableUses)) {
        add({
          rule: "SECRETS_INHERIT_UNPINNED_REF",
          severity: "warning",
          secret: "(all, via inherit)",
          workflow: wf.file,
          job: job.id,
          trigger: untrusted[0]?.event ?? null,
          line: lineOf(wf.raw, "secrets: inherit"),
          message: `job "${job.id}" passes every repository secret via secrets: inherit to reusable workflow ${job.reusableUses ?? "(unknown)"}, which is not pinned to a full commit SHA${jobGuarded ? "; the recognised actor guard proves who fires the job, not whose code the movable ref will resolve to" : "; a moved branch or tag could swap the code that receives every secret"}`,
          fix: "pin the reusable workflow to a full 40-character commit SHA (or call a local workflow in this repository) so a moved ref cannot swap the code that receives every secret",
        });
      }

      for (const name of realSecrets) {
        const guard = effectiveGuard(usesByName.get(name) ?? []);
        for (const trigger of untrusted) {
          if (guard === "trusted-actors") {
            add({
              rule: "GUARD_RECOGNIZED",
              severity: "info",
              secret: name,
              workflow: wf.file,
              job: job.id,
              trigger: trigger.event,
              line: lineOfSecret(wf.raw, name),
              message: `secret ${name} sits behind a recognised MEMBER/OWNER/COLLABORATOR author_association guard on ${trigger.event}; outsiders cannot fire job "${job.id}" as written (a compromised member account still can)`,
              fix: "keep the guard on every job and step that touches the secret",
            });
          } else if (guard === "unproven") {
            add({
              rule: "SECRET_GUARD_UNPROVEN",
              severity: "warning",
              secret: name,
              workflow: wf.file,
              job: job.id,
              trigger: trigger.event,
              line: lineOfSecret(wf.raw, name),
              message: `secret ${name} is issued to job "${job.id}" on outsider-fireable ${trigger.event} behind an actor guard cireach cannot prove; reachability needs a human call`,
              fix: "use a provable guard (author_association == 'MEMBER'/'OWNER'/'COLLABORATOR'), or move the secret to a trusted trigger",
            });
          } else {
            add({
              rule: "SECRET_ON_UNTRUSTED_TRIGGER",
              severity: "error",
              secret: name,
              workflow: wf.file,
              job: job.id,
              trigger: trigger.event,
              line: lineOfSecret(wf.raw, name),
              message:
                name === ALL_SECRETS
                  ? `every repository secret is issued to job "${job.id}" (whole-context or dynamic secrets reference), which an outsider can fire via ${trigger.event}`
                  : `secret ${name} is issued to job "${job.id}", which an outsider can fire via ${trigger.event}`,
              fix: "move secret-bearing work to a trusted trigger (push, release, workflow_dispatch) or gate it behind an environment with required reviewers (verify the protection rules; a named environment alone is not a gate)",
            });
          }
        }
        const cls = secretClass(name);
        if (cls === "publish" || cls === "cloud") {
          const broad = wf.triggers.filter(
            (t) =>
              t.trust === "untrusted" ||
              (t.event === "push" && !t.tagOnly) ||
              t.event === "schedule",
          );
          if (broad.length > 0 && guard !== "trusted-actors") {
            add({
              rule: "PUBLISH_KEY_BROAD_TRIGGER",
              severity: "warning",
              secret: name,
              workflow: wf.file,
              job: job.id,
              trigger: broad[0]?.event ?? null,
              line: lineOfSecret(wf.raw, name),
              message:
                job.environment === null
                  ? `${cls} credential ${name} is reachable from ${broad.map((t) => t.event).join(", ")} with no environment gate on job "${job.id}"`
                  : `${cls} credential ${name} is reachable from ${broad.map((t) => t.event).join(", ")}; job "${job.id}" names environment "${job.environment}" but its protection rules are not visible in workflow files, so the gate is unproven`,
              fix: "prefer OIDC trusted publishing; otherwise restrict to release/tag triggers and require reviewers on the environment (a named environment alone does not prove a gate)",
            });
          }
        }
      }

      if (job.checkoutUntrustedRef && untrusted.length > 0 && !jobGuarded) {
        add({
          rule: "PWN_REQUEST_CHECKOUT",
          severity:
            realSecrets.length > 0 || job.inheritsSecrets
              ? job.guard === "unproven"
                ? "warning"
                : "error"
              : "warning",
          secret: realSecrets[0] ?? null,
          workflow: wf.file,
          job: job.id,
          trigger: untrusted[0]?.event ?? null,
          line: lineOf(wf.raw, job.checkoutEvidence ?? "pull_request.head"),
          message: `job "${job.id}" checks out untrusted pull request code (${job.checkoutEvidence ?? "head ref"}) under ${untrusted.map((t) => t.event).join(", ")}, running outsider code next to repository secrets`,
          fix: "check out the base ref only, or split into a pull_request workflow (no secrets) plus a workflow_run publisher that never executes PR code",
        });
      }

      for (const use of job.secrets) {
        if (use.guard === "never") continue;
        if (use.name === "GITHUB_TOKEN") {
          // Handing the job token to an unpinned third-party or
          // docker action is a credential hand-off when the token
          // can write (or its scope is the invisible repo default).
          const localProblem =
            use.stepUses && isLocal(use.stepUses)
              ? root === undefined
                ? "cireach was run without a repository root, so the local action could not be scanned"
                : localActionProblem(root, use.stepUses)
              : null;
          if (
            use.stepUses &&
            (writes === null || writes.length > 0) &&
            (localProblem !== null ||
              (!isLocal(use.stepUses) &&
                !isFirstParty(use.stepUses) &&
                !isPinnedSha(use.stepUses)))
          ) {
            add({
              rule: "TOKEN_TO_UNPINNED_ACTION",
              severity: "warning",
              secret: "GITHUB_TOKEN",
              workflow: wf.file,
              job: job.id,
              trigger: null,
              line: lineOf(wf.raw, use.stepUses),
              message:
                localProblem !== null
                  ? `GITHUB_TOKEN is handed to local action ${use.stepUses} in job "${job.id}", where the token ${writes === null ? "scope falls back to the repository default" : `holds write scopes (${writes.join(", ")})`}, but ${localProblem}`
                  : `GITHUB_TOKEN is handed to unpinned action ${use.stepUses} in job "${job.id}", where the token ${writes === null ? "scope falls back to the repository default" : `holds write scopes (${writes.join(", ")})`}; a moved tag could swap the code that receives it`,
              fix: "pin the action to a full commit SHA, or drop the token input and narrow permissions to read-only",
            });
          }
          continue;
        }
        if (use.context === "run") {
          add({
            rule: "SECRET_IN_RUN",
            severity: "warning",
            secret: use.name,
            workflow: wf.file,
            job: job.id,
            trigger: null,
            line: lineOfSecret(wf.raw, use.name),
            message: `secret ${use.name} is interpolated directly into a run: script in job "${job.id}"`,
            fix: "pass it through env: so it is not baked into the script text and process list",
          });
        }
        if (!use.stepUses) continue;
        if (isLocal(use.stepUses)) {
          const problem =
            root === undefined
              ? "cireach was run without a repository root, so the local action could not be scanned"
              : localActionProblem(root, use.stepUses);
          if (problem !== null) {
            add({
              rule: "LOCAL_ACTION_UNSCANNED",
              severity: "warning",
              secret: use.name,
              workflow: wf.file,
              job: job.id,
              trigger: null,
              line: lineOf(wf.raw, use.stepUses),
              message: `secret ${use.name} is handed to local action ${use.stepUses} in job "${job.id}", but ${problem}; what receives the secret is unproven`,
              fix: "keep the local action free of unpinned third-party steps, or audit it by hand",
            });
          }
        } else if (!isFirstParty(use.stepUses) && !isPinnedSha(use.stepUses)) {
          add({
            rule: "SECRET_TO_UNPINNED_ACTION",
            severity: "warning",
            secret: use.name,
            workflow: wf.file,
            job: job.id,
            trigger: null,
            line: lineOf(wf.raw, use.stepUses),
            message: use.stepUses.startsWith("docker://")
              ? `secret ${use.name} is handed to docker action ${use.stepUses}, which is not pinned to an image digest`
              : `secret ${use.name} is handed to third-party action ${use.stepUses}, which is not pinned to a full commit SHA`,
            fix: use.stepUses.startsWith("docker://")
              ? "pin the docker action to an @sha256: image digest so a moved tag cannot swap the code that receives the secret"
              : "pin the action to a full 40-character commit SHA so a moved tag cannot swap the code that receives the secret",
          });
        }
      }

      if (untrusted.length > 0 && !jobGuarded) {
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
          const critical = writes.filter((s) => CRITICAL_WRITE_SCOPES.has(s));
          add({
            rule: "WRITE_TOKEN_UNTRUSTED",
            severity:
              critical.length > 0 && job.guard !== "unproven"
                ? "error"
                : "warning",
            secret: "GITHUB_TOKEN",
            workflow: wf.file,
            job: job.id,
            trigger: untrusted[0]?.event ?? null,
            line: lineOf(wf.raw, "permissions"),
            message: `job "${job.id}" holds write scopes (${writes.join(", ")}) on outsider-fireable trigger ${untrusted.map((t) => t.event).join(", ")}${critical.length > 0 ? `; ${critical.join(", ")} can publish code or mint credentials, so this is EXPOSED-grade` : ""}`,
            fix: "drop write scopes from jobs on untrusted triggers; do writes in a separate trusted-trigger job",
          });
        }
      }

      // OIDC: id-token: write is a mintable credential even when
      // no long-lived secret is referenced. A known cloud role
      // assumption is the clearest case, but a hand-rolled mint
      // (curl to ACTIONS_ID_TOKEN_REQUEST_URL, an oidc-exchange
      // action, an audience input) or even no visible evidence at
      // all - any step in the job can request the token - is at
      // least REVIEW on a broad trigger. Only a narrow trigger
      // (release, tag push, workflow_dispatch) stays contained.
      const hasIdToken = writes !== null && writes.includes("id-token");
      const cloudAction = job.stepUsesList.find((u) =>
        CLOUD_AUTH_ACTIONS.test(u),
      );
      const cloudEvidence =
        cloudAction !== undefined ||
        job.strings.some((str) => CLOUD_ROLE_EVIDENCE.test(str));
      const mintEvidence = job.strings.some((str) =>
        OIDC_MINT_EVIDENCE.test(str),
      );
      const oidcBroad = wf.triggers.filter(
        (t) =>
          t.trust === "untrusted" ||
          t.trust === "fork" ||
          t.trust === "unknown" ||
          (t.event === "push" && !t.tagOnly) ||
          t.event === "schedule",
      );
      if (hasIdToken && oidcBroad.length > 0 && !jobGuarded) {
        const envNote =
          job.environment === null
            ? " with no environment gate"
            : `; it names environment "${job.environment}" but the protection rules are not visible, so the gate is unproven`;
        if (cloudEvidence) {
          add({
            rule: "OIDC_CLOUD_ROLE_BROAD_TRIGGER",
            severity:
              untrusted.length > 0 && job.guard !== "unproven"
                ? "error"
                : "warning",
            secret: null,
            workflow: wf.file,
            job: job.id,
            trigger: oidcBroad[0]?.event ?? null,
            line: lineOf(wf.raw, "id-token"),
            message: `job "${job.id}" can mint an OIDC token (id-token: write) and assume a cloud role${cloudAction ? ` via ${cloudAction}` : ""} from ${oidcBroad.map((t) => t.event).join(", ")}${envNote}; the cloud trust policy is not in the workflow file`,
            fix: "restrict the cloud trust policy to the exact repository, branch/tag and environment, and prefer release/tag triggers with required reviewers",
          });
        } else {
          add({
            rule: "OIDC_TOKEN_BROAD_TRIGGER",
            severity: "warning",
            secret: null,
            workflow: wf.file,
            job: job.id,
            trigger: oidcBroad[0]?.event ?? null,
            line: lineOf(wf.raw, "id-token"),
            message: mintEvidence
              ? `job "${job.id}" can mint an OIDC token (id-token: write) and shows token mint/exchange evidence from ${oidcBroad.map((t) => t.event).join(", ")}${envNote}; what the token is exchanged for is not provable from the workflow file`
              : `job "${job.id}" can mint an OIDC token (id-token: write) from ${oidcBroad.map((t) => t.event).join(", ")}${envNote}; no cloud role evidence is visible, but any step in the job can request and exchange the token`,
            fix: "restrict id-token: write to release/tag triggers with required reviewers, or remove it if nothing exchanges the token",
          });
        }
      }

      // Runner labels: a literal non-hosted label is self-hosted;
      // an expression label is proven GitHub-hosted only when it is
      // a matrix axis whose every literal value is a hosted label.
      // vars/inputs/needs/github expressions and unprovable matrix
      // axes can resolve to a self-hosted runner, so they are
      // REVIEW on fork, untrusted and unknown triggers - never
      // silently contained.
      const literalLabels = job.runsOn.filter((l) => !l.includes("${{"));
      const dynamicLabels = job.runsOn.filter((l) => l.includes("${{"));
      const matrixAxis = (label: string): string | null => {
        const match = /^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$/.exec(
          label.trim(),
        );
        return match?.[1] ?? null;
      };
      const dynamicProvenHosted = dynamicLabels.every((label) => {
        const axis = matrixAxis(label);
        if (axis === null) return false;
        const values = job.matrixLabels[axis];
        return (
          values !== undefined &&
          values !== null &&
          values.length > 0 &&
          values.every((v) => GITHUB_HOSTED.test(v))
        );
      });
      const matrixSelfHosted = dynamicLabels.some((label) => {
        const axis = matrixAxis(label);
        const values = axis === null ? undefined : job.matrixLabels[axis];
        return (
          (values !== undefined &&
            values !== null &&
            values.some((v) => v === "self-hosted")) ||
          job.strings.some((str) => str === "self-hosted")
        );
      });
      const dynamicUnproven = dynamicLabels.length > 0 && !dynamicProvenHosted;
      const selfHosted =
        matrixSelfHosted ||
        literalLabels.some(
          (label) => label === "self-hosted" || !GITHUB_HOSTED.test(label),
        );
      const groupOnly = job.runsOnGroup !== null && literalLabels.length === 0;
      const runnerTriggers = [...untrusted, ...fork, ...unknown];
      if (
        (selfHosted || groupOnly || dynamicUnproven) &&
        runnerTriggers.length > 0 &&
        !jobGuarded
      ) {
        const literal =
          literalLabels.includes("self-hosted") || matrixSelfHosted;
        const outsiderCode = untrusted.length > 0 || fork.length > 0;
        add({
          rule: "SELF_HOSTED_UNTRUSTED",
          severity: literal && outsiderCode ? "error" : "warning",
          secret: null,
          workflow: wf.file,
          job: job.id,
          trigger: runnerTriggers[0]?.event ?? null,
          line: lineOf(wf.raw, "runs-on"),
          message:
            groupOnly && !selfHosted && !dynamicUnproven
              ? `job "${job.id}" runs on runner group "${job.runsOnGroup}" with no labels and is reachable via ${runnerTriggers.map((t) => t.event).join(", ")}; the workflow file cannot prove whether that group is GitHub-hosted or self-hosted`
              : dynamicUnproven && !selfHosted
                ? `job "${job.id}" runs on expression label ${dynamicLabels.join(", ")} and is reachable via ${runnerTriggers.map((t) => t.event).join(", ")}; the workflow file cannot prove the label resolves to a GitHub-hosted runner rather than a self-hosted one`
                : `job "${job.id}" runs on ${job.runsOn.join(", ")} and is reachable via ${runnerTriggers.map((t) => t.event).join(", ")}; fork or outsider code would execute on that runner`,
          fix: "use GitHub-hosted runners for untrusted triggers, or require approval for fork runs and use ephemeral runners",
        });
      }

      for (const trigger of unknown) {
        if (
          realSecrets.length > 0 ||
          job.inheritsSecrets ||
          (writes !== null && writes.length > 0)
        ) {
          const reason =
            UNKNOWN_TRIGGER_REASONS[trigger.event] ??
            "it is not in cireach's trust table";
          add({
            rule: "UNKNOWN_TRIGGER_TRUST",
            severity: "warning",
            secret: realSecrets[0] ?? null,
            workflow: wf.file,
            job: job.id,
            trigger: trigger.event,
            line: null,
            message: `job "${job.id}" holds credentials and is reachable via ${trigger.event}: ${reason}; reachability needs a human call`,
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
      const usesByName = new Map<string, SecretUse[]>();
      for (const use of job.secrets) {
        const list = usesByName.get(use.name) ?? [];
        list.push(use);
        usesByName.set(use.name, list);
      }
      const names = new Set(
        [...usesByName.entries()]
          .filter(([, uses]) => effectiveGuard(uses) !== "never")
          .map(([name]) => name),
      );
      if (job.inheritsSecrets && job.guard !== "never") {
        names.add("(all, via inherit)");
      }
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
            environmentNamed: true,
            environmentGated: false,
            guarded: true,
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
        if (job.environment === null) entry.environmentNamed = false;
        const uses = usesByName.get(name) ?? [];
        if (
          name !== "(all, via inherit)" &&
          effectiveGuard(uses) !== "trusted-actors"
        ) {
          entry.guarded = false;
        }
        if (name === "(all, via inherit)" && job.guard !== "trusted-actors") {
          entry.guarded = false;
        }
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
  const findings = analyze(workflows, root);
  return {
    root,
    workflows,
    findings,
    inventory: buildInventory(workflows),
    verdict: verdictOf(workflows, findings),
  };
}
