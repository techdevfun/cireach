# cireach

**Which triggers can reach your CI credentials - and who can fire
those triggers?**

cireach is a GitHub Action and CLI that maps secret references found
anywhere in `.github/workflows` - env, inputs, container and service
credentials, step names, reusable-workflow inputs, and whole-context
forms such as `toJSON(secrets)` - to the triggers that can reach
them. Collection is deliberately conservative: a reference in a
position where GitHub would not actually issue the `secrets`
context is still reported (see Honest limits), never dropped.
cireach then gates CI when an outsider-fireable trigger
(`pull_request_target`, `issue_comment`, `workflow_run`, ...) reaches
a publish, signing or cloud key. It has zero runtime dependencies,
runs offline, and never reads secret values - only names and
workflow structure.

![cireach demo](demo/cireach-demo.gif)

## Why

In December 2026 Redis disclosed that an attacker entered a service
used to manage test results, read stored credentials, then used
compromised GitHub tokens to add malicious workflows that exposed
more credentials. The entry point was not the product; it was a
supporting system sitting next to keys that could publish software.

Most teams cannot answer, in five minutes, which of their CI
credentials an outsider can reach. Workflow linters flag suspicious
patterns file by file. cireach answers the reachability question per
credential: secret, job, trigger, and who can fire that trigger.

## Quick start

As a GitHub Action (fails the job on EXPOSED by default):

```yaml
- uses: techdevfun/cireach@v0.1.0
  with:
    path: .
    fail-on: exposed # exposed | review | never
    # sarif: cireach.sarif # optional, for code scanning upload
```

As a CLI, from source (npm publishing is pending; nothing to install
globally yet):

```bash
git clone https://github.com/techdevfun/cireach
cd cireach && npm ci && npm run build
node dist/cli.js scan /path/to/your/repo
node dist/cli.js inventory /path/to/your/repo
node dist/cli.js explain NPM_TOKEN /path/to/your/repo
```

## What it reports

Verdicts: **EXPOSED** (an outsider-fireable path to a credential),
**REVIEW** (the files cannot prove safety; a human call is needed),
**CONTAINED** (no such path found), **UNKNOWN** (no workflows).

| Rule | Severity | Meaning |
|---|---|---|
| `SECRET_ON_UNTRUSTED_TRIGGER` | error | A secret is issued to a job an outsider can fire |
| `PWN_REQUEST_CHECKOUT` | error/warning | PR head code is checked out under an untrusted trigger, including a literal `refs/pull/<n>/head` ref and a head sha/ref passed indirectly through `env:` |
| `SECRETS_INHERIT` | error/warning | Every repository secret is passed to a reusable workflow |
| `SECRETS_INHERIT_UNPINNED_REF` | warning | `secrets: inherit` hands every repository secret to a reusable workflow that is not a local workflow and not pinned to a full commit SHA; a recognised actor guard does not suppress this, because the guard proves who fires the job, not whose code a movable ref resolves to |
| `WRITE_TOKEN_UNTRUSTED` | error/warning | Write token scopes on an untrusted trigger (every documented scope counts; `contents`, `id-token`, `packages`, `pages` and `attestations` are EXPOSED-grade) |
| `OIDC_CLOUD_ROLE_BROAD_TRIGGER` | error/warning | `id-token: write` plus a cloud role assumption (AWS, GCP, Azure, Vault) reachable from a broad trigger |
| `OIDC_TOKEN_BROAD_TRIGGER` | warning | `id-token: write` on a broad trigger (branch push, schedule, fork, untrusted or unknown) without proven cloud evidence; hand-rolled mints (`ACTIONS_ID_TOKEN_REQUEST_URL`, an `audience` input, an oidc-exchange action) and even no visible evidence count, because any step can request the token |
| `SELF_HOSTED_UNTRUSTED` | error/warning | Self-hosted runner, an unlabelled runner group, or an expression `runs-on:` label that cannot be proven GitHub-hosted, reachable from fork, outsider or unknown triggers |
| `TOKEN_TO_UNPINNED_ACTION` | warning | `github.token` / `secrets.GITHUB_TOKEN` handed to a third-party or `docker://` action not pinned to a SHA/digest (or a local action that could not be proven clean) while the token holds write scopes or falls back to the repository default |
| `PUBLISH_KEY_BROAD_TRIGGER` | warning | Publish/cloud key reachable from an untrusted trigger, branch push or schedule; a named environment still counts, because its protection rules are not visible |
| `SECRET_TO_UNPINNED_ACTION` | warning | Secret handed to a third-party action or reusable workflow not pinned to a full commit SHA, or a `docker://` action not pinned to an image digest; a recognised actor guard does not suppress this hand-off warning |
| `LOCAL_ACTION_UNSCANNED` | warning | Secret handed to a local composite action that could not be proven clean |
| `SECRET_GUARD_UNPROVEN` | warning | Secret behind an actor `if:` guard cireach cannot prove |
| `SECRET_IN_RUN` | warning | Secret interpolated directly into a `run:` script |
| `TOKEN_PERMISSIONS_UNDECLARED` | warning | No `permissions:` on an untrusted trigger; repo default is invisible to the scan |
| `UNKNOWN_TRIGGER_TRUST` | warning | Trigger trust is unproven (`watch`, `fork`, `check_run`, `check_suite`, `status`, or anything unmodelled) and the job holds credentials |
| `WORKFLOW_UNPARSED` | warning | Workflow YAML is outside the supported subset, or declares no triggers/jobs; reachability unknown |
| `GUARD_RECOGNIZED` | info | A secret sits behind a proven trusted-actor guard (see below) |
| `JOB_NEVER_RUNS` | info | A job guarded by `if: false` never runs; its credentials are unreachable as written |

Fork `pull_request` runs are modelled the way GitHub behaves:
repository secrets are withheld and `GITHUB_TOKEN` is read-only, so a
plain test workflow on `pull_request` is CONTAINED, while the same
job on a self-hosted runner is EXPOSED. A guard is proven only in
one narrow shape: a direct equality, or the exact
`contains(fromJSON('["MEMBER", ...]'), ...)` form, on the
`author_association` of the object that is the actor for every
trigger of the workflow - `comment` for `issue_comment`,
`discussion_comment` and `pull_request_review_comment`, `review`
for `pull_request_review`, `pull_request` for `pull_request` and
`pull_request_target`, `issue` for `issues`, `discussion` for
`discussion` - with a MEMBER, OWNER or COLLABORATOR value in every
`||` branch. String literals must be single-quoted, the only form
GitHub expression syntax accepts: `== "MEMBER"`, a double-quoted
bracket property, or a double-quoted `fromJSON(...)` argument is
invalid syntax there, so such a guard is unproven and REVIEW (the
double quotes inside `fromJSON('["MEMBER"]')` are JSON inside a
single-quoted literal and stay valid). A guard on the wrong object
(an outsider can comment on a member's issue), a negated or
comparison-wrapped guard such as `(... == 'MEMBER') == false`, an
unanchored `contains()`, or any other actor guard is REVIEW, never
silently trusted; `if: false`
is recognised as never running. `toJSON(secrets)` and dynamic
`secrets[...]` references are inventoried as `(all secrets)`, because
every secret in the job is reachable through them, and a secret
carried through a job output is followed to its
`needs.<job>.outputs` consumers.

## Honest limits

- cireach models workflow files only. It cannot see repository
  default token permissions, environment protection rules, branch
  protection, cloud trust policies, or organization secrets; anything
  depending on those is REVIEW, never guessed. In particular, naming
  an `environment:` is not a proven gate: the inventory reports
  "environment named (protection unknown)" and publish/cloud keys on
  broad triggers stay REVIEW until the trigger itself is narrow.
- Local composite actions that receive a secret are scanned one level
  deep for unpinned third-party steps; nested local actions and
  docker composite actions (whose image is not scanned) are
  reported as `LOCAL_ACTION_UNSCANNED` instead of being recursed
  into. An expression `runs-on:` label is proven GitHub-hosted only
  when it is a matrix axis whose every literal value (including
  `include:` entries) is a hosted label; `vars`, `inputs`, `needs`
  and other expressions are REVIEW on fork, untrusted and unknown
  triggers, because they can resolve to a self-hosted runner.
- Guard recognition is deliberately narrow, as described above:
  only the anchored equality / `contains(fromJSON([...]), ...)`
  forms on the trigger's actor object, with single-quoted string
  literals, and `if: false`, are proven. A compromised member
  account can still fire a guarded job, and a guard never suppresses
  the unpinned hand-off warnings (`SECRET_TO_UNPINNED_ACTION`,
  `SECRETS_INHERIT_UNPINNED_REF`, `SECRET_IN_RUN`): it proves who
  fires the job, not whose code receives the secret.
- A workflow that only triggers on `workflow_call` is trusted as
  written because it cannot fire itself, but that is caller-trust: if a caller in another
  repository invokes it from an untrusted trigger and passes
  secrets, this file cannot see the caller. Audit callers too.
- Secret collection is conservative about expression contexts: a
  `secrets` reference in a position where GitHub does not make the
  context available (`run-name`, `concurrency`, job or step `name`,
  `environment` name/url, `strategy`, `defaults`, container or
  service `image`, `if:`) is still reported, up to EXPOSED. That is
  a deliberate false-positive direction - cireach would rather flag
  a reference GitHub would never issue than miss one it would - but
  it means such findings need a human to dismiss them.
- It ships a YAML subset parser (zero runtime dependencies). Anchors, aliases
  and merge keys produce `WORKFLOW_UNPARSED` instead of a silent pass.
- It does not scan secret values, code, or history, and it does not
  watch the runner at runtime.

## Where rivals beat us

Checked 2026-12-17. [zizmor](https://github.com/zizmorcore/zizmor)
has a far wider workflow audit rule set (template injection,
impostor commits, cache poisoning) and auto-fixes; run it too.
[poutine](https://github.com/boostsecurityio/poutine) scans whole
organizations and other CI systems. StepSecurity Harden-Runner
watches egress while jobs actually run. cireach is the complementary
layer those tools do not provide: a per-credential reachability
inventory and gate that answers "who can reach this key" before
anything runs.

## Roadmap

- Organization-wide inventory across repositories
- Auto-fix suggestions for `permissions:` and SHA pinning
- GitLab CI and other pipeline formats

## License

MIT. See [LICENSE](LICENSE). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
