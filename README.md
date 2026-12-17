# cireach

**Which triggers can reach your CI credentials - and who can fire
those triggers?**

cireach is a GitHub Action and CLI that maps every secret referenced
anywhere in `.github/workflows` - env, inputs, container and service
credentials, step names, reusable-workflow inputs, and whole-context
forms such as `toJSON(secrets)` - to the triggers that can reach it,
then gates
CI when an outsider-fireable trigger (`pull_request_target`,
`issue_comment`, `workflow_run`, ...) reaches a publish, signing or
cloud key. Zero dependencies, offline, and it never reads secret
values - only names and workflow structure.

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
| `PWN_REQUEST_CHECKOUT` | error/warning | PR head code is checked out under `pull_request_target` |
| `SECRETS_INHERIT` | error/warning | Every repository secret is passed to a reusable workflow |
| `WRITE_TOKEN_UNTRUSTED` | error/warning | Write token scopes on an untrusted trigger (every documented scope counts; `contents`, `id-token`, `packages`, `pages` and `attestations` are EXPOSED-grade) |
| `OIDC_CLOUD_ROLE_BROAD_TRIGGER` | error/warning | `id-token: write` plus a cloud role assumption (AWS, GCP, Azure, Vault) reachable from a broad trigger |
| `SELF_HOSTED_UNTRUSTED` | error/warning | Self-hosted runner (or an unlabelled runner group) reachable from fork/outsider code |
| `PUBLISH_KEY_BROAD_TRIGGER` | warning | Publish/cloud key reachable from branch push or schedule; a named environment still counts, because its protection rules are not visible |
| `SECRET_TO_UNPINNED_ACTION` | warning | Secret handed to a third-party action not pinned to a commit SHA, or a `docker://` action not pinned to an image digest |
| `LOCAL_ACTION_UNSCANNED` | warning | Secret handed to a local composite action that could not be proven clean |
| `SECRET_GUARD_UNPROVEN` | warning | Secret behind an actor `if:` guard cireach cannot prove |
| `SECRET_IN_RUN` | warning | Secret interpolated directly into a `run:` script |
| `TOKEN_PERMISSIONS_UNDECLARED` | warning | No `permissions:` on an untrusted trigger; repo default is invisible to the scan |
| `UNKNOWN_TRIGGER_TRUST` | warning | Trigger trust is unproven (`watch`, `fork`, `check_run`, `check_suite`, `status`, or anything unmodelled) and the job holds credentials |
| `WORKFLOW_UNPARSED` | warning | Workflow YAML is outside the supported subset, or declares no triggers/jobs; reachability unknown |

Fork `pull_request` runs are modelled the way GitHub behaves:
repository secrets are withheld and `GITHUB_TOKEN` is read-only, so a
plain test workflow on `pull_request` is CONTAINED, while the same
job on a self-hosted runner is EXPOSED. A provable
`author_association == 'MEMBER'`/`'OWNER'`/`'COLLABORATOR'` guard (or
`if: false`) removes the false EXPOSED; any other actor guard is
REVIEW, never silently trusted. `toJSON(secrets)` and dynamic
`secrets[...]` references are inventoried as `(all secrets)`, because
every secret in the job is reachable through them.

## Honest limits

- cireach models workflow files only. It cannot see repository
  default token permissions, environment protection rules, branch
  protection, cloud trust policies, or organization secrets; anything
  depending on those is REVIEW, never guessed. In particular, naming
  an `environment:` is not a proven gate: the inventory reports
  "environment named (protection unknown)" and publish/cloud keys on
  broad triggers stay REVIEW until the trigger itself is narrow.
- Local composite actions that receive a secret are scanned one level
  deep for unpinned third-party steps; nested local actions are
  reported as `LOCAL_ACTION_UNSCANNED` instead of being recursed
  into. A dynamic `runs-on: ${{ matrix.os }}` label is not judged
  self-hosted unless the matrix literally lists `self-hosted`.
- Guard recognition is deliberately narrow: only
  `author_association` equality/`contains` checks against MEMBER,
  OWNER or COLLABORATOR (every `||` branch must qualify) and
  `if: false` are proven. A compromised member account can still fire
  a guarded job.
- It ships a YAML subset parser (zero dependencies). Anchors, aliases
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
