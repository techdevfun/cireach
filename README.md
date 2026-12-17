# cireach

**Which triggers can reach your CI credentials - and who can fire
those triggers?**

cireach is a GitHub Action and CLI that maps every secret referenced
in `.github/workflows` to the triggers that can reach it, then gates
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
| `WRITE_TOKEN_UNTRUSTED` | error/warning | Write token scopes (incl. `id-token`) on an untrusted trigger |
| `SELF_HOSTED_UNTRUSTED` | error/warning | Self-hosted runner reachable from fork/outsider code |
| `PUBLISH_KEY_BROAD_TRIGGER` | warning | Publish/cloud key reachable from branch push or schedule, no environment gate |
| `SECRET_TO_UNPINNED_ACTION` | warning | Secret handed to a third-party action not pinned to a commit SHA |
| `SECRET_IN_RUN` | warning | Secret interpolated directly into a `run:` script |
| `TOKEN_PERMISSIONS_UNDECLARED` | warning | No `permissions:` on an untrusted trigger; repo default is invisible to the scan |
| `UNKNOWN_TRIGGER_TRUST` | warning | Trigger is not in the trust table and the job holds secrets |
| `WORKFLOW_UNPARSED` | warning | Workflow YAML is outside the supported subset; reachability unknown |

Fork `pull_request` runs are modelled the way GitHub behaves:
repository secrets are withheld and `GITHUB_TOKEN` is read-only, so a
plain test workflow on `pull_request` is CONTAINED, while the same
job on a self-hosted runner is EXPOSED.

## Honest limits

- cireach models workflow files only. It cannot see repository
  default token permissions, environment protection rules, branch
  protection, or organization secrets; anything depending on those is
  REVIEW, never guessed.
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
