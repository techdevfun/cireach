# Examples (synthetic)

- `exposed-repo/` replays the classic failure shape: a
  `pull_request_target` workflow checks out PR head code and holds an
  npm publish token, and a branch-push release job interpolates a
  signing key into a shell script. `cireach scan examples/exposed-repo`
  must report EXPOSED.
- `clean-repo/` is the contained shape: tests on `pull_request` with
  read-only token and no secrets; publishing only on `release`, behind
  an environment, using OIDC instead of a long-lived token.
  `cireach scan examples/clean-repo` must report CONTAINED.

No real credentials appear here; secret names are references only.
