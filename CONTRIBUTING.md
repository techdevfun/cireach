# Contributing

Thanks for looking. cireach is intentionally small: zero runtime
dependencies, offline, and it models workflow files only.

## Develop

```bash
npm ci
npm test          # build + unit + e2e
npm run lint      # eslint + prettier
npm run preflight # ASCII-only public content scan
```

## Adding a rule

1. Add the detection in `src/core.ts` with a stable rule id, a message
   that names the credential and trigger, and a concrete fix.
2. Add unit tests in `test/unit.test.js` for both the firing case and
   the nearest non-firing case. False EXPOSED verdicts are worse than
   missed REVIEWs: when the files cannot prove a fact, report REVIEW.
3. Document the rule in the README table.

## Reporting a false verdict

Open an issue with the smallest workflow file that reproduces it.
Never paste real secret values; names are enough.
