#!/usr/bin/env bash
# Capture a real transcript from live CLI runs against the synthetic
# examples in examples/. Never hand-edit the output; the only transform
# is stripping this machine's absolute repo path so the transcript
# shows the relative commands a user would type.
set -u
cd "$(dirname "$0")/.."
npm run build >/dev/null
out="demo/transcript.txt"
: > "$out"
run() {
  printf '$ node dist/cli.js' >> "$out"
  for arg in "$@"; do
    case "$arg" in
      *[!A-Za-z0-9_@%+=:,./-]*)
        printf ' "%s"' "$(printf '%s' "$arg" | sed 's/["$`\\]/\\&/g')" >> "$out"
        ;;
      *)
        printf ' %s' "$arg" >> "$out"
        ;;
    esac
  done
  printf '\n' >> "$out"
  node dist/cli.js "$@" >> "$out" 2>&1
  echo "exit: $?" >> "$out"
  echo "" >> "$out"
}
echo "# cireach 0.1.0 - which triggers can reach your CI credentials?" >> "$out"
echo "# fixtures are synthetic (examples/): secret names only, no values" >> "$out"
echo "" >> "$out"
run scan examples/exposed-repo
run inventory examples/exposed-repo
run explain NPM_TOKEN examples/exposed-repo
run scan examples/clean-repo
sed -i "s|$PWD/||g" "$out"
wc -l "$out"
