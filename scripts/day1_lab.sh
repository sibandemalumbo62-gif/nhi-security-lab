#!/usr/bin/env bash
# Day 1 - Leaked secrets in Git history (guided lab, macOS / Linux, FAKE key only).
# Run from the repo root:   bash scripts/day1_lab.sh        (add --no-pause to skip the pauses)
set -u
PAUSE=1; [ "${1:-}" = "--no-pause" ] && PAUSE=0
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX="${TMPDIR:-/tmp}/nhi-day1-sandbox"
EVIDENCE="$REPO_ROOT/evidence"

step() { printf '\n\033[36m=== STEP %s : %s ===\033[0m\n\033[33mWHY: %s\033[0m\n\n' "$1" "$2" "$3"; }
run()  { printf '\033[90m> %s\033[0m\n' "$*"; }
wait_lab() { [ "$PAUSE" = 1 ] && read -r -p $'\nPress Enter to continue ' _; return 0; }

for t in git gitleaks; do
  command -v "$t" >/dev/null || { echo "Missing tool: $t. Install it and rerun."; exit 1; }
done

# Fake key, split so scanners do not flag THIS script file.
AKID="AKIA""Z7QW3XK5MNB2R4TY"
FAKE_SK="wJalrXUtn""FEMI/K7MD""ENG/bPxRfi""CYzq9v4Lm2Tn"

step 1 "Create a throwaway sandbox repo" "A clean, isolated repo means this experiment cannot touch any real project."
rm -rf "$SANDBOX"; mkdir -p "$SANDBOX"; cd "$SANDBOX" || exit 1
git init -q -b main
git config user.name "Security Analyst"; git config user.email "security.analyst@northstar.example"
echo "Sandbox created at: $SANDBOX"; wait_lab

step 2 "Commit 1: an ordinary app" "This is the 'before the mistake' state. Nothing sensitive yet."
printf 'from config import AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, REGION\n\ndef connect():\n    print("connecting to AWS in", REGION)\n' > app.py
git add app.py; git commit -q -m "Add app skeleton"; git log --oneline; wait_lab

step 3 "Commit 2: THE MISTAKE - hardcode credentials" "Credentials typed straight into a source file, then committed."
printf 'AWS_ACCESS_KEY_ID = "%s"\nAWS_SECRET_ACCESS_KEY = "%s"\nREGION = "us-east-1"\n' "$AKID" "$FAKE_SK" > config.py
git add config.py; git commit -q -m "Add config"; git log --oneline; wait_lab

step 4 "Commit 3: 'fix' it by deleting the file" "It looks cleaned up. It is not."
git rm -q config.py; git commit -q -m "Remove config.py"
run "test -e config.py"; test -e config.py && echo "still there" || echo "gone from the working folder"
git log --oneline; wait_lab

step 5 "Prove the secret is still in history" "Git keeps every commit. Anyone who clones the repo can read the old version."
LEAK="$(git rev-parse HEAD~1)"
run "git show ${LEAK}:config.py"; git show "${LEAK}:config.py"
printf '\033[31m^ The "deleted" credentials, recovered from history.\033[0m\n'; wait_lab

step 6 "Scan ONLY the current files (the wrong way)" "Many people scan what they can see today. That is not enough."
run "gitleaks detect --no-git --source . --no-banner"
gitleaks detect --no-git --source . --no-banner
printf '\033[33m^ Expect "no leaks found". The scanner never looked at history.\033[0m\n'; wait_lab

step 7 "Scan the full Git history (the right way)" "Gitleaks walks every commit. It reports the exact file, line, and commit."
mkdir -p "$EVIDENCE"
run "gitleaks detect --source . -v --redact --no-banner --report-format json --report-path <evidence>"
gitleaks detect --source . -v --redact --no-banner --report-format json --report-path "$EVIDENCE/gitleaks-report.json"
echo "Exit code: $? (non-zero means leaks were found)"
echo "Redacted report saved to: $EVIDENCE/gitleaks-report.json"; wait_lab

step 8 "Prevention: .gitignore blocks secret files" "Detection is a safety net. Prevention stops the mistake."
cp "$REPO_ROOT/.gitignore" .gitignore
echo "AWS_SECRET_ACCESS_KEY=not-a-real-secret" > .env
run "git check-ignore -v .env"; git check-ignore -v .env
run "git add .env"; git add .env 2>&1 | head -2
run "git status --short"; git status --short
printf '\033[32m^ .env is ignored: Git refuses to stage it.\033[0m\n'

printf '\n\033[36m=== DONE ===\033[0m\n1. Deleting a file does not delete its history.\n2. Scan history, not just current files.\n3. .gitignore prevents; Gitleaks detects.\n4. If a REAL key leaks: revoke and rotate it FIRST.\nDelete the sandbox:  rm -rf "%s"\n' "$SANDBOX"
cd "$REPO_ROOT"
