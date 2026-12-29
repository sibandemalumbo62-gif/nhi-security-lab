# Day 1 - Leaked secrets in Git history (guided lab, Windows PowerShell)
#
# Run from the repo root:   powershell -ExecutionPolicy Bypass -File .\scripts\day1_lab.ps1
#
# Two modes:
#   [1] FAKE key        - zero risk (default)
#   [2] CANARYTOKEN key - a real-looking AWS key from canarytokens.org. It has ZERO
#                         permissions and emails you if anyone uses it.
#
# Everything risky happens in a THROWAWAY sandbox repo in your TEMP folder.
# Credentials you paste are written ONLY into that sandbox, never into this repo.

$Sandbox  = Join-Path $env:TEMP "nhi-day1-sandbox"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Evidence = Join-Path $RepoRoot "evidence"

function Step($n, $title, $why) {
    Write-Host ""
    Write-Host "=== STEP $n : $title ===" -ForegroundColor Cyan
    Write-Host "WHY: $why" -ForegroundColor Yellow
    Write-Host ""
}
function Run($cmd) { Write-Host "> $cmd" -ForegroundColor DarkGray }
function Wait-Lab { Write-Host ""; Read-Host "Press Enter to continue" | Out-Null }

# Hide most of a key for on-screen display (so screenshots are safe to post).
function Mask($text) {
    $text = $text -replace '(AKIA[A-Z0-9]{4})[A-Z0-9]{12}', '$1************'
    $text = $text -replace '(AWS_SECRET_ACCESS_KEY = ").+(")', '$1****************************$2'
    return $text
}

# --- Preflight -------------------------------------------------------------
foreach ($tool in @("git", "gitleaks")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Write-Host "Missing tool: $tool. Install it, reopen PowerShell, and rerun." -ForegroundColor Red
        exit 1
    }
}

# --- Choose credential mode ------------------------------------------------
Write-Host ""
Write-Host "Which credentials do you want to use for the lab?" -ForegroundColor Cyan
Write-Host "  [1] Fake key (default, zero risk)"
Write-Host "  [2] Canarytoken key (harmless, but alerts you when used)"
$choice = Read-Host "Enter 1 or 2"

$IsCanary = $false
$akid   = "AKIA" + "Z7QW3XK5MNB2R4TY"
$secret = "wJalrXUtn" + "FEMI/K7MD" + "ENG/bPxRfi" + "CYzq9v4Lm2Tn"

# Load a saved canary key from canary.local.txt if present (gitignored, never pushed).
$canaryFile = Join-Path $RepoRoot "canary.local.txt"
$savedId = ""; $savedSec = ""
if (Test-Path $canaryFile) {
    $txt      = Get-Content $canaryFile -Raw
    $savedId  = [regex]::Match($txt, 'aws_access_key_id\s*=\s*(AKIA[A-Z0-9]{16})').Groups[1].Value
    $savedSec = [regex]::Match($txt, 'aws_secret_access_key\s*=\s*(\S+)').Groups[1].Value
}
if ($choice -eq "2" -and $savedId -and $savedSec) {
    $maskedId = $savedId.Substring(0, 8) + "************"
    Write-Host ""
    Write-Host "Found a saved canary key in canary.local.txt ($maskedId)." -ForegroundColor Green
    $use = Read-Host "Use it? (Y/n)"
    if ($use -ne "n") {
        $akid = $savedId; $secret = $savedSec; $IsCanary = $true
        Write-Host "Canary mode ON (saved key)." -ForegroundColor Green
    }
}

if ($choice -eq "2" -and -not $IsCanary) {
    Write-Host ""
    Write-Host "SAFETY CHECK" -ForegroundColor Red
    Write-Host "Only paste a key generated at https://canarytokens.org (AWS keys token)."
    Write-Host "NEVER paste a real AWS key. A real key has permissions; a canary key has none."
    $confirm = Read-Host "Type CANARY to confirm this key came from canarytokens.org"
    if ($confirm -eq "CANARY") {
        $inId = (Read-Host "Paste the Access Key ID").Trim()
        $sec  = Read-Host "Paste the Secret Access Key (hidden)" -AsSecureString
        $inSecret = ([System.Net.NetworkCredential]::new("", $sec)).Password.Trim()
        if ($inId -match '^AKIA[A-Z0-9]{16}$' -and $inSecret.Length -ge 30) {
            $akid = $inId; $secret = $inSecret; $IsCanary = $true
            Write-Host "Canary mode ON." -ForegroundColor Green
        } else {
            Write-Host "That did not look like a valid key pair. Falling back to the FAKE key." -ForegroundColor Yellow
        }
    } else {
        Write-Host "Not confirmed. Falling back to the FAKE key." -ForegroundColor Yellow
    }
}
if (-not $IsCanary) { Write-Host "Using the FAKE key." -ForegroundColor Green }

# --- Step 1: sandbox -------------------------------------------------------
Step 1 "Create a throwaway sandbox repo" "A clean, isolated repo means this experiment cannot touch any real project."
if (Test-Path $Sandbox) { Remove-Item -Recurse -Force $Sandbox }
New-Item -ItemType Directory -Path $Sandbox | Out-Null
Set-Location $Sandbox
Run "git init -b main"
git init -b main | Out-Null
git config user.name "Security Analyst"
git config user.email "security.analyst@northstar.example"
Write-Host "Sandbox created at: $Sandbox"
Wait-Lab

# --- Step 2: a normal first commit ----------------------------------------
Step 2 "Commit 1: an ordinary app" "This is the 'before the mistake' state. Nothing sensitive yet."
Set-Content -Path "app.py" -Value @'
from config import AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, REGION

def connect():
    print("connecting to AWS in", REGION)
'@
git add app.py
git commit -q -m "Add app skeleton"
git log --oneline
Wait-Lab

# --- Step 3: the mistake ---------------------------------------------------
Step 3 "Commit 2: THE MISTAKE - hardcode credentials" "This is the common real-world error: credentials typed straight into a source file, then committed."
Set-Content -Path "config.py" -Value @"
AWS_ACCESS_KEY_ID = "$akid"
AWS_SECRET_ACCESS_KEY = "$secret"
REGION = "us-east-1"
"@
git add config.py
git commit -q -m "Add config"
git log --oneline
Wait-Lab

# --- Step 4: the false fix -------------------------------------------------
Step 4 "Commit 3: 'fix' it by deleting the file" "The developer notices and deletes config.py. It looks cleaned up. It is not."
git rm -q config.py
git commit -q -m "Remove config.py"
Run "Test-Path config.py"
Test-Path config.py
Write-Host "^ False means the file is gone from the working folder." -ForegroundColor Green
git log --oneline
Wait-Lab

# --- Step 5: prove it is still there --------------------------------------
Step 5 "Prove the secret is still in history" "Git keeps every commit forever. Anyone who clones the repo can read the old version."
$leakCommit = (git rev-parse HEAD~1).Trim()
Run "git show ${leakCommit}:config.py"
$recovered = git show "${leakCommit}:config.py"
if ($IsCanary) {
    Write-Host "(Display is masked so your screenshot is safe. The commit holds the full value.)" -ForegroundColor DarkGray
    $recovered | ForEach-Object { Mask $_ }
} else {
    $recovered
}
Write-Host ""
Write-Host "^ The 'deleted' credentials, recovered from history." -ForegroundColor Red
Wait-Lab

# --- Step 6: scan current files only --------------------------------------
Step 6 "Scan ONLY the current files (the wrong way)" "Many people scan what they can see today. This shows why that is not enough."
Run "gitleaks detect --no-git --source . --no-banner"
gitleaks detect --no-git --source . --no-banner
Write-Host "^ Expect 'no leaks found'. The scanner never looked at history." -ForegroundColor Yellow
Wait-Lab

# --- Step 7: scan the history ---------------------------------------------
Step 7 "Scan the full Git history (the right way)" "Gitleaks walks every commit and matches secret patterns. It reports the exact file, line, and commit."
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$report = Join-Path $Evidence "gitleaks-report.json"
Run "gitleaks detect --source . -v --redact --no-banner --report-format json --report-path <evidence>"
gitleaks detect --source . -v --redact --no-banner --report-format json --report-path $report
Write-Host ""
Write-Host "^ Look for: RuleID, File, Line, and Commit. Exit code is non-zero when leaks are found." -ForegroundColor Red
Write-Host "Redacted report saved to: $report"
Write-Host "(--redact hides the secret value, so this report is safe to commit.)"
Wait-Lab

# --- Step 8: prevention ---------------------------------------------------
Step 8 "Prevention: .gitignore blocks secret files" "Detection is a safety net. Prevention stops the mistake from happening at all."
Copy-Item (Join-Path $RepoRoot ".gitignore") -Destination (Join-Path $Sandbox ".gitignore") -Force
Set-Content -Path ".env" -Value "AWS_SECRET_ACCESS_KEY=not-a-real-secret"
Run "git check-ignore -v .env"
git check-ignore -v .env
Run "git add .env"
git add .env
Run "git status --short"
git status --short
Write-Host "^ .env is ignored: Git refuses to stage it." -ForegroundColor Green
Wait-Lab

# --- Step 9 (bonus, canary mode only): act like the attacker ---------------
if ($IsCanary) {
    Step 9 "BONUS: use the recovered key like an attacker would" "An attacker who finds a key in history tests it right away. Doing the same trips your canary, so you see what an alert looks like."
    if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
        Write-Host "AWS CLI not installed, skipping. (winget install Amazon.AWSCLI, then rerun, or skip this bonus.)" -ForegroundColor Yellow
    } else {
        Write-Host "This makes ONE network call to AWS using the canary key recovered from Git history."
        Write-Host "The key has no permissions. The alert email can take 2 to 30 minutes."
        $go = Read-Host "Run it? (y/N)"
        if ($go -eq "y") {
            # Recover the key FROM HISTORY, exactly as an attacker would.
            $rid  = [regex]::Match($recovered, 'AKIA[A-Z0-9]{16}').Value
            $rsec = [regex]::Match($recovered, 'AWS_SECRET_ACCESS_KEY = "([^"]+)"').Groups[1].Value
            $env:AWS_ACCESS_KEY_ID     = $rid
            $env:AWS_SECRET_ACCESS_KEY = $rsec
            $env:AWS_DEFAULT_REGION    = "us-east-1"
            Run "aws sts get-caller-identity   (using the key recovered from history)"
            aws sts get-caller-identity
            # Always clean up so the key does not linger in your shell.
            Remove-Item Env:AWS_ACCESS_KEY_ID, Env:AWS_SECRET_ACCESS_KEY, Env:AWS_DEFAULT_REGION -ErrorAction SilentlyContinue
            Write-Host ""
            Write-Host "Done. Watch the inbox you gave canarytokens.org. Screenshot the alert (it shows IP + user agent)." -ForegroundColor Green
            Write-Host "Do not screenshot the command output above: it can show account details." -ForegroundColor Yellow
        } else {
            Write-Host "Skipped."
        }
    }
    Wait-Lab
}

# --- Wrap-up ---------------------------------------------------------------
Write-Host ""
Write-Host "=== DONE ===" -ForegroundColor Cyan
Write-Host "1. Deleting a file does not delete its history."
Write-Host "2. Scan history, not just current files."
Write-Host "3. .gitignore prevents; Gitleaks detects."
Write-Host "4. If a REAL key ever leaks: revoke and rotate it FIRST, clean history second."
if ($IsCanary) { Write-Host "5. A canary key turns a leak into an alarm: you learn the moment someone uses it." }
Write-Host ""
Write-Host "Take screenshots of Steps 5, 6, 7 and 8 for your post." -ForegroundColor Yellow
Write-Host "Delete the sandbox when finished:  Remove-Item -Recurse -Force '$Sandbox'"
Set-Location $RepoRoot
