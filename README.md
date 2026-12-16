# Non-Human Identity (NHI) & AI Security Lab

Hands-on, build-in-public lab on securing machine credentials: API keys, tokens, and service accounts.

## Day 1: Leaked secrets in Git history

**Lesson:** deleting a secret file does not delete the secret. It stays in Git history until you scan for it and remove it properly.

> By default the credentials are **fake**: they match real key *formats* so scanners react to them. Optionally you can use a harmless **Canarytoken** key instead (see below). The risky part always happens in a throwaway sandbox repo in your TEMP folder, which is never pushed.

### What the lab does

| Step | What happens | What it teaches |
|------|--------------|-----------------|
| 1-2 | Create a sandbox repo and an ordinary first commit | Clean starting point |
| 3 | Commit a `config.py` with a hardcoded AWS key | The common developer mistake |
| 4 | Delete `config.py` in a later commit | The false sense of safety |
| 5 | `git show <commit>:config.py` | The secret is still readable |
| 6 | Gitleaks on current files only (`--no-git`) | Why scanning only today's files misses it |
| 7 | Gitleaks on full history | Detection: exact file, line, and commit |
| 8 | `.gitignore` blocks `.env` | Prevention |
| 9 | *(canary mode)* Use the key recovered from history | What an attacker's first move looks like, and how a canary alerts you |

### Run it

Prerequisites for both systems: [Git](https://git-scm.com) and [Gitleaks](https://github.com/gitleaks/gitleaks) installed (Windows: `winget install Git.Git`, `winget install Gitleaks.Gitleaks`). Tested with Gitleaks v8.18.4 and v8.30.1.

**macOS / Linux** (fake key only):

```bash
bash scripts/day1_lab.sh
```

Add `--no-pause` to skip the pauses.

**Windows 11** (fake key or Canarytoken):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\day1_lab.ps1
```

The script pauses at each step and explains *why* before it runs anything. At the start it asks which credentials to use:

| Mode | Key | Risk | Extra payoff |
|------|-----|------|--------------|
| **1 (default)** | Fake key | None | Detection and prevention demo |
| **2** | [Canarytoken](https://canarytokens.org) AWS key | None: it has zero permissions | Bonus Step 9: an email alert when the leaked key is used |

For Step 9 in canary mode you also need the AWS CLI (`winget install Amazon.AWSCLI`). If PowerShell says it is not installed right after you installed it, close and reopen PowerShell.

### Optional: use a Canarytoken (real-looking, harmless key)

A Canarytoken AWS key is a real access key attached to an IAM user with **no permissions**. It can do nothing, but if anyone uses it, you are emailed their IP address and user agent.

1. Go to [canarytokens.org](https://canarytokens.org), choose the **AWS keys** token, and enter your email plus a reminder such as `Day 1 lab sandbox`.
2. Copy the **Access Key ID** and **Secret Access Key** it gives you.
3. Run the script, choose mode **2**, and paste them when prompted. The secret is hidden as you type.
4. At Step 9, the script recovers the key **from Git history** and runs `aws sts get-caller-identity`, the same first move an attacker makes. Expect the alert email in **2 to 30 minutes**, because it passes through AWS CloudTrail first.

Rules for canary mode:

- **Saved key:** copy `canary.local.txt.example` to `canary.local.txt` and fill in your key (credentials-file format). The script finds it and asks "Use it? (Y/n)". No pasting needed.
- **That file is gitignored** (`canary.local.*`), so `git add` skips it and pushing this repo will not publish it. Never remove that ignore rule, and never share the folder or zip publicly while the file is in it.
- Otherwise, choose mode 2 and paste a key; you must type `CANARY` to confirm. **Never paste a real AWS key.**
- The key is copied into the throwaway sandbox only for the lab. Step 5 masks it on screen so screenshots are safe to post.
- Do not screenshot the Step 9 command output: it shows AWS account details. Screenshot the alert email instead.
- Do not push the sandbox to GitHub.
- A folder scan such as `gitleaks detect --no-git --source .` **will** flag `canary.local.txt`. That is expected, and Git history stays clean.
- Delete the sandbox afterwards: `Remove-Item -Recurse -Force "$env:TEMP\nhi-day1-sandbox"`

### Results

**My run (Windows 11, canary mode, 10 Dec 2026):**

| Item | Result |
|------|--------|
| Gitleaks version | `v8.30.1` |
| Step 6: current files only | no leaks found (153 ms) |
| Step 7: full history | 2 leaks found in 296 ms |
| Findings | `aws-access-token` at `config.py` line 1; `generic-api-key` at `config.py` line 2 |
| Leak commit | `d7001b2` |
| Step 9: attacker test | ran at about 3:21 PM |
| Canary alert email | arrived at `3:22 PM`, `1` minutes later |

Gitleaks flagged the leaked key in the commit that *added* `config.py`, the file that was later deleted. Older Gitleaks versions report only the access key; newer ones (v8.30.1) also flag the secret key under the `generic-api-key` rule, so expect 1 or 2 findings depending on your version.

Scanning only the current files (Step 6) found nothing. That is the point of the lesson.

A redacted copy of the scan report is in [`evidence/gitleaks-report.json`](evidence/gitleaks-report.json). It contains no secret values.

### Fixing it properly

- **Never hardcode.** See [`examples/secure_app.py`](examples/secure_app.py): credentials come from an IAM role, SSO, or environment variables.
- **Ignore secret files.** [`.gitignore`](.gitignore) blocks `.env`, `*.pem`, `*.key`; [`.env.example`](.env.example) is the safe empty template.
- **Optional guardrail:** `pip install pre-commit && pre-commit install` blocks a secret at commit time using [`.pre-commit-config.yaml`](.pre-commit-config.yaml).
- **CI backup:** [`.github/workflows/gitleaks.yml`](.github/workflows/gitleaks.yml) scans the full history on every push and pull request, so a bypassed local hook is still caught.
- **If a real key leaks:** revoke and rotate it **first**. Cleaning history comes second, because the key may already have been copied.

### Before you share or publish this folder

Run `git status` and make sure `canary.local.txt` is **not** listed. Never zip the folder with that file inside; zip tools ignore `.gitignore`. The safest way to share is `git push`, which skips ignored files.

### Honest limits

- `.gitignore` only protects files Git is **not already tracking**. It does nothing for a file committed earlier.
- `git add -f` overrides `.gitignore`. Pre-commit hooks and CI scanning are the backup.
- Gitleaks finds *known patterns*. It can miss unusual or custom secrets.
- Gitleaks rules change between versions, so results can differ slightly (see Results).
- Static keys are the root problem. Prefer short-lived credentials (roles, OIDC federation).

### Roadmap

- [x] **Day 1:** Detect and prevent secrets in Git
- [x] **Day 2 (Part B):** Least-privilege JSON permission policies (shrink the blast radius) — see [DAY-2.md](DAY-2.md).
- [ ] **Day 3:** Human-in-the-loop gate for AI agents (default-deny tool access)

Maps to the OWASP Top 10 for Non-Human Identities: *NHI2 Secret Leakage*.
