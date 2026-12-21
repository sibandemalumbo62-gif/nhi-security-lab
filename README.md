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


## Day 4: Non-Human Identity Inventory, Ownership and Credential Lifecycle Audit

### Objective

Extend the security lab to inventory non-human identities (NHIs), identify their human owners and assess simulated credential lifecycle information using a local OpenLDAP directory.

Two service accounts were used:

- `svc-ai-agent` — represents an AI agent.
- `svc-buildbot` — represents an automated build pipeline.

Both identities have a configured human owner reference.

### Data source and environment

The lab uses a locally running OpenLDAP Docker container with the base DN:

`dc=corp,dc=test`

The employee directory contains demo records. These are not verified production employee identities. The two service accounts were added specifically for this lab.

The LDAP collector uses a local LDAP socket and SASL EXTERNAL authentication. It performs read-only searches and does not require the LDAP administrator password.

### Custom credential lifecycle schema

A custom OpenLDAP schema was introduced to store simulated NHI credential lifecycle metadata.

Four custom attributes were defined:

| Attribute | Purpose |
|---|---|
| `nhiCredentialExpiresAt` | Records the simulated credential expiry date. |
| `nhiLastRotatedAt` | Records the simulated last rotation date. |
| `nhiRotationIntervalDays` | Defines the expected rotation interval in days. |
| `nhiCredentialStatus` | Records the credential status. |

The auxiliary object class `nhiCredentialLifecycle` allows these attributes to be associated with existing service-account entries.

Schema source: `day4/ldap-schema/nhi-lifecycle.ldif`

Lifecycle metadata changes: `day4/ldap-schema/nhi-lifecycle-metadata.ldif`

The OIDs use a private lab/demo enterprise-number namespace and are not presented as an officially assigned production namespace.

### Audit workflow

1. `scripts/collect_ldap_nhi.py` reads service-account entries from OpenLDAP.
2. The collector checks whether each configured owner DN resolves to an employee entry.
3. The collector retrieves the four credential lifecycle attributes.
4. The collector exports the results to `inventory/ldap_nhi_export.json`.
5. `scripts/audit_ldap_nhi.py` checks identity IDs, identity types and owner references.
6. The auditor validates lifecycle metadata and evaluates expiry and rotation deadlines.
7. The audit writes its report to `reports/ldap_nhi_audit_report.json`.

### Audit results

The local LDAP collector and auditor produced these results:

| Check | Result |
|---|---:|
| Identities collected | 2 |
| Owner references resolved | 2 |
| Lifecycle records assessed | 2 |
| Lifecycle records not assessed | 0 |
| Total lifecycle findings | 2 |

The two simulated service accounts produced different results:

| Identity | Result |
|---|---|
| `svc-ai-agent` | No expiry or rotation finding. |
| `svc-buildbot` | Credential expiry detected. |
| `svc-buildbot` | Credential rotation overdue detected. |

The findings were:

- `credential_expired` — CRITICAL
- `credential_rotation_overdue` — HIGH

The Build Bot record was deliberately configured with an expired date and an overdue rotation date to demonstrate detection.

These findings describe simulated metadata, not confirmed exposure of real credentials.

### Automated tests

Eleven dedicated tests are included in `tests/test_ldap_nhi_audit.py`.

The tests cover:

- Valid identity and resolved owner.
- Missing and unresolved owners.
- Duplicate identity IDs.
- Invalid identity records.
- Invalid identity-list input.
- Healthy credential lifecycle metadata.
- Expired credentials.
- Overdue credential rotation.
- Missing lifecycle metadata.
- Invalid rotation intervals.

Test results:

- 11 LDAP audit tests passed.
- 63 tests passed across the complete project.
- 0 tests failed.

The full test suite also covers the existing policy controls, tool guardrails, approval workflows, audit logging and NHI lifecycle checks.

### Security scope and limitations

- The LDAP collector performs read-only directory searches.
- Owner resolution confirms that an owner DN resolves; it does not prove that the owner's account is active or unlocked.
- No real service-account passwords, API keys or cloud credentials were created or collected.
- Expiry and rotation checks evaluate recorded metadata, not actual credential validity.
- No real credential rotation, revocation or live permission changes are performed.
- The service-account lifecycle dates are simulated demonstration data.
- Employee directory records are demo data, not production company records.
- The audit does not connect to a real secrets manager or cloud identity provider.

The LDAP identity audit complements the separate JSON-based NHI lifecycle auditor. They assess different data sources and should not be confused.

## Day 5: Rogue AI Agent Detection and Containment

### Objective

Extend the NHI and AI security lab with a simulated containment gateway that evaluates agent actions before they are allowed to proceed.

The gateway combines explicit identity-based policy checks with behavioural monitoring. Its purpose is to demonstrate how suspicious agent activity can be detected, flagged for human review and temporarily blocked.

### What was implemented

The Day 5 implementation is located in `day5/`.

It includes:

- `models.py` — defines action requests, security decisions and gateway configuration.
- `policy.py` — defines an explicit allow-list of permitted identities, actions and resources.
- `gateway.py` — evaluates requests, tracks recent activity, detects suspicious behaviour and manages the circuit breaker.

The gateway uses two main security controls:

**1. Explicit policy enforcement**

An identity can only perform actions that are explicitly permitted by the configured policy. Unlisted identity, action or resource combinations are denied by default.

**2. Behaviour-based detection**

The gateway monitors action history using two rules: (1) an action-velocity threshold of four actions within a configured 10-second window, and (2) a sensitive internal action followed by a request involving an external or public scope.

When suspicious behaviour is detected, the gateway can flag the request for human review and open a circuit breaker.

### Rogue agent simulation

The demonstration is located in `examples/run_simulation.py`.

It simulates the following sequence:

1. An agent reads an internal configuration resource. The request is allowed.
2. The same agent attempts to send information to an external destination. The behaviour detector flags the request because of the rapid internal-to-external scope change.
3. The circuit breaker opens and a human-review record is created.
4. Further requests are blocked while the circuit breaker remains open.

The simulation records audit events in:

`reports/day5-demo-audit.jsonl`

This is local demonstration output and is excluded from Git using `.gitignore`.

### Automated tests

Eleven dedicated tests are included in `tests/test_gateway.py`.

They cover:

- Explicitly permitted actions.
- Default-deny behaviour for unlisted actions.
- Action velocity detection.
- Internal-to-external scope-change detection.
- Circuit-breaker activation.
- Human-review record creation.
- Audit event generation.
- Circuit-breaker cooldown and reset.
- Isolation of activity histories between identities.
- Unknown identity handling.
- Activity history window behaviour.

Test results:

- 11 Day 5 gateway tests passed.
- 74 tests passed across the complete project.
- 0 tests failed.

### Security scope and limitations

- This is a local simulation, not a production AI security gateway.
- The gateway does not connect to a real AI model or intercept real cloud API requests.
- The demonstration uses synthetic identities and resources.
- No real credentials or access tokens are issued, revoked or rotated.
- The circuit breaker only blocks requests that pass through this gateway.
- The human-review process creates a pending review record; it does not provide a real approval interface.
- Activity history is stored in memory and is lost when the process exits.
- Behavioural detection uses defined rules and thresholds; it does not detect every form of prompt injection, compromised identity or malicious agent behaviour.

Day 5 demonstrates how policy enforcement, behavioural monitoring, audit logging and temporary containment can work together to reduce the risk of rogue agent activity.
