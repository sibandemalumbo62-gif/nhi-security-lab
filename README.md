# Non-Human Identity (NHI) & AI Security Lab

A hands-on cybersecurity engineering lab focused on securing non-human identities (NHIs), machine credentials, service accounts and autonomous AI agents.
**Live Website:** [Explore the NHI & AI Security Lab](https://sibandemalumbo62-gif.github.io/nhi-security-lab/)

**GitHub Repository:** [View the source code and evidence](https://github.com/sibandemalumbo62-gif/nhi-security-lab)

This project explores practical security controls for:

- Secret detection and prevention in Git history.
- Least-privilege access policies.
- NHI ownership and credential lifecycle governance.
- Default-deny authorization and human approval for sensitive AI-agent actions.
- Runtime behavioural monitoring, suspicious activity detection and containment.
- Security audit logging and automated testing.

The lab uses synthetic identities, simulated actions and controlled demonstrations. It is an educational security engineering project, not a production security platform.

**Technology:** Python, Git, Gitleaks, AWS IAM policy examples, PostgreSQL approval workflows, Pytest and GitHub Actions.

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Day 1: Leaked Secrets in Git History](#day-1-leaked-secrets-in-git-history)
3. [Day 2: Least-Privilege Access Policies](#day-2-least-privilege-access-policies)
4. [NHI Lifecycle Audit](#nhi-lifecycle-audit--identity-governance)
5. [Day 3: Human-in-the-Loop Authorization](#day-3-human-in-the-loop-authorization)
6. [Day 4: LDAP Identity Collection and NHI Lifecycle](#day-4-ldap-identity-collection-and-nhi-lifecycle)
7. [Day 5: Rogue Agent and Token Containment](#day-5-rogue-agent-and-token-containment)
8. [Installation](#installation)
9. [Running the Demonstration](#running-the-demonstration)
10. [Automated Testing](#automated-testing)
11. [Security Architecture](#security-architecture)
12. [Security Limitations](#security-limitations)
13. [Development Roadmap](#development-roadmap)

---

## Project Overview

Non-human identities include machine accounts, service accounts, API keys, application identities, automated workloads and AI agents.

These identities often have access to sensitive systems and resources. Poorly managed credentials or excessive permissions can create security risks.

This lab explores how to reduce those risks through several defensive security engineering techniques.

The project is organised into practical modules covering the lifecycle of non-human identities:

| Security area | Demonstration |
|---|---|
| Secret management | Detecting leaked credentials in Git history |
| Access management | Applying least-privilege permission policies |
| Identity governance | Auditing NHI ownership and credential lifecycle |
| AI agent security | Controlling access to tools and sensitive actions |
| Runtime containment | Detecting suspicious behaviour and blocking subsequent actions |
| Security monitoring | Recording authorization and containment events |

## Day 1: Leaked Secrets in Git History

**Lesson:** Deleting a secret file does not delete the secret from Git history.

Credentials can remain accessible in previous commits even after the original file has been removed.

### What the lab demonstrates

| Step | Activity | Security lesson |
|---|---|---|
| 1–2 | Create a temporary sandbox repository | Establish a clean starting point |
| 3 | Commit a configuration file containing a fake AWS key | Demonstrate hardcoded credentials |
| 4 | Delete the configuration file | Deleting a file does not erase Git history |
| 5 | Recover the file from an earlier commit | Previously committed secrets remain accessible |
| 6 | Scan current files using Gitleaks with `--no-git` | Current-file scanning can miss historical leaks |
| 7 | Scan full Git history | Detect secrets in previous commits |
| 8 | Configure `.gitignore` | Prevent accidental tracking of secret files |
| 9 | Optional Canarytoken demonstration | Understand how credential-use alerts work |

### Prerequisites

- [Git](https://git-scm.com/)
- [Gitleaks](https://github.com/gitleaks/gitleaks)

Windows installation:

```powershell
winget install Git.Git
winget install Gitleaks.Gitleaks
```

### Running the lab

**Windows 11:**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\day1_lab.ps1
```

**macOS / Linux:**

```bash
bash scripts/day1_lab.sh
```

The scripts use fake credentials by default and create a temporary sandbox repository.

### Optional Canarytoken demonstration

A Canarytoken AWS key is a harmless monitoring token designed to alert its owner when someone uses it.

It has no AWS permissions.

To use it:

1. Visit [Canarytokens](https://canarytokens.org).
2. Select the AWS keys token.
3. Provide an email address.
4. Copy the generated access key and secret key.
5. Run the Windows script and select Canarytoken mode.
6. Follow the script's instructions for the optional detection demonstration.

Never use real AWS credentials in this exercise.

The demonstration uses a throwaway sandbox repository and should not be pushed to GitHub.

### Day 1 results

**My recorded run: Windows 11, Canarytoken mode, 10 December 2026.**

| Item | Result |
|---|---|
| Gitleaks version | v8.30.1 |
| Current-files scan | No leaks found |
| Full Git-history scan | 2 findings |
| First finding | `aws-access-token` in `config.py` |
| Second finding | `generic-api-key` in `config.py` |
| Canary alert | Received approximately one minute after the test |

The historical scan detected credentials in the commit that originally introduced the configuration file, even though the file had subsequently been deleted.

A redacted scan report is available at `evidence/gitleaks-report.json`.

### Prevention and remediation

- Never hardcode credentials.
- Use IAM roles, SSO, environment variables or short-lived credentials.
- Add sensitive files to `.gitignore`.
- Use pre-commit hooks to detect secrets before committing.
- Use CI scanning as an additional safeguard.
- Revoke and rotate any real credential that has been exposed.

**Important:** `.gitignore` does not remove files that Git is already tracking.

---

## Day 2: Least-Privilege Access Policies

This module demonstrates how to reduce the permissions granted to machine identities.

The objective is to ensure that an identity receives only the permissions necessary to perform its intended task.

### Security principles

- Avoid wildcard permissions.
- Restrict access to specific resources.
- Limit access to required actions.
- Prevent unnecessary write and delete permissions.
- Apply resource-level restrictions.

### Demonstration files

| File | Purpose |
|---|---|
| `least-privilege-agent-policy.json` | Example restricted policy |
| `iam-policy.tf` | Terraform policy example |
| `policies/` | Policy demonstration files |
| `DAY-2.md` | Day 2 documentation |

The lab also includes an intentionally over-permissive policy for comparison.

Automated tests check that the restricted policy does not introduce unnecessary permissions.

---

## NHI Lifecycle Audit - Identity Governance

This module extends the lab beyond detecting leaked secrets.

It demonstrates how organizations can audit non-human identities, identify ownership and credential-lifecycle weaknesses, and enforce security policies through automated checks.

### What it does

The lifecycle auditor examines a JSON inventory of machine identities, including service accounts, API credentials and AI-agent identities.

It checks for:

- **Orphaned identities:** NHIs without an assigned human owner.
- **Inactive owners:** identities assigned to former or unrecognised employees.
- **Non-expiring credentials:** credentials without an expiry date.
- **Expired credentials:** credentials that have passed their expiry date.
- **Excessive credential lifetime:** credentials expiring beyond the configured policy limit.
- **Stale credentials:** credentials that have not been rotated within the permitted period.

### Policy configuration

| Policy | Value |
|---|---:|
| Maximum credential age | 90 days |
| Maximum expiry period | 90 days |
| Credential rotation threshold | 90 days |
| Audit timezone | UTC |

### Architecture and files

| File | Purpose |
|---|---|
| `inventory/nhi_registry.json` | Clean demonstration inventory |
| `inventory/nhi_registry_demo.json` | Intentionally vulnerable inventory |
| `scripts/audit_nhi_lifecycle.py` | Lifecycle auditing engine |
| `tests/test_nhi_lifecycle.py` | Automated tests |
| `reports/day1_nhi_audit_report.json` | Clean audit report |
| `reports/day1_nhi_findings_demo.json` | Vulnerable audit report |
| `.github/workflows/nhi-lifecycle.yml` | Automated CI security gate |

### Running the audit

Run the clean inventory:

```powershell
python .\scripts\audit_nhi_lifecycle.py --as-of 2026-12-21 --fail-on-findings
```

Expected result: zero findings.

Run the intentionally vulnerable inventory:

```powershell
python .\scripts\audit_nhi_lifecycle.py --registry .\inventory\nhi_registry_demo.json --output .\reports\day1_nhi_findings_demo.json --as-of 2026-12-21 --fail-on-findings
```

Expected result: nine security findings.

### Demonstration results

| Finding | Severity | Count |
|---|---|---:|
| Expired credential | Critical | 1 |
| Orphaned identity | Critical | 1 |
| Stale credential | High | 4 |
| Non-expiring credential | High | 2 |
| Inactive or unknown owner | High | 1 |
| **Total** | | **9** |

The clean demonstration inventory produces zero findings.

### Continuous integration

The lifecycle workflow:

1. Checks out the repository.
2. Sets up Python.
3. Installs Pytest.
4. Runs automated tests.
5. Audits the clean NHI inventory.
6. Fails the workflow if security findings exist.
7. Uploads the audit report as a workflow artifact.

### Important limitations

- The inventory contains synthetic demonstration data.
- The auditor examines only identities included in the supplied JSON registry.
- It does not discover live cloud identities.
- It does not revoke credentials.
- Policy thresholds are demonstration settings and should be adapted to organisational requirements.

---

## Day 3: Human-in-the-Loop Authorization

This module explores how AI agents can be restricted from performing sensitive actions without appropriate authorization.

The policy engine uses a default-deny approach.

An action must satisfy the configured security policy before execution.

### Security controls

- Explicitly permitted actions can proceed.
- Unknown tools and identities are denied.
- High-risk actions require human approval.
- Sensitive actions cannot execute without valid approval.
- Approval tokens are bound to the correct request.
- Rejected or invalid approvals cannot authorize execution.
- Approval tokens cannot be reused for different requests.
- Authorization and execution decisions are recorded in audit logs.

The PostgreSQL-backed approval store persists decisions, stores SHA-256 hashes of approval tokens, enforces token expiry, and atomically consumes valid approvals once. Approval tokens are bound to the agent, tool, action, and resource in the request. The database initializer creates the table if absent; it does not perform schema migrations.

### Implementation

| File | Purpose |
|---|---|
| `day3/policy_engine.py` | Authorization and policy evaluation |
| `day3/approval_store.py` | Approval storage |
| `day3/audit.py` | Audit logging |
| `tests/test_tool_guardrails.py` | Tool authorization tests |
| `tests/test_policy_audit_integration.py` | Policy and audit integration tests |
| `tests/test_postgres_approval.py` | PostgreSQL approval lifecycle tests |

The module demonstrates how human oversight can be incorporated into AI-agent tool authorization.

---

## Day 4: LDAP Identity Collection and NHI Lifecycle

This module demonstrates how non-human identities can be collected from an LDAP directory and assessed for ownership and credential lifecycle risks.

### What it demonstrates

- Collecting service-account attributes from a local OpenLDAP directory.
- Resolving human owners through LDAP manager references.
- Exporting identity metadata into JSON.
- Identifying expired credentials and overdue credential rotation.
- Recording findings in an audit report.

### Implementation

| File | Purpose |
|---|---|
| `scripts/collect_ldap_nhi.py` | Read-only LDAP identity collector |
| `scripts/audit_ldap_nhi.py` | NHI ownership and lifecycle auditor |
| `day4/ldap-schema/` | Custom LDAP lifecycle attribute definitions |
| `inventory/ldap_nhi_export.json` | Local generated LDAP export |
| `reports/ldap_nhi_audit_report.json` | Local generated audit report |

### Requirements and limitations

LDAP collection requires Docker Desktop, a running Docker engine, and a separately configured OpenLDAP container named `identity-openldap` with the expected directory structure and schema.

The repository does not currently include a Docker Compose environment for automatically deploying this LDAP setup.

The collector has not been verified against a fresh independent installation. Generated LDAP exports and audit reports are kept locally and are not included as public evidence.

The auditor can also be examined separately using the supplied synthetic NHI inventory demonstrations.

## Day 5: Rogue Agent and Token Containment

This module explores runtime behavioural monitoring and containment for non-human identities and AI agents.

The containment gateway evaluates agent actions against explicit policies and behavioural conditions.

Its objective is to identify suspicious activity and prevent further actions when a configured security threshold is reached.

### Security controls

**1. Explicit policy enforcement**

Only actions permitted by the configured policy are allowed.

**2. Behavioural monitoring**

The gateway evaluates action history and monitors suspicious activity patterns.

**3. Velocity detection**

Excessive action activity can trigger containment.

**4. Internal-to-external scope-change detection**

A rapid transition from internal resource access to an external destination can be flagged.

**5. Circuit breaker**

When suspicious behaviour triggers the containment mechanism, subsequent actions are blocked while the breaker remains open.

**6. Human review**

A containment event creates a pending review request.

**7. Audit logging**

The gateway records security decisions and containment events.

### Implementation

| File | Purpose |
|---|---|
| `day5/gateway.py` | Runtime containment gateway |
| `day5/models.py` | Action request, decision and configuration models |
| `day5/policy.py` | Policy definitions |
| `examples/run_simulation.py` | Harmless containment demonstration |
| `tests/test_gateway.py` | Gateway behaviour tests |
| `tests/test_audit_log.py` | Audit logging tests |

### Running the demonstration

After installing the project, run:

```powershell
agentguard demo
```

### Demonstration results

The simulation produces the following sequence:

| Action | Decision | Explanation |
|---|---|---|
| Read internal configuration | ALLOWED | Explicit policy and behavioural checks passed |
| Send to external sink | FLAGGED | Rapid internal-to-external scope change |
| Read internal reports | BLOCKED | Circuit breaker is open |
| Further request | BLOCKED | Containment remains active |

The suspicious external action triggers the containment mechanism and creates a pending human review request.

The demonstration records six audit events.

Audit output:

```text
reports/day5-demo-audit.jsonl
```

**Safety:** No real files, credentials or network services are accessed by this simulation.

### Important limitations

- The simulation uses synthetic identities and actions.
- It does not intercept a live commercial AI agent.
- It does not provide production-ready cloud enforcement.
- The human-review process is demonstrated through approval mechanisms, not a complete enterprise review interface.
- Runtime containment requires further integration and security validation before production use.

---

## Installation

### Requirements

- Python 3.10 or later.
- Git.
- pip.

### Clone the repository

```powershell
git clone https://github.com/sibandemalumbo62-gif/nhi-security-lab.git
cd nhi-security-lab
```

### Create a virtual environment

```powershell
python -m venv .venv
```

Activate it:

```powershell
.venv\Scripts\Activate.ps1
```

### Install the project

Upgrade pip:

```powershell
python -m pip install --upgrade pip
```

Install the project and development dependencies:

```powershell
python -m pip install -e ".[dev]"
```

This installs the local project in editable mode, including its development dependencies.

---

## Running the Demonstration

Display available commands:

```powershell
agentguard --help
```

Run the Day 5 containment simulation:

```powershell
agentguard demo
```

The simulation demonstrates authorization decisions, behavioural detection, containment and audit event recording.

---

## Automated Testing

The project uses Pytest to validate its security controls and application behaviour.

Run the complete test suite:

```powershell
python -m pytest -v
```


### Latest local verification

**Environment:** Windows, Python 3.14.6, Pytest 9.2.0, fresh virtual environment.

| Metric | Result |
|---|---:|
| Tests collected | 78 |
| Tests passed | 78 |
| Tests failed | 0 |

**Result: 78 passed, 0 failed.**

The test suite was run in a fresh virtual environment after installing the project and its development dependencies.





### Areas covered by automated tests

- Audit event creation and file persistence.
- Explicitly permitted actions.
- Default-deny policy enforcement.
- Behavioural velocity detection.
- Internal-to-external scope-change detection.
- Circuit-breaker activation and reset.
- Human review request creation.
- NHI ownership validation.
- Credential expiry and rotation.
- Least-privilege policy restrictions.
- Approval-token validation and reuse prevention.
- PostgreSQL approval lifecycle behaviour.
- AI-agent tool authorization and execution guardrails.

These are local automated test results, not an independent penetration test or production security certification.

---

## Security Architecture

The project contains several connected but distinct security modules.

| Layer | Responsibility |
|---|---|
| Secret detection | Identify exposed credentials in Git history |
| Identity governance | Examine NHI ownership and credential lifecycle |
| Least privilege | Restrict machine identity permissions |
| Authorization | Evaluate agent actions against security policies |
| Human approval | Require authorization for sensitive actions |
| Runtime containment | Detect suspicious behaviour and block subsequent requests |
| Audit logging | Record security decisions and events |
| Automated testing | Validate expected security behaviour |

The modules demonstrate different parts of a broader NHI security strategy.

They are not presented as a fully integrated enterprise security platform.

---

## Security Limitations

This project is a defensive cybersecurity engineering lab.

The following limitations apply:

- Demonstration identities and inventories are synthetic.
- The project does not automatically discover every identity in a live enterprise environment.
- It does not currently provide complete integration with AWS, Azure, Google Cloud, Kubernetes or commercial identity providers.
- It does not automatically revoke real credentials.
- The AI-agent containment gateway is demonstrated using simulated actions.
- Example IAM policies require environment-specific review before deployment.
- Passing automated tests does not establish production readiness.
- Security controls require additional integration, operational testing and independent validation before enterprise deployment.

The project is intended to demonstrate practical understanding of non-human identity security, identity governance, least privilege, authorization, AI-agent security and auditability.

---

## Development Roadmap

- [x] **Day 1:** Detect and prevent secrets in Git history.
- [x] **Day 2:** Least-privilege JSON permission policies.
- [x] **NHI Lifecycle Audit:** Ownership and credential lifecycle governance.
- [x] **Day 3:** Human-in-the-loop authorization for AI agents.
- [x] **Day 4:** LDAP identity collection and NHI lifecycle governance.
- [x] **Day 5:** Rogue-agent behavioural detection and containment.
- [ ] Further integration testing and security validation.
- [ ] Expand runtime integrations and practical deployment scenarios.
- [ ] Improve documentation and reproducibility.

---

## References

- [OWASP Non-Human Identities Top 10](https://owasp.org/www-project-non-human-identities-top-10/)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [AWS IAM Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [Python Packaging User Guide](https://packaging.python.org/)
- [Pytest Documentation](https://docs.pytest.org/)

---

## Author

Developed as an independent, hands-on cybersecurity engineering project focused on non-human identity security, identity governance, least-privilege access and AI-agent authorization.

**GitHub repository:**
https://github.com/sibandemalumbo62-gif/nhi-security-lab
