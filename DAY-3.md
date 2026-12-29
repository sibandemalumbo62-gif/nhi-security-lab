

\# Day 3 — AI Agent Tool Guardrails and Human-in-the-Loop Security



\## 1. Project Overview



Day 3 introduces a security layer that controls which tools an AI agent can use and which actions it can perform.



The system uses a default-deny approach. This means an action is blocked unless the policy explicitly allows it or the required human approval is provided.



The project also records security decisions in an audit log.



This is a local security simulation. It does not connect to real cloud accounts or execute real external actions.



\## 2. Objectives



The main objectives are to:



\- Apply default-deny access control to AI agent tools.

\- Allow approved low-risk actions automatically.

\- Require human approval for sensitive actions.

\- Block unknown agents, tools, and unauthorised actions.

\- Prevent approval tokens from being reused.

\- Bind approvals to the exact action that was reviewed.

\- Record security decisions and execution outcomes.



\## 3. Project Architecture



The Day 3 implementation contains three main parts.



\### Policy Engine



File: `day3/policy\_engine.py`



The policy engine evaluates requests before an action can execute.



It supports three decisions:



\- ALLOW: The action is permitted.

\- REQUIRE\_APPROVAL: A human must approve the action.

\- DENY: The action is blocked.



Unknown agents, unknown tools, and unauthorised actions are denied by default.



\### Audit Logger



File: `day3/audit.py`



The audit logger records security events in JSON Lines format.



Each event can include:



\- Timestamp

\- Agent ID

\- Tool name

\- Requested action

\- Resource

\- Security decision

\- Actor ID

\- Execution outcome



The logger appends new events to the log instead of replacing previous events.



\### Automated Tests



The following test files check the implementation:



\- `tests/test\_tool\_guardrails.py`

\- `tests/test\_audit\_log.py`

\- `tests/test\_policy\_audit\_integration.py`



\## 4. Default-Deny Security Model



The system does not automatically trust an AI agent.



A request must match the configured policy before it can proceed.



Examples:



| Request | Expected decision |

|---|---|

| Approved low-risk action | ALLOW |

| Reading an approved internal report | ALLOW |

| Deleting a file | REQUIRE\_APPROVAL |

| Sending an external email | REQUIRE\_APPROVAL |

| Modifying permissions | REQUIRE\_APPROVAL |

| Unknown tool | DENY |

| Unknown agent | DENY |

| Unapproved action | DENY |



This reduces the risk of an AI agent performing actions outside its assigned permissions.



\## 5. Human-in-the-Loop Approval



Sensitive actions require human approval before execution.



The approval process works as follows:



1\. An agent submits a tool request.

2\. The policy engine evaluates the request.

3\. If approval is required, execution is blocked until approval is provided.

4\. An approval token is created for the specific request.

5\. The system checks the token before allowing execution.

6\. The token can only be used once.



The approval token is linked to the exact agent, tool, action, and resource.



This helps prevent an approval for one action from being reused to authorise a different action.



\## 6. Audit Logging



Security decisions and execution outcomes are recorded automatically.



The audit log helps a reviewer understand:



\- Which agent made a request.

\- Which tool the agent wanted to use.

\- What action was requested.

\- Whether the request was allowed, denied, or required approval.

\- Whether execution succeeded or was blocked.



The log is useful for reviewing suspicious activity and investigating security events.



The current logger supports append-only JSON Lines records and thread-safe writes within a single process.



It is not a tamper-proof or independently protected audit system.



## 7. Security Tests

The Day 3 test suite contains 33 automated tests.

| Test file | Tests |
|---|---:|
| `test_tool_guardrails.py` | 16 |
| `test_audit_log.py` | 3 |
| `test_policy_audit_integration.py` | 10 |
| `test_postgres_approval.py` | 4 |
| **Total** | **33** |

All 33 Day 3 tests are included in the full project test suite.

The PostgreSQL tests cover:

- Recording an approval decision.
- Consuming a valid approval.
- Preventing rejected approvals from authorizing execution.
- Rejecting approvals for a different request.
- Preventing expired approvals from authorizing execution.

The PostgreSQL-backed approval store persists approval records in a database. It stores SHA-256 token hashes rather than raw approval tokens, applies an expiry time, and atomically changes a valid approval from `approved` to `consumed`.

## 8. Threats Addressed



The implementation demonstrates controls against several risks:



\- Unauthorised tool execution.

\- Excessive permissions assigned to AI agents.

\- Sensitive actions performed without human review.

\- Reuse of approval tokens.

\- Attempts to use approval for a different request.

\- Missing audit records for important security decisions.



These controls can help reduce the impact of unsafe or manipulated AI agent behaviour.



They do not, by themselves, prevent prompt injection or guarantee that an AI agent is safe.



\## 9. Limitations and Future Improvements



This is a local prototype, not a production-ready security gateway.



Current limitations include:

- Human approver identities are not authenticated by an external identity provider. The application currently receives the approver ID as an input.
- The database table initializer uses `CREATE TABLE IF NOT EXISTS`; it is not a database schema migration system.
- The audit log does not provide tamper-proof storage.
- The logger does not provide multi-process coordination.
- The system uses simulated tool execution rather than real external integrations.
- Policy changes are not linked to a versioned approval record.

Possible future improvements include:



- Integration with an identity provider.

- Cryptographic integrity protection for audit records.

- Centralised security monitoring.

- Policy versioning.

- Additional tests for concurrency and failure conditions.

- Integration with a controlled AI agent environment.



## 10. Safety Boundary



All Day 3 testing is performed locally.



No real files are deleted, no external emails are sent, no cloud permissions are modified, and no real AWS operations are performed by this simulation.



\## 11. Conclusion



Day 3 extends the NHI AI Security Lab by introducing a policy enforcement layer, human approval controls, and automated audit logging.



The implementation demonstrates how AI agent actions can be checked before execution, how sensitive operations can be held for human review, and how security decisions can be recorded.



All 33 Day 3 automated tests passed as part of the full project test suite.
