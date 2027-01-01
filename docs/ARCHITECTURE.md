# Architecture · 架构

One file, [`agent_send_gate/send_gate.py`](../agent_send_gate/send_gate.py), standard library only. This page describes what
that file does today.

一个文件、只用标准库。本页只描述现有代码的行为。

```
agent ──call(tool, args)──▶ SendGate ──read / draft──▶ executor (runs at once)
                               │
                               └─send──▶ ApprovalStore: pending request + args hash ──▶ receipt to the agent
                                              ▲                      │
human ── list / approve / deny (CLI) ─────────┘                      ▼
                                              execute_approved(id) ──▶ executor (runs once)
```

| Part | Role |
|---|---|
| Manifest (`validate_manifest`, [schema](../schema/tool-permissions.schema.json)) | Declares one tier per tool. A missing or corrupt manifest denies everything; an undeclared tool is denied and logged |
| `SendGate.call` | Runs `read` and `draft` tools. Turns a `send` into a pending request and returns a receipt |
| `ApprovalStore` | Append-only JSON-lines file with a hash chain and a separate head file. `verify` reports truncation or a rewritten line |
| `approve` / `deny` | Appends a decision signed with HMAC, using `SEND_GATE_APPROVER_KEY`. The signature covers the approver name and the operating-system user |
| `execute_approved` | Runs the approved arguments once. A tool that raises is recorded as `failed` and is not retried |
| CLI (`send-gate`, `python -m agent_send_gate`) | The human surface: list, approve, deny, verify |

## Trust boundaries · 信任边界

- The agent must not hold a credential that can send directly, the approver key, or write access to the store.
- A writer who can rewrite both the store and its head file consistently is not detected by the hash chain. Authenticity
  rests on the signed decisions.
- The reference store is a single-process file. A larger setup keeps the rules and replaces the store.

See also: README [Limits](../README.md#limits) and [CHECKLIST.md](../CHECKLIST.md).
