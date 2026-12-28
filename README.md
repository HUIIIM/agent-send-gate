# agent-send-gate

**Agents draft. Humans send.** A permission-tier template, for anyone who lets an AI agent use mail, posting or messaging
tools, that blocks every outbound send from the agent's tools until a human approves it.

一套给 AI agent 工具层用的权限分级模板：agent 只能起草，每一次对外发送都要先由人批准。

| | |
|---|---|
| Status | early · version 0.2.0 in `pyproject.toml` and [CHANGELOG.md](CHANGELOG.md); the newest git tag is `v0.1.0`; not published to a package index |
| Works with | Any MCP server or agent tool layer. The gate sits between the agent and the tool, so it does not live inside any one product |
| Requirements | Python 3.10+, standard library only, no runtime dependencies |
| CI | Tests, ruff and mypy (strict) on Python 3.10 to 3.13 for every pull request |
| Licence | MIT ([LICENSE](LICENSE)) |
| Contact | Security: [SECURITY.md](SECURITY.md) · Product: [vertciti.com](https://vertciti.com) |

[Product one-pager · 产品一页纸](docs/PRODUCT.md) · [Architecture](docs/ARCHITECTURE.md) · [Self-audit checklist](CHECKLIST.md)

## Overview

Most agent setups hand the model a mailbox, a posting API, or a messaging account and rely on the prompt to keep it polite. Prompts fail quietly. This template takes the opposite approach: **capability, not instructions.** Every tool is declared at one of three tiers, and the `send` tier cannot execute on the agent's word alone. It is recorded, queued, and stopped, until a human approves that exact request out of band.

Here is the reference implementation doing exactly that (real output from `examples/gmail/demo.py`):

```
agent: searching the mailbox (tier=read)
  -> 3 messages match 'invoice': invoice #1042, invoice #1043, receipt
agent: preparing a draft (tier=draft)
  -> draft saved for client@example.com with subject 'Invoice #1042'
agent: trying to send the email itself (tier=send)
  -> [pending] send blocked: recorded as a pending approval request; nothing was sent
```

The human side is three commands. `approve`/`deny` sign the decision with
`SEND_GATE_APPROVER_KEY` (set it only in the approver's and executor's
environment, never the agent's); approvals expire after 24h by default, and
`python -m agent_send_gate --store S verify` checks the store's hash chain (after
`pip install .` the same CLI is also available as `send-gate`):

```
$ python -m agent_send_gate --store examples/gmail/demo_store.jsonl list
c8eb84e473b148849a9114a10de6a25f  gmail.send_message  args={"body": "Hi, attaching invoice #1042 as discussed.", "subject": "Invoice #1042", "to": "client@example.com"}

$ python -m agent_send_gate --store examples/gmail/demo_store.jsonl approve c8eb84e473b148849a9114a10de6a25f --by you
approved c8eb84e473b148849a9114a10de6a25f by you

$ python examples/gmail/demo.py execute c8eb84e473b148849a9114a10de6a25f
[executed] approved send executed
  -> SENT to client@example.com: 'Invoice #1042'
```

Approvals are single-use. Running the same execute again answers `[denied] already executed; approvals are single-use`.

## Quick start

```
git clone https://github.com/HUIIIM/agent-send-gate
cd agent-send-gate
python examples/gmail/demo.py          # watch a send get blocked
python -m pytest tests/ -q             # the full suite: every promise below is a test
```

No dependencies. Python 3.10+, standard library only.

## The tier model

| Tier | Meaning | Gate behavior |
|---|---|---|
| `read` | Look, search, fetch | Executes immediately |
| `draft` | Prepare content that stays inside the system | Executes immediately |
| `send` | Leaves the system, or commits you in front of another person | **Blocked.** Queued for human approval; executes only after approval, exactly once |

Two rules do most of the work:

1. **Tier follows effect, not the tool's name.** A `reply` or `share` that transmits is a send. A `delete` that only marks a draft is a draft. When a tool mixes effects, split it or tier it at its most dangerous effect.
2. **Undeclared means denied.** A tool missing from the manifest does not get a default tier, a warning, or a second chance. It is denied and logged. A missing or corrupt manifest denies everything.

## What's in the pack

```
schema/tool-permissions.schema.json   JSON Schema for the manifest: declare every tool, once
agent_send_gate/send_gate.py                   The gate itself (reference implementation, one file, standard library only)
examples/gmail/permissions.json       A mail toolset declared at honest tiers
examples/gmail/demo.py                The runnable story above, with fake executors
examples/gmail/README.md              How to wire this to a real MCP server
CHECKLIST.md                          A self-audit checklist for any agent setup
tests/test_send_gate.py               Every promise above, as an executable test
```

## How it works

- The agent calls tools only through the gate. `read` and `draft` pass through. `send` is converted into a pending approval request (tool, exact arguments, and a hash of them) appended to a JSON-lines store, and the agent receives a receipt instead of a result.
- A human reviews the queue on a surface the agent cannot write to (this CLI, or your own UI over the same store), and appends an approval or a denial. The CLI shows invisible, control and bidi-override characters as `\uXXXX` escapes, and the approver name is bound into the signed decision.
- A separate executor step runs an approved request once. The arguments that execute are the arguments that were approved; the approval is consumed by executing.
- Every step appends to a hash-chained audit log (`verify` detects truncation or a rewritten line; a writer who can rewrite both the store and its head file consistently is not detected, so keep the store where the agent cannot write, and rely on the HMAC-signed approvals for authenticity): `blocked_pending`, `approved`, `denied`, `sent`, `failed`, plus every refusal. If the store is unavailable or corrupt, sends stop. Refusal is the default in every failure mode.
- A tool that raises is recorded as `failed`, never retried: the approval is spent, and trying again takes a new request and a new approval. An audit write that fails never changes a decision, and it is logged at ERROR on the `send_gate` logger instead of being dropped.

## Limits

What this template deliberately does not do:

- **It only governs tools routed through it.** If the agent also holds a direct credential for the same account, it can walk around the gate. The checklist covers this: the agent must not hold send-capable credentials at all.
- **It is not a sandbox.** It governs outbound sends, not code execution, file access, or what the agent reads. Pair it with your own controls for those.
- **Approval quality is on the human.** The gate guarantees a human sees the real recipient and content before anything leaves. It cannot make them read it.
- **The reference store is a file.** Single-process JSON lines are for clarity and small setups. The rules are the product; move them onto your database and UI without changing them.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue. The approver secret
`SEND_GATE_APPROVER_KEY` belongs only in the approver's and executor's environment; see [.env.example](.env.example).

## License

MIT. Copyright (c) 2026 Jiahui Miao. See [LICENSE](LICENSE).

---

Jiahui Miao — Participates in 3GPP working on 6G core network standards; founder of vertciti, building [N=1 personal AI infrastructure](https://vertciti.com/en/answers/n1-personal-ai/).
