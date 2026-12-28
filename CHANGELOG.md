# Changelog

## 0.2.0 (unreleased)

First tagged release. Every change below landed through a reviewed pull request; see issue #7 for the independent scorecard.

### Breaking changes

- **The import package is now `agent_send_gate`** (#16). `from gate import ...` and `python -m gate` no longer work; use `from agent_send_gate import ...` and `python -m agent_send_gate` (or the `send-gate` command). The old top-level name collided with an unrelated PyPI project called `gate`. There is deliberately no `gate` compatibility shim, because a shim would keep installing the colliding name. The distribution name (`agent-send-gate`), the CLI, the logger name and the store format are unchanged.
- **Approvals signed before #15 must be re-approved.** The decision signature now also covers the approver name (`by`) and the operating-system user (`os_user`), so an approval recorded by an older version no longer verifies and is denied, never sent. Approvals already expire after 24 hours and are single-use, so this only affects approvals that are still pending: approve them again after upgrading. Existing stores still pass `verify`.

### Fixed

- Executor failures are recorded as a terminal `failed` state, and audit-write failures are counted and logged (F7, F8; #10).
- The manifest is validated against its schema; arguments that do not round-trip through JSON are refused; hidden, control and bidi-override characters are escaped in `list`; request ids are full UUIDs; approver names are validated and bound into the signature; `python -m` runs without a RuntimeWarning (F9-F11, F13-F16; #15).
- The package builds and installs: `[build-system]`, package discovery and the `send-gate` entry point (F17; #13).
- The source distribution now includes `schema/`.
- The README and the demo now give the demo store path that works from the repository root (`examples/gmail/demo_store.jsonl`).

### Added

- Product one-pager, architecture note, `.env.example` and pre-commit hooks that mirror CI. CODEOWNERS, Dependabot, secret scanning, CodeQL, dependency review and OpenSSF Scorecard workflows. The README header is a fact table instead of badges.
- CI on Python 3.10-3.13 with hash-locked dev tools (#12), and an `ivv/verdict` commit status from the independent-assessment gate (#14).
