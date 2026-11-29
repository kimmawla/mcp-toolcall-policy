# Smoke test results (v0.1.0)

Manual runs in real Claude Code, observed 2026-11-27 and 2026-11-28. Each row records only what was
observed. Nothing here is checked by the test suite.

## Environment

- **OS:** macOS (15.7.3 at the time of writing).
- **Engine:** `mcp-toolcall-policy` installed from the local build.
- **Claude Code:** `claude --version` printed `2.1.332 (Claude Code)` on 2026-11-28, when this page
  was written. The version was not recorded during the runs, so it is not confirmed that the
  2026-11-27 runs used the same build.
- **Project:** a scratch folder (`~/projects/tests/hook-smoke`).
- **Policy:** allows only `check_typosquat` with `ecosystem` set to `npm` or `pypi`. Everything else
  falls through to `_default`.
- **Hook settings:** `"onFailure": "block"` unless the row says otherwise.

## Results

| Scenario | Tool call ran? | What Claude Code showed |
|---|---|---|
| Working hook, `check_typosquat {name: left-pad, ecosystem: npm}` | yes | Allowed by rule `allow-typosquat-check`; log record seq 1 |
| Working hook, `check_typosquat {ecosystem: registry}` | no | Denied by `_default` (`no_rule_matched`); log record seq 3 (seq 2 was an identical earlier attempt, also denied) |
| Hook command cannot start (nonexistent executable), `"onFailure": "block"` | no | `hook error: failed; blocking because onFailure is "block"` |
| Hook command cannot start, no `onFailure` | **yes** (fails open) | "Executable not found in $PATH", then the tool call ran |

## Also observed

- An empty policy denies via `_default`.
- Claude Code shows denials from this hook as a "hook error".
- `mcp_server.source` was `"local"`.
- The runs where the hook could not start wrote no log records.
- `log-verify` passes on the resulting log (`records=4`).
- The log holds argument keys and `args_sha256` only, no argument values.

## What this shows

- Rows 3 and 4: when the hook cannot start, `"onFailure": "block"` is what keeps the call from
  running. See README "Fail-closed requires `onFailure`", `hook-contract.md`, and `threat-model.md`
  "Hook fails to start".
- Only the cannot-start failure was tested. Crashes, timeouts, other exit codes, and invalid JSON
  were not.
- The minimum Claude Code version for `onFailure` (v2.1.295) is reported by the hooks reference. The
  maintainer has not verified it.
