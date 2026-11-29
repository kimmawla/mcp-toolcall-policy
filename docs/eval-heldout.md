# Held-out evaluation (v0.1)

## Method

- **Expectations.** Each case's expected decision was derived from the text of
  `docs/spec-policy.md` by Claude in a separate chat session (not the session that wrote the
  engine), and reviewed by the maintainer. Claude Code then transcribed them mechanically into the
  fixture files without changing them. The spec and the engine share an author.
- **Frozen before the run.** The corpus (`tests/fixtures/bypass/heldout/`: 7 policies, 39 inputs,
  `MANIFEST.json`) was committed in `2ed47a6` and hashed into `FROZEN.sha256` (48 files) before the
  run. All 48 hashes matched before and after the run, and the folder had no uncommitted changes.
- **One run, no tuning.** `uv run python scripts/eval_bypass.py --split heldout` was run once. No
  code, spec, or fixture was changed in response to the result.
- **Counts only.** The script reports totals; per-area counts come from each case's `class` field.

## Results

| Area (`class`) | Cases | As expected | Not as expected |
|---|---|---|---|
| host | 12 | 12 | 0 |
| traversal | 10 | 10 | 0 |
| other | 5 | 5 | 0 |
| name | 4 | 4 | 0 |
| encoding | 2 | 2 | 0 |
| huge_args | 2 | 2 | 0 |
| type_confusion | 2 | 2 | 0 |
| duplicate_keys | 1 | 1 | 0 |
| unicode | 1 | 1 | 0 |
| **Total** | **39** | **39** | **0** |

Output of the run: `split=heldout cases=39 as_expected=39 not_as_expected=0` (exit code 0).

### Mismatches

None.

## Limits

- The spec and the engine have the same author. Cases derived from the spec test agreement with
  the spec, not whether the spec covers every bypass.
- Three known spec gaps (case-insensitive filesystems, IPv4-mapped IPv6 hosts, unrestricted ports)
  are listed separately in `docs/spec-gaps.md`. They are not scored and are not in this corpus.
- The `class` labels were assigned when the corpus was transcribed. They are metadata and were not
  part of the expectations.
- The corpus is not exhaustive. These results apply to these 39 cases only. They are not a claim
  that any policy decision is correct for inputs outside the corpus.

## Regression run after spec-gap fixes

**This is a regression run, not a held-out result.** The first run above used up the held-out set.
This run only checks that the spec-gap changes did not change any held-out decision. It is not an
independent measure of the engine.

- **Change under test:** IPv6 hosts that embed an IPv4 address now fail closed (spec 5.3 step 7).
  Case-insensitive paths and ignored ports became documented limitations (spec section 9), with no
  engine change.
- **Fixtures:** all 48 hashes in `FROZEN.sha256` matched before and after the run, and the folder
  had no uncommitted changes.
- **Run:** `uv run python scripts/eval_bypass.py --split heldout` was run once.

| Cases | As expected | Not as expected |
|---|---|---|
| 39 | 39 | 0 |

Output: `split=heldout cases=39 as_expected=39 not_as_expected=0` (exit code 0). No mismatches.
