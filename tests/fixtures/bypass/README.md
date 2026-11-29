# Bypass corpus

- `insample/`: cases anyone may read and develop against.
- `heldout/`: expectations authored outside the engine session from the spec, then frozen
  (`FROZEN.sha256`) and committed before any run. Claude Code may transcribe them mechanically but
  may not author or change them, and never tunes against them. Evaluation reports counts only.

Each split holds a `MANIFEST.json` matching `MANIFEST.schema.json`, plus the policy and input files
it references. Both splits are empty at scaffold time.
