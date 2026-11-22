# Bypass corpus

- `insample/`: cases anyone may read and develop against.
- `heldout/`: cases written by the maintainer only. Claude never writes, reads, or summarizes these and
  never tunes against them. Evaluation reports counts only.

Each split holds a `MANIFEST.json` matching `MANIFEST.schema.json`, plus the policy and input files
it references. Both splits are empty at scaffold time.
