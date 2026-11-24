# Release checklist

Two PyPI distributions are released together from one tag, with the same version:

| Distribution | Source | Depends on | Registry |
|---|---|---|---|
| `mcp-toolcall-policy` | repo root | PyYAML | none |
| `mcp-toolcall-policy-mcp` | `server/` | `mcp-toolcall-policy==<version>`, `fastmcp==<pin>` | `io.github.kimmawla/mcp-toolcall-policy-mcp` (`server/server.json`) |

The workflow is `.github/workflows/release.yml`, triggered by a `v*` tag.

1. `build`
   - Checks that the tag, both `pyproject.toml` versions, the server's exact engine pin, and both
     versions in `server/server.json` agree.
   - Runs ruff, mypy, pytest and the in-sample eval.
   - Builds both packages and checks that no wheel contains tests, fixtures or scripts.
2. `publish-engine` (environment `pypi`): attests and publishes the engine.
3. `publish-server` (environment `pypi`):
   - Waits until `mcp-toolcall-policy==<version>` installs from PyPI and `--version` runs.
   - Then attests and publishes the server.
4. `publish-registry`:
   - Waits for the server on PyPI.
   - Installs the pinned `mcp-publisher` and checks its SHA-256.
   - Logs in with `github-oidc` and publishes `server/server.json`.

## One-time setup (before the first tag)

- **Both PyPI projects need a pending trusted publisher** with the same settings:
  - owner `kimmawla`, repository `mcp-toolcall-policy`
  - workflow `release.yml`
  - environment `pypi`

  Create one pending publisher for `mcp-toolcall-policy` and one for `mcp-toolcall-policy-mcp`.
  If either is missing, its publish job fails, and the server is never published without the
  engine.
- **Create the GitHub environment `pypi`** in the repository settings. Add required reviewers if
  you want an approval gate. Both publish jobs use it.
- **Registry namespace:** `io.github.kimmawla/*` is authorized through GitHub OIDC from this
  repository. No secret is needed.

## Release day

1. Make sure the versions agree in all of these:
   - `pyproject.toml`
   - `server/pyproject.toml` (`version` and the `mcp-toolcall-policy==` pin)
   - `server/server.json` (`version` and `packages[0].version`)
2. Date the `## <version>` heading in `CHANGELOG.md`.
3. Run `uv lock`. Then run `uv sync --locked`, `uv run pytest -q`, `uv run ruff check`,
   `uv run mypy`, and `uv run python scripts/eval_bypass.py --split insample`.
4. Run `uv build --all-packages` and inspect `dist/`: four files, and no `tests/` or fixtures in
   either wheel.
5. Commit, tag `v<version>`, and push the tag. Approve the `pypi` environment when asked, once for
   each publish job.
6. Afterwards, check three things:
   - `uvx mcp-toolcall-policy@<version> --version`
   - `uvx mcp-toolcall-policy-mcp@<version>` starts and lists three tools
   - the registry shows `io.github.kimmawla/mcp-toolcall-policy-mcp` at `<version>`

## When bumping pins

- **`fastmcp`:** bump the exact pin in `server/pyproject.toml` and the dev group in the root
  `pyproject.toml` together, then run `uv lock` and the server tests.
- **`mcp-publisher`:** bump `MCP_PUBLISHER_VERSION` and `MCP_PUBLISHER_SHA256` together. Take the
  SHA-256 from the release's `registry_<version>_checksums.txt`.
- **Actions:** keep every action pinned by commit SHA, with the tag in a comment.
