<p align="center">
  <img src="assets/banner.png" alt="pypi-cli banner" width="100%" />
</p>

# pypi-cli

Zero-dependency, token-efficient PyPI CLI and stdio MCP server for developers and AI agents. Queries PyPI's JSON & PEP 691 Simple APIs, `pypistats.org`, and `api.osv.dev` over HTTPS with gzip compression, returning compact Key-Value, TSV, or `--json` output.

## Install

```sh
pip install git+https://github.com/qsardor/pypi-cli.git
```

Or editable local install:

```sh
git clone https://github.com/qsardor/pypi-cli.git
cd pypi-cli && pip install -e .
```

Requires Python 3.8+ (stdlib only). Optional: `uv` (or `build` + `twine`) for `pypi build` / `pypi publish`.

## Commands

| Command | Description | Example |
| :--- | :--- | :--- |
| `info` | Metadata, PEP 639 license, Python bounds | `pypi info fastapi [--json]` |
| `check` | Concurrent `HEAD` name check + PEP 508 validation | `pypi check pkg1 pkg2 [--json]` |
| `deps` | Declared `requires_dist` (`--core`, `--extra <name>`) | `pypi deps fastapi --core [--json]` |
| `versions` | Release history via PEP 691 (`-n N`, `--stable`) | `pypi versions requests -n 5 --stable` |
| `files` | Wheels, sdists, sizes, `yanked` status | `pypi files requests==2.31.0 [--json]` |
| `stats` | Daily, weekly, monthly downloads (`pypistats.org`) | `pypi stats numpy [--json]` |
| `audit` | Known CVEs/advisories via `api.osv.dev` | `pypi audit requests==2.25.0 [--all] [--json]` |
| `outdated` | Compare `pyproject.toml` / `requirements.txt` to latest PyPI | `pypi outdated [file] [--json]` |
| `build` | Compile sdist and wheel (`uv` or `python -m build`) | `pypi build` |
| `publish` | Upload distributions (`uv publish` or `twine`) | `pypi publish --dry-run` |
| `auth` | Read or update `~/.pypirc` without wiping other sections | `pypi auth` |
| `schema` | Machine-readable JSON command & flag manifest | `pypi schema` |
| `mcp` | Start zero-dependency stdio MCP server | `pypi mcp` |

Run `pypi --help <command>` for topic examples.

## MCP Server (AI Agents)

```json
{
  "mcpServers": {
    "pypi": {
      "command": "pypi",
      "args": ["mcp"]
    }
  }
}
```

Tools: `pypi_info`, `pypi_check`, `pypi_deps`, `pypi_versions`, `pypi_files`, `pypi_stats`, `pypi_audit`, `pypi_outdated`.

## Security Guarantees

- **Bounded compressed reads:** Requests `gzip`/`deflate` with a 20 MiB wire cap and 50 MiB decompressed cap to prevent decompression bombs.
- **HTTPS-only redirects:** Blocks any `https://` → `http://` redirect downgrade.
- **Safe credentials:** `pypi auth` writes `~/.pypirc` with `0600` permissions on POSIX; `pypi publish` strips `--token` from child `argv` and forwards it only via environment variables (`UV_PUBLISH_TOKEN` / `TWINE_PASSWORD`).
- **Strict input validation:** Enforces PEP 508 package names and PEP 440 version syntax before making network calls.

## License

MIT — Created by Antigravity & Q.S@RDOR
