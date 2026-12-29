"""
Zero-dependency stdio MCP (Model Context Protocol) server for pypi-cli.
Speaks newline-delimited JSON-RPC 2.0 over stdin/stdout so AI coding agents
can inspect PyPI packages, check name availability, audit CVEs, and check outdated deps.
"""

import io
import json
import sys
from contextlib import redirect_stdout, redirect_stderr

from . import __version__

TOOLS = [
    {
        "name": "pypi_info",
        "description": "Inspect PyPI package metadata (version, summary, license, requires_python, URLs).",
        "inputSchema": {
            "type": "object",
            "required": ["package"],
            "properties": {
                "package": {"type": "string", "description": "Package name, optionally pinned as pkg==ver"},
            },
        },
    },
    {
        "name": "pypi_check",
        "description": "Check whether one or more package names are available or taken on PyPI.",
        "inputSchema": {
            "type": "object",
            "required": ["packages"],
            "properties": {
                "packages": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "pypi_deps",
        "description": "List declared dependencies (requires_dist) for a PyPI package.",
        "inputSchema": {
            "type": "object",
            "required": ["package"],
            "properties": {
                "package": {"type": "string"},
                "core": {"type": "boolean", "default": False},
                "extra": {"type": "string"},
            },
        },
    },
    {
        "name": "pypi_versions",
        "description": "List recent release versions for a PyPI package via PEP 691 Simple API.",
        "inputSchema": {
            "type": "object",
            "required": ["package"],
            "properties": {
                "package": {"type": "string"},
                "limit": {"type": "integer", "default": 15},
                "stable": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "pypi_files",
        "description": "List distribution wheels and sdists for a PyPI package/version.",
        "inputSchema": {
            "type": "object",
            "required": ["package"],
            "properties": {"package": {"type": "string"}},
        },
    },
    {
        "name": "pypi_stats",
        "description": "Fetch daily, weekly, and monthly download counts from pypistats.org.",
        "inputSchema": {
            "type": "object",
            "required": ["package"],
            "properties": {"package": {"type": "string"}},
        },
    },
    {
        "name": "pypi_audit",
        "description": "Check a PyPI package (or exact version) for known vulnerabilities via OSV.dev.",
        "inputSchema": {
            "type": "object",
            "required": ["package"],
            "properties": {
                "package": {"type": "string", "description": "Package name or pkg==ver"},
                "all": {"type": "boolean", "default": False, "description": "Query all historical versions"},
            },
        },
    },
    {
        "name": "pypi_outdated",
        "description": "Check a pyproject.toml or requirements.txt file against latest stable PyPI versions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to pyproject.toml or requirements.txt"},
            },
        },
    },
]


def _run_cli_json(fn, args):
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    try:
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            fn([*args, "--json"])
    except SystemExit as exc:
        err_text = err_buf.getvalue().strip() or out_buf.getvalue().strip() or f"Exited with code {exc.code}"
        raise RuntimeError(err_text) from None
    raw = out_buf.getvalue().strip()
    return json.loads(raw) if raw else {}


def _call_tool(name: str, arguments: dict):
    from . import cli

    if name == "pypi_info":
        return _run_cli_json(cli.cmd_info, [arguments["package"]])
    if name == "pypi_check":
        return _run_cli_json(cli.cmd_check, list(arguments["packages"]))
    if name == "pypi_deps":
        args = [arguments["package"]]
        if arguments.get("core"):
            args.append("--core")
        if arguments.get("extra"):
            args.extend(["--extra", str(arguments["extra"])])
        return _run_cli_json(cli.cmd_deps, args)
    if name == "pypi_versions":
        args = [arguments["package"], "-n", str(arguments.get("limit", 15))]
        if arguments.get("stable"):
            args.append("--stable")
        return _run_cli_json(cli.cmd_versions, args)
    if name == "pypi_files":
        return _run_cli_json(cli.cmd_files, [arguments["package"]])
    if name == "pypi_stats":
        return _run_cli_json(cli.cmd_stats, [arguments["package"]])
    if name == "pypi_audit":
        args = [arguments["package"]]
        if arguments.get("all"):
            args.append("--all")
        return _run_cli_json(cli.cmd_audit, args)
    if name == "pypi_outdated":
        args = [arguments["path"]] if arguments.get("path") else []
        return _run_cli_json(cli.cmd_outdated, args)
    raise ValueError(f"Unknown tool: {name}")


def _send(obj: dict):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def start_mcp_server():
    for line in sys.stdin:
        trimmed = line.strip()
        if not trimmed:
            continue
        try:
            req = json.loads(trimmed)
        except json.JSONDecodeError:
            continue

        req_id = req.get("id")
        if req_id is None:
            continue

        method = req.get("method")
        params = req.get("params") or {}
        try:
            if method == "initialize":
                _send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "pypi-cli", "version": __version__},
                    },
                })
            elif method == "tools/list":
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
            elif method == "tools/call":
                result = _call_tool(params.get("name", ""), params.get("arguments") or {})
                _send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]},
                })
            else:
                _send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                })
        except Exception as exc:
            _send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                },
            })
