"""MCP server and CLI entrypoint for onec-stand-mcp."""
from __future__ import annotations

import argparse
import json
import sys

from mcp.server.fastmcp import FastMCP

from .client import StandClient, list_stands

mcp = FastMCP("onec-stand")


@mcp.tool()
def stand_list() -> dict:
    """List configured dev/test 1C stands and their linked 1C project/workspace names."""
    return list_stands()


@mcp.tool()
def stand_health(stand: str = "") -> dict:
    """Check stand-exec.cfe HTTP endpoint, stand marker, and 1C platform version."""
    return StandClient(stand=stand).ping()


@mcp.tool()
def stand_query(query_text: str, params: dict | None = None, max_rows: int = 100, stand: str = "") -> dict:
    """Execute a read-only 1C query on the dev/test stand (rollback mode, max 1000 rows)."""
    return StandClient(stand=stand).exec_query(query_text, params=params, max_rows=max_rows)


@mcp.tool()
def stand_exec_bsl(code: str, params: dict | None = None, rollback: bool = True, stand: str = "") -> dict:
    """Execute a BSL snippet on the dev/test stand (rollback=True by default)."""
    return StandClient(stand=stand).run_bsl(code, params=params, rollback=rollback)


@mcp.tool()
def stand_eventlog_tail(
    limit: int = 50,
    levels: list[str] | None = None,
    since_minutes: int = 60,
    stand: str = "",
) -> dict:
    """Read recent 1C event log entries (default: Ошибка, Предупреждение) from the dev/test stand."""
    return StandClient(stand=stand).eventlog_tail(limit=limit, levels=levels, since_minutes=since_minutes)


@mcp.tool()
def stand_publish_odata(stand: str = "") -> dict:
    """Publish all metadata objects to standard OData on the dev/test stand (requires ONEC_STAND_ALLOW_WRITE=true)."""
    return StandClient(stand=stand).publish_odata()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="onec-stand-mcp", description="Safe MCP server for dev/test 1C infobases")
    parser.add_argument("mode", nargs="?", choices=("stdio", "http", "ping"), default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8013)
    args = parser.parse_args(argv)

    if args.mode == "ping":
        print(json.dumps(StandClient().ping(), ensure_ascii=False, indent=2))
        return 0
    if args.mode == "http":
        mcp.settings.host = args.host
        mcp.settings.port = args.port
        mcp.run(transport="streamable-http")
        return 0

    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
