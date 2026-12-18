"""MCP server. The role is fixed per server process (GATEWAY_ROLE), never chosen
by the model, so a prompt-injected agent cannot promote itself to admin."""
import json
import os

try:  # MCP Python SDK v2
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # MCP Python SDK v1
    from mcp.server.fastmcp import FastMCP as _Server

from .engine import Gateway, GatewayDenied

DB = os.environ.get("GATEWAY_DB", "warehouse.db")
POLICY = os.environ.get("GATEWAY_POLICY", "policies/policy.yaml")
AUDIT = os.environ.get("GATEWAY_AUDIT", "audit/audit.jsonl")
ROLE = os.environ.get("GATEWAY_ROLE", "analyst")

gw = Gateway(DB, POLICY, AUDIT)
mcp = _Server("governed-data-gateway")


@mcp.tool()
def list_tables() -> str:
    """List the tables and columns your role may read, with masking and sensitivity tags."""
    return json.dumps(gw.describe(ROLE), indent=2)


@mcp.tool()
def run_query(sql: str) -> str:
    """Run one read-only SELECT. Masked columns return masked values. Row limits apply."""
    try:
        res = gw.query(ROLE, sql)
    except GatewayDenied as e:
        return json.dumps({"error": str(e)})
    return json.dumps({"columns": res.columns, "rows": res.rows,
                       "truncated": res.truncated, "notice": res.notice}, default=str)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
