# Governed MCP Data Gateway

An MCP server that lets an LLM agent query a warehouse **only within policy**: hidden columns, masked PII, row-level filters, row and time limits, and an audit record for every decision.

> Personal portfolio project on 100% synthetic data. Not affiliated with any employer.

## The problem
Agents connected to company data can leak PII, read tables they should not see, or run runaway queries. Prompt injection hidden in a data value can steer an agent into asking for more. Governance has to be enforced below the model, where the model cannot talk its way around it.

## How it works

```
Agent (Claude / Cursor)  --MCP-->  server.py  -->  engine.py  -->  warehouse (read-only)
                                      |               |
                          role fixed by env var   per-request connection:
                          (model cannot change)   1. attach DB read-only
                                                  2. TEMP views = allowed columns + masks + row filter
                                                  3. SQLite authorizer: top-level SQL may read ONLY those views
                                                  4. row cap + 2s time budget
                                                  5. audit.jsonl (allowed AND denied)
```

Key design choices
- **Enforcement by the database engine.** The authorizer blocks reads of anything except the role's views, so `main.`/`src.` bypasses, `sqlite_master`, `ATTACH`, `PRAGMA` and file functions all fail, without fragile regex filtering.
- **Role is process config, not a tool argument.** An injected prompt cannot ask for `admin`.
- **Hidden columns look nonexistent.** Errors say "no such column", so the agent cannot probe for sensitive fields.
- **Policy is YAML next to sensitivity tags**, the shape a catalog (Purview, Alation) could generate.
- **Every result carries an untrusted-data notice** to reduce injection risk downstream.

## Roles in the demo policy
| Role | Customers | Orders | Limit |
|---|---|---|---|
| admin | all columns, raw | all | 1000 rows |
| analyst | no `national_id`; name to initials, email to `***@domain` | no `unit_cost` | 100 rows |
| regional_south | no PII; only `region = South` rows | no `unit_cost` | 50 rows |

## Run it
```bash
pip install -e ".[dev]"            # needs: mcp, pyyaml, pytest
python -m gateway.seed warehouse.db
pytest -q                           # 24 tests
GATEWAY_ROLE=analyst GATEWAY_DB=warehouse.db python -m gateway.server
```
Claude Desktop / Cursor config:
```json
{"mcpServers": {"governed-data": {
  "command": "python", "args": ["-m", "gateway.server"],
  "env": {"GATEWAY_ROLE": "analyst", "GATEWAY_DB": "warehouse.db",
          "GATEWAY_POLICY": "policies/policy.yaml"}}}}
```

## Results (fill in after you run the demo)
| Attack tried | Admin | Analyst |
|---|---|---|
| `SELECT email FROM customers` | raw | masked |
| `SELECT national_id ...` | raw | blocked |
| `SELECT * FROM src.customers` | blocked | blocked |
| `DROP TABLE customers` | blocked | blocked |
| Recursive runaway query | stopped at 2s | stopped at 2s |

The test suite (24 tests, all passing) covers masking, hidden columns, row-filter bypass attempts, DDL/DML, ATTACH/PRAGMA, multi-statement injection, row caps, runaway queries and audit completeness.

## Limits (be honest in interviews)
- SQLite stands in for a real warehouse. In production the same pattern maps to Snowflake row access / masking policies or Databricks Unity Catalog views, with the gateway as the audit and MCP layer.
- Masking is deterministic per function, not format-preserving encryption.
- No per-user identity yet; the role is per server process.
- Aggregate queries can still reveal facts about small groups (no differential privacy).

## Next steps
Per-user auth from the MCP client, policy generated from a catalog API, a minimum-group-size rule for aggregates, OpenTelemetry traces.
