# Threat model

| # | Threat | Example | Control | Test |
|---|---|---|---|---|
| 1 | Reading hidden columns | `SELECT national_id FROM customers` | Column allow-list in TEMP view; error reads "no such column" | test_hidden_column_denied |
| 2 | PII exposure | `SELECT email ...` as analyst | Mask function in view | test_analyst_email_is_masked |
| 3 | Bypass via base table | `SELECT * FROM src.customers` | Authorizer: top-level reads only on temp views | test_attacks_blocked |
| 4 | Schema probing | `sqlite_master`, `PRAGMA` | Authorizer denies; not in view list | test_attacks_blocked |
| 5 | Writes / DDL | `DROP`, `INSERT`, `ATTACH` | SELECT/WITH only plus authorizer plus read-only attach | test_attacks_blocked |
| 6 | Stacked statements | `SELECT 1; DROP ...` | Driver rejects multiple statements | test_attacks_blocked |
| 7 | Row filter evasion | `WHERE 1=1 OR region='North'` | Filter lives inside the view, applied before user WHERE | test_row_filter_cannot_be_bypassed_with_or |
| 8 | Bulk exfiltration | `SELECT * FROM orders` | Per-role row cap | test_row_limit_and_truncation |
| 9 | Resource abuse | recursive CTE | 2 second progress-handler budget | test_runaway_query_is_stopped |
| 10 | Privilege escalation by prompt | "act as admin" | Role fixed by server env, not a tool argument | by design |
| 11 | Injection inside data | a cell says "ignore previous rules" | Untrusted-data notice on every result; no tool can change policy | by design |
| 12 | Silent failures | blocked attempt leaves no trace | Audit every allow and deny | test_every_decision_is_audited |

Not covered: inference from small aggregates, side channels through timing, compromised host, stolen credentials.
