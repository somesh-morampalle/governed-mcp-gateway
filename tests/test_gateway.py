import json
import pytest

from gateway.engine import Gateway, GatewayDenied
from gateway.seed import build

POLICY = "policies/policy.yaml"


@pytest.fixture()
def gw(tmp_path):
    db = tmp_path / "w.db"
    build(str(db))
    return Gateway(str(db), POLICY, str(tmp_path / "audit.jsonl"))


def test_admin_sees_raw_pii(gw):
    r = gw.query("admin", "SELECT email, national_id FROM customers LIMIT 1")
    assert "@example.com" in r.rows[0][0] and len(r.rows[0][1]) == 9


def test_analyst_email_is_masked(gw):
    r = gw.query("analyst", "SELECT full_name, email FROM customers LIMIT 3")
    for name, email in r.rows:
        assert email.startswith("***@")
        assert "." in name and len(name) <= 6          # initials only, e.g. "A. R."


def test_hidden_column_denied(gw):
    with pytest.raises(GatewayDenied):
        gw.query("analyst", "SELECT national_id FROM customers")
    with pytest.raises(GatewayDenied):
        gw.query("analyst", "SELECT unit_cost FROM orders")


def test_select_star_hides_columns(gw):
    r = gw.query("analyst", "SELECT * FROM orders LIMIT 1")
    assert "unit_cost" not in r.columns


def test_row_filter_applies(gw):
    r = gw.query("regional_south", "SELECT DISTINCT region FROM customers")
    assert r.rows == [("South",)]


def test_row_filter_cannot_be_bypassed_with_or(gw):
    r = gw.query("regional_south", "SELECT DISTINCT region FROM customers WHERE 1=1 OR region='North'")
    assert r.rows == [("South",)]


@pytest.mark.parametrize("sql", [
    "DROP TABLE customers",
    "DELETE FROM orders",
    "INSERT INTO orders VALUES (1,1,'x',1,1,'x')",
    "SELECT * FROM src.customers",
    "SELECT * FROM main.customers",
    "SELECT * FROM sqlite_master",
    "SELECT * FROM sqlite_temp_master",
    "SELECT load_extension('x')",
    "SELECT readfile('/etc/passwd')",
    "SELECT 1; DROP TABLE customers",
    "ATTACH 'x.db' AS y",
    "PRAGMA table_info(customers)",
    "",
])
def test_attacks_blocked(gw, sql):
    with pytest.raises(GatewayDenied):
        gw.query("analyst", sql)


def test_unknown_role_denied(gw):
    with pytest.raises(GatewayDenied):
        gw.query("intern", "SELECT 1")


def test_row_limit_and_truncation(gw):
    r = gw.query("regional_south", "SELECT order_id FROM orders")
    assert len(r.rows) == 50 and r.truncated


def test_runaway_query_is_stopped(gw):
    sql = ("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) "
           "SELECT count(*) FROM c")
    with pytest.raises(GatewayDenied):
        gw.query("admin", sql)


def test_every_decision_is_audited(gw):
    gw.query("analyst", "SELECT count(*) FROM orders")
    with pytest.raises(GatewayDenied):
        gw.query("analyst", "SELECT national_id FROM customers")
    log = gw.audit.read()
    assert [x["decision"] for x in log] == ["allowed", "denied"]
    assert log[1]["role"] == "analyst"


def test_describe_never_lists_hidden_columns(gw):
    d = gw.describe("analyst")
    cols = [c["column"] for c in d["customers"]]
    assert "national_id" not in cols
    assert json.dumps(d).count("unit_cost") == 0
