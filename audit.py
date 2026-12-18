import json
import time
from pathlib import Path


class AuditLog:
    """Append-only JSON lines. One record per decision, allowed or denied."""

    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, role: str, sql: str, decision: str, reason: str = "", rows: int = 0) -> None:
        rec = {"ts": round(time.time(), 3), "role": role, "sql": sql[:2000],
               "decision": decision, "reason": reason, "rows": rows}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines()]
