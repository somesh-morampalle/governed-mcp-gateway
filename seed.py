"""Create a small synthetic warehouse (no real data) for the gateway demo."""
import random
import sqlite3
from pathlib import Path

REGIONS = ["North", "South", "East", "West"]
SEGMENTS = ["retail", "smb", "enterprise"]
FIRST = ["Asha", "Ravi", "Meera", "Karan", "Isha", "Arjun", "Nina", "Vikram", "Sana", "Dev"]
LAST = ["Rao", "Shah", "Iyer", "Singh", "Patel", "Nair", "Das", "Khan", "Mehta", "Joshi"]


def build(path: str, customers: int = 200, orders: int = 1000, seed: int = 7) -> None:
    rnd = random.Random(seed)
    p = Path(path)
    if p.exists():
        p.unlink()
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE customers(
            customer_id INTEGER PRIMARY KEY,
            full_name TEXT, email TEXT, national_id TEXT,
            region TEXT, segment TEXT, signup_date TEXT);
        CREATE TABLE orders(
            order_id INTEGER PRIMARY KEY,
            customer_id INTEGER, order_date TEXT,
            amount REAL, unit_cost REAL, status TEXT);
        """
    )
    for i in range(1, customers + 1):
        f, l = rnd.choice(FIRST), rnd.choice(LAST)
        con.execute(
            "INSERT INTO customers VALUES (?,?,?,?,?,?,?)",
            (i, f"{f} {l}", f"{f}.{l}{i}@example.com".lower(),
             f"{rnd.randint(100000000, 999999999)}", rnd.choice(REGIONS),
             rnd.choice(SEGMENTS), f"2024-{rnd.randint(1, 12):02d}-{rnd.randint(1, 28):02d}"),
        )
    for i in range(1, orders + 1):
        amt = round(rnd.uniform(10, 900), 2)
        con.execute(
            "INSERT INTO orders VALUES (?,?,?,?,?,?)",
            (i, rnd.randint(1, customers),
             f"2025-{rnd.randint(1, 12):02d}-{rnd.randint(1, 28):02d}",
             amt, round(amt * rnd.uniform(0.4, 0.8), 2),
             rnd.choice(["paid", "paid", "paid", "refunded", "pending"])),
        )
    con.commit()
    con.close()


if __name__ == "__main__":
    import sys
    build(sys.argv[1] if len(sys.argv) > 1 else "warehouse.db")
    print("seeded")
