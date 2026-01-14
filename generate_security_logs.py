import pandas as pd
from datetime import datetime, timedelta
import random

START_DATE = datetime(2026, 1, 1)
TOTAL_LOGS = 50_000
OUTPUT_FILE = "security_logs.csv"

INTERNAL_IPS = [f"10.0.{i}.{j}" for i in range(1, 5) for j in range(10, 50)]
EXTERNAL_IPS = [
    "45.83.12.9",
    "185.220.101.7",
    "103.21.244.8",
    "91.240.118.12",
    "62.210.83.1",
]

USERS = {
    "employees": ["alice", "bob", "charlie", "david", "emma", "frank", "helen"],
    "admins": ["admin1", "admin2"],
    "devops": ["ci-bot", "deploy"],
    "finance": ["fin_john", "fin_sara"],
    "contractors": ["ext_mike", "ext_jane"],
    "attackers": ["mallory", "eve"],
    "bots": ["trent_bot"],
}

SENSITIVE_RESOURCES = [
    "/admin/config.yml",
    "/db/backup.sql",
    "/secrets/keys.env",
    "/finance/payroll.xlsx",
]

NORMAL_FILES = [
    "/docs/report.pdf",
    "/docs/plan.docx",
    "/wiki/internal.html",
]

rows = []


def after_hours(ts):
    return ts.hour < 6 or ts.hour > 20


def add_log(ts, user, ip, action, status, details=""):
    rows.append(
        {
            "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
            "username": user,
            "ip_address": ip,
            "action": action,
            "status": status,
            "after_hours": after_hours(ts),
        }
    )


ts = START_DATE


while len(rows) < 18_000:
    user = random.choice(USERS["employees"])
    ip = random.choice(INTERNAL_IPS)

    add_log(ts, user, ip, "LOGIN", "SUCCESS")
    ts += timedelta(minutes=random.randint(1, 5))

    add_log(ts, user, ip, f"FILE_ACCESS:{random.choice(NORMAL_FILES)}", "SUCCESS")
    ts += timedelta(minutes=random.randint(10, 30))


for _ in range(2_000):
    ts += timedelta(minutes=15)
    add_log(
        ts,
        random.choice(USERS["finance"]),
        random.choice(INTERNAL_IPS),
        "FILE_ACCESS:/finance/payroll.xlsx",
        "SUCCESS",
    )


for _ in range(300):
    ts += timedelta(minutes=20)
    add_log(
        ts,
        random.choice(USERS["finance"]),
        random.choice(EXTERNAL_IPS),
        "FILE_ACCESS:/finance/payroll.xlsx",
        "SUCCESS",
        "After-hours finance access",
    )


for _ in range(1_000):
    ts += timedelta(minutes=30)
    add_log(
        ts,
        random.choice(USERS["contractors"]),
        random.choice(INTERNAL_IPS),
        "FILE_ACCESS:/docs/report.pdf",
        "SUCCESS",
    )


for _ in range(400):
    ts += timedelta(minutes=25)
    add_log(
        ts,
        random.choice(USERS["contractors"]),
        random.choice(EXTERNAL_IPS),
        f"FILE_ACCESS:{random.choice(SENSITIVE_RESOURCES)}",
        "DENIED",
        "Unauthorized contractor access",
    )


for _ in range(1_200):
    ts += timedelta(minutes=10)
    add_log(
        ts,
        random.choice(USERS["admins"]),
        "10.0.0.5",
        "PRIV_ESCALATION",
        "SUCCESS",
        "Sudo access",
    )


for _ in range(1_500):
    ts += timedelta(minutes=5)
    add_log(
        ts,
        random.choice(USERS["devops"]),
        "10.0.0.10",
        "DEPLOY",
        "SUCCESS",
    )


for attacker in USERS["attackers"]:
    ts = START_DATE + timedelta(days=random.randint(3, 20))
    for _ in range(600):
        add_log(
            ts,
            attacker,
            random.choice(EXTERNAL_IPS),
            "LOGIN",
            "FAILED",
            "Brute force attempt",
        )
        ts += timedelta(seconds=6)

    add_log(ts, attacker, random.choice(EXTERNAL_IPS), "LOGIN", "SUCCESS")


bot_time = START_DATE + timedelta(days=15)

for _ in range(15_000):
    add_log(
        bot_time,
        USERS["bots"][0],
        "103.21.244.8",
        "API_CALL",
        "SUCCESS",
        "Automated scraping",
    )
    bot_time += timedelta(seconds=2)


df = pd.DataFrame(rows).head(TOTAL_LOGS)
df.to_csv(OUTPUT_FILE, index=False)

print(f"✅ Generated {len(df)} advanced security logs → {OUTPUT_FILE}")
