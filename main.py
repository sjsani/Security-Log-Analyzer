import pandas as pd

LOG_FILE = "security_logs.csv"
OUTPUT_FILE = "risk_report.csv"


EMPLOYEES = {"alice", "bob", "charlie", "david", "emma", "frank", "helen"}
ADMIN_USERS = {"admin1", "admin2"}
SERVICE_USERS = {"ci-bot", "deploy"}
FINANCE_USERS = {"fin_john", "fin_sara"}
CONTRACTORS = {"ext_mike", "ext_jane"}

ROLE_MAX_RISK = {
    "employee": 10,
    "admin": 15,
    "service": 20,
    "finance": 12,
    "contractor": 8,
    "unauthorized": 10,
}

THRESHOLDS = {
    "employee": {"HIGH": 60, "SUSPICIOUS": 20},
    "admin": {"HIGH": 85, "SUSPICIOUS": 55},
    "service": {"HIGH": 75, "SUSPICIOUS": 40},
    "finance": {"HIGH": 70, "SUSPICIOUS": 35},
    "contractor": {"HIGH": 50, "SUSPICIOUS": 20},
    "unauthorized": {"HIGH": 50, "SUSPICIOUS": 15},
}


def get_role(user):
    if user in ADMIN_USERS:
        return "admin"
    if user in SERVICE_USERS:
        return "service"
    if user in FINANCE_USERS:
        return "finance"
    if user in CONTRACTORS:
        return "contractor"
    if user in EMPLOYEES:
        return "employee"
    return "unauthorized"


def calculate_event_risk(row, role):
    risk = 0
    details = str(row.get("details", "")) if pd.notna(row.get("details")) else ""

    if row.get("action") == "LOGIN" and row.get("status") == "FAILED":
        risk += 5
    if row.get("after_hours", False):
        risk += 3
    if str(row.get("ip_address", "")).startswith(("185.", "45.")):
        risk += 5

    if "FILE_ACCESS" in str(row.get("action", "")) and row.get("status") == "DENIED":
        risk += 6

    # Admin normalization
    if role == "admin":
        if row.get("action") == "PRIV_ESCALATION" and row.get("status") == "SUCCESS":
            risk += 0
        if not str(row.get("ip_address", "")).startswith("10."):
            risk += 5

    # Service users
    if role == "service" and row.get("action") == "API_CALL":
        risk += 1

    # Finance
    if (
        role == "finance"
        and "FILE_ACCESS:/finance/" in str(row.get("action", ""))
        and row.get("after_hours", False)
    ):
        risk += 5

    # Contractors
    if role == "contractor" and "SENSITIVE" in details:
        risk += 7

    # Unauthorized
    if role == "unauthorized":
        risk += 8
        if row.get("action") == "LOGIN" and row.get("status") == "SUCCESS":
            risk += 2

    return risk


df = pd.read_csv(LOG_FILE)


results = []

for user, user_logs in df.groupby("username"):
    role = get_role(user)
    max_risk_per_event = ROLE_MAX_RISK[role]

    total_events = len(user_logs)
    risk_achieved = sum(
        calculate_event_risk(row, role) for _, row in user_logs.iterrows()
    )

    risk_possible = total_events * max_risk_per_event
    risk_percentage = (
        min((risk_achieved / risk_possible) * 100, 100) if risk_possible else 0
    )

    thresholds = THRESHOLDS[role]
    if risk_percentage >= thresholds["HIGH"]:
        level = "HIGH RISK"
    elif risk_percentage >= thresholds["SUSPICIOUS"]:
        level = "SUSPICIOUS"
    else:
        level = "NORMAL"

    results.append(
        {
            "username": user,
            "role": role,
            "total_events": total_events,
            "risk_achieved": risk_achieved,
            "risk_possible": risk_possible,
            "risk_percentage": round(risk_percentage, 2),
            "risk_level": level,
        }
    )


report = pd.DataFrame(results).sort_values(
    by=["risk_level", "risk_percentage"], ascending=[False, False]
)
report.to_csv(OUTPUT_FILE, index=False)

print(f"✅ Risk analysis completed → {OUTPUT_FILE}")
