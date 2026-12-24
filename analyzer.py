import csv
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parent

with open(BASE / "logs/security_events.csv", encoding="utf-8-sig") as f:
    events = list(csv.DictReader(f))

counts = Counter(e["Id"] for e in events)

rules = {
    "4624": ("Successful Login", "INFO"),
    "4625": ("Failed Login", "MEDIUM"),
    "4672": ("Special Privileges Assigned", "REVIEW"),
    "4688": ("Process Created", "INFO"),
    "4720": ("New User Account", "REVIEW"),
    "4798": ("User Group Enumeration", "INFO"),
    "1102": ("Audit Log Cleared", "HIGH")
}

print("=" * 65)
print("SOC THREAT DETECTION ENGINE")
print("=" * 65)
print("Total Events:", len(events))
print("Successful Logins:", counts["4624"])
print("Failed Logins:", counts["4625"])
print("Audit Log Cleared:", counts["1102"])

print("\nEVENT CLASSIFICATION")

for event_id, count in counts.most_common():
    name, severity = rules.get(
        event_id, ("Unclassified Event", "UNCLASSIFIED")
    )
    print(f"{event_id} | {count:4} | {severity:12} | {name}")

print("\nAnalysis Complete")
print("Rule priorities are not confirmed threats.")