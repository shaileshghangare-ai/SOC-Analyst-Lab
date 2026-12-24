import csv
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)

    shutil.copy(BASE / "analyzer.py", root / "analyzer.py")
    (root / "logs").mkdir()

    sample_ids = ["4624", "4625", "4672", "1102", "9999"]

    with open(root / "logs/security_events.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["Id"])
        writer.writeheader()
        for event_id in sample_ids:
            writer.writerow({"Id": event_id})

    result = subprocess.run(
        [sys.executable, str(root / "analyzer.py")],
        capture_output=True,
        text=True,
        check=True
    )

    output = result.stdout

    tests = {
        "Total Event Count": "Total Events: 5" in output,
        "Successful Login": "Successful Logins: 1" in output,
        "Failed Login": "Failed Logins: 1" in output,
        "Audit Log Cleared": "Audit Log Cleared: 1" in output,
        "High Priority Rule": "HIGH" in output,
        "Unknown Event": "UNCLASSIFIED" in output
    }

    for name, passed in tests.items():
        print(f"{name}: {'PASS' if passed else 'FAIL'}")

    print(f"\nTOTAL: {sum(tests.values())}/{len(tests)} PASS")

    assert all(tests.values())