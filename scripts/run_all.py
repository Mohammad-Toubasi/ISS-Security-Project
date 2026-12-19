"""Run every suite in a safe order, then build the report.

python3 run_all.py                  # all suites
python3 run_all.py rbac tokens      # just some
python3 run_all.py --include-expiry # also the 5 min reset-link test

Recovery runs last because it changes passwords.
"""
import os
import sys
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ORDER = ["network", "rbac", "auth", "tokens", "recovery"]

picked = [a for a in sys.argv[1:] if not a.startswith("--")] or ORDER
flags = [a for a in sys.argv[1:] if a.startswith("--")]
bad = [p for p in picked if p not in ORDER]
if bad:
    sys.exit(f"unknown suite(s): {bad}, pick from {ORDER}")

failed = []
for suite in ORDER:
    if suite not in picked:
        continue
    print(f"\n===== {suite} =====")
    cmd = [sys.executable, os.path.join(HERE, f"test_{suite}.py")]
    if suite == "recovery" and "--include-expiry" in flags:
        cmd.append("--include-expiry")
    if subprocess.call(cmd, cwd=HERE) != 0:
        failed.append(suite)

subprocess.call([sys.executable, os.path.join(HERE, "report.py")], cwd=HERE)
if failed:
    print(f"\nsuites that crashed: {failed} (see output above)")
