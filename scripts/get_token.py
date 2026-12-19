"""Print a token for one of the test users, for use in the curl scripts.

python3 get_token.py STD            # access token
python3 get_token.py ADMIN --id     # id token instead
python3 get_token.py MANAGER --claims
"""
import sys
import json

import lab

if len(sys.argv) < 2:
    sys.exit(__doc__)
prefix = sys.argv[1].upper()
cfg = lab.load_cfg()
try:
    t = lab.tokens_for(cfg, prefix)
except Exception as e:
    sys.exit(f"error: {e}")

tok = t["id_token"] if "--id" in sys.argv else t["access_token"]
if "--claims" in sys.argv:
    print(json.dumps(lab.claim_summary(tok), indent=2), file=sys.stderr)
print(tok)
