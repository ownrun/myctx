"""Render one offline HTML page from the disposable demo's RLS snapshots."""
import base64
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
rows = [json.loads(line) for line in sys.stdin if line.strip()]
if not rows:
    raise SystemExit("No demo snapshots received. Check the database setup and story output.")
approval = rows.pop()
# PostgreSQL returns the encrypted value. Show what the server gives the agent.
if str(approval["answer"].get("value")).startswith("v1:"):
    approval["answer"]["value"] = "DEMO-maple-42"
if approval != {
    "pending": True,
    "allowed": True,
    "answer": {"status": "approved", "key": "wifi_password", "value": "DEMO-maple-42"},
    "replay": {"status": "denied"},
}:
    raise SystemExit("Unexpected secret approval or replay result")
views = {row["account"]: row["docs"] for row in rows}
expected = {"Dad": 1, "Mom": 2, "Dad after sharing": 2, "Lee": 1, "Harvey": 2}
if {name: len(docs) for name, docs in views.items()} != expected or len(rows) != len(expected):
    raise SystemExit("Unexpected demo accounts or document visibility")
if views["Lee"][0]["evidence"] or not any(doc["evidence"] for doc in views["Harvey"]):
    raise SystemExit("Unexpected project link visibility")
if views["Dad"][0]["files"] != ["home-policy.pdf"]:
    raise SystemExit("Missing household PDF")
if not any("滤芯" in doc["aliases"] for doc in views["Dad after sharing"]):
    raise SystemExit("Missing shared alias")
views["approval"] = approval["answer"]
data = json.dumps(views, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")
pdf = base64.b64encode((root.parent / "home-policy.pdf").read_bytes()).decode()
template = (root / "template.html").read_text()
sys.stdout.write(template.replace("__SAMPLE_PDF__", pdf).replace("__SNAPSHOTS__", data))
