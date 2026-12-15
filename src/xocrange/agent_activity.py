"""ADR 0025: recent agent tool calls (C1 `xoc-agent`) for the platform page.

The host observer reads the SIEM store read-only and publishes the last calls to the platform's
observation volume. Only the receipt fields travel (time, role, tool, decision, code, skill, module,
receipt id); arguments and results stay as hashes in the store and are not published.
"""
from datetime import datetime, timezone
import json
import sqlite3
from pathlib import Path

SCHEMA = "xoc.agent-activity-view/0.1.0"
FIELDS = ("role", "tool", "decision", "code", "skill", "module", "mode", "receipt")


def recent(store=Path('/var/lib/xocrange/siem'), limit=300):
    path = Path(store)/'events.sqlite3'
    value = {"schema_version": SCHEMA, "observed_at": datetime.now(timezone.utc).isoformat(), "records": []}
    if not path.is_file():
        return value
    db = sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True, timeout=2)
    try:
        rows = db.execute("SELECT event FROM events WHERE producer='xoc-agent' ORDER BY observed DESC, id LIMIT ?",
                          (max(1, min(int(limit), 1000)),)).fetchall()
    finally:
        db.close()
    for (raw,) in reversed(rows):
        try:
            event = json.loads(raw)
            agent = event["agent"]
            record = {"at": event.get("timestamp") or event.get("observed_at")}
            record.update({k: agent[k] for k in FIELDS if isinstance(agent.get(k), str)})
        except (ValueError, KeyError, TypeError):
            continue
        value["records"].append(record)
    return value
