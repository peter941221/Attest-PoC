from __future__ import annotations

import json
import platform
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from audit_harness.event_source import probe_linux_event_sources


def main() -> int:
    if platform.system() != "Linux":
        print(json.dumps({"platform": platform.system(), "status": "LINUX_REQUIRED"}, sort_keys=True))
        return 2
    statuses = [status.as_dict() for status in probe_linux_event_sources()]
    print(json.dumps({"platform": "Linux", "event_sources": statuses, "privileges_changed": False}, sort_keys=True, indent=2))
    return 0 if any(status["available"] for status in statuses) else 2


if __name__ == "__main__":
    raise SystemExit(main())
