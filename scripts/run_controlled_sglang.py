from __future__ import annotations

import os
import importlib.metadata
from pathlib import Path
import sys

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from inference_service.controlled_worker import SupervisedEngine, create_worker_app, load_settings
from zro_attest.network_isolation import inspect_network_isolation, require_unprivileged_worker


def main() -> int:
    import uvicorn
    require_unprivileged_worker()
    isolation = inspect_network_isolation(int(os.environ["ZRO_HOST_NETNS_INODE"]))
    settings = load_settings(Path(os.environ["ZRO_WORKER_CONFIG"]))
    if os.path.abspath(settings.python_executable) != os.path.abspath(sys.executable) or importlib.metadata.version("sglang") != "0.5.19":
        raise ValueError("Front end and managed engine must use the same pinned SGLang 0.5.19 interpreter")
    engine = SupervisedEngine(settings, isolation)
    uvicorn.run(create_worker_app(engine), uds=settings.worker_socket, workers=1, access_log=False, log_level="critical", timeout_keep_alive=5, h11_max_incomplete_event_size=65536, limit_concurrency=2, backlog=4, timeout_graceful_shutdown=10)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
