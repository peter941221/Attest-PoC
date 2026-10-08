from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
import math
import os
from pathlib import Path, PurePosixPath
import select
import signal
import socket
import stat
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import httpx

from inference_service.sglang_client import complete
from zro_attest.http import read_request
from zro_attest.network_isolation import require_unprivileged_worker


ENVIRONMENT_KEYS = frozenset(("CUDA_HOME", "FLASHINFER_CUDA_ARCH_LIST", "CUDA_VISIBLE_DEVICES", "LD_LIBRARY_PATH", "TORCH_CUDA_ARCH_LIST", "OMP_NUM_THREADS"))


@dataclass(frozen=True)
class WorkerSettings:
    python_executable: str
    model_path: str
    worker_socket: str
    port: int = 30000
    startup_timeout: float = 180.0
    request_timeout: float = 120.0
    environment: tuple[tuple[str, str], ...] = ()

    @classmethod
    def from_dict(cls, value: Any) -> "WorkerSettings":
        required = {"python_executable", "model_path", "worker_socket"}
        optional = {"port", "startup_timeout", "request_timeout", "environment"}
        if not isinstance(value, dict) or not required <= set(value) or set(value) - required - optional:
            raise ValueError("Invalid supervised worker configuration")
        for name in required:
            path = value[name]
            if type(path) is not str or not path.startswith("/") or "\0" in path:
                raise ValueError("Worker paths must be absolute")
        if not value["worker_socket"].startswith("/run/") or len(os.fsencode(value["worker_socket"])) > 107:
            raise ValueError("Worker socket must fit the pathname Unix socket bound under /run")
        port = value.get("port", 30000)
        if type(port) is not int or not 1024 <= port <= 65535:
            raise ValueError("Invalid private loopback port")
        for name, default in (("startup_timeout", 180.0), ("request_timeout", 120.0)):
            timeout = value.get(name, default)
            if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 300:
                raise ValueError("Invalid worker deadline")
        environment = value.get("environment", {})
        if not isinstance(environment, dict) or set(environment) - ENVIRONMENT_KEYS or any(type(item) is not str or "\0" in item for item in environment.values()):
            raise ValueError("Worker environment must use the explicit allowlist")
        return cls(value["python_executable"], value["model_path"], value["worker_socket"], port, float(value.get("startup_timeout", 180)), float(value.get("request_timeout", 120)), tuple(sorted(environment.items())))

    def command(self) -> list[str]:
        return [self.python_executable, "-m", "sglang.launch_server", "--model-path", self.model_path,
                "--host", "127.0.0.1", "--port", str(self.port), "--disable-radix-cache",
                "--attention-backend", "torch_native", "--decode-attention-backend", "torch_native",
                "--prefill-attention-backend", "torch_native", "--sampling-backend", "pytorch",
                "--bf16-gemm-backend", "torch", "--cuda-graph-backend-decode", "disabled",
                "--cuda-graph-backend-prefill", "disabled", "--log-level", "error"]

    def child_environment(self) -> dict[str, str]:
        temporary = str(PurePosixPath(self.worker_socket).parent / "engine-cache")
        configured = dict(self.environment)
        cuda_home = configured.get("CUDA_HOME", "/usr/local/cuda-13.0")
        return {**configured, "CUDA_HOME":cuda_home, "FLASHINFER_CUDA_ARCH_LIST":configured.get("FLASHINFER_CUDA_ARCH_LIST", "12.0f"), "PATH":f"{cuda_home}/bin:{PurePosixPath(self.python_executable).parent}:/usr/bin:/bin", "HOME":temporary,
                "PYTHONDONTWRITEBYTECODE":"1", "HF_HUB_OFFLINE":"1", "TRANSFORMERS_OFFLINE":"1",
                "HF_HOME":temporary + "/huggingface", "TORCH_HOME":temporary + "/torch",
                "TORCH_EXTENSIONS_DIR":temporary + "/torch-extensions", "XDG_CACHE_HOME":temporary,
                "TORCHINDUCTOR_CACHE_DIR":temporary + "/torch-inductor", "TRITON_CACHE_DIR":temporary + "/triton",
                "FLASHINFER_WORKSPACE_BASE":temporary + "/flashinfer", "CUDA_CACHE_PATH":temporary + "/cuda",
                "SGLANG_ENABLE_HEALTH_ENDPOINT_GENERATION":"false"}


def load_settings(path: Path) -> WorkerSettings:
    with path.open("rb") as source:
        metadata = os.fstat(source.fileno())
        if not path.is_absolute() or metadata.st_uid != 0 or metadata.st_mode & 0o022 or not stat.S_ISREG(metadata.st_mode):
            raise ValueError("Worker configuration must be a protected root-owned regular file")
        contents = source.read(16385)
    if len(contents) > 16384:
        raise ValueError("Worker configuration exceeds capacity")
    from zro_attest.canonical import decode_json_object
    return WorkerSettings.from_dict(decode_json_object(contents, limit=16384))


def process_start_time(pid: int) -> int:
    return int(Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rsplit(") ", 1)[1].split()[19])


def process_tree(root_pid: int) -> set[int]:
    pending = [root_pid]
    owned: set[int] = set()
    while pending:
        pid = pending.pop()
        if pid in owned:
            continue
        try:
            tasks = list(Path(f"/proc/{pid}/task").iterdir())
        except FileNotFoundError:
            if pid == root_pid:
                raise
            continue
        owned.add(pid)
        if len(owned) > 1024:
            raise ValueError("Worker process tree exceeds capacity")
        for task in tasks:
            try:
                pending.extend(int(item) for item in (task / "children").read_text(encoding="ascii").split())
            except FileNotFoundError:
                continue
    return owned


def owns_loopback_listener(root_pid: int, port: int, namespace_inode: int) -> bool:
    table = Path(f"/proc/{root_pid}/net/tcp").read_text(encoding="ascii")
    inodes = {f"socket:[{fields[9]}]" for line in table.splitlines()[1:] if len(fields := line.split()) > 9 and fields[1] == f"0100007F:{port:04X}" and fields[3] == "0A"}
    found = False
    for pid in process_tree(root_pid):
        try:
            if Path(f"/proc/{pid}/ns/net").stat().st_ino != namespace_inode:
                raise ValueError("Engine escaped the private network namespace")
            require_unprivileged_worker(Path(f"/proc/{pid}/status"))
            for descriptor in Path(f"/proc/{pid}/fd").iterdir():
                try:
                    if os.readlink(descriptor) in inodes:
                        found = True
                except FileNotFoundError:
                    continue
        except FileNotFoundError:
            if pid == root_pid:
                raise
    return found


def refresh_owned_identities(root_pid: int, previous: dict[int, int]) -> dict[int, int]:
    tree = process_tree(root_pid)
    identities = {}
    for pid in set(previous) | tree:
        try:
            started = process_start_time(pid)
        except FileNotFoundError:
            if pid == root_pid:
                raise
            continue
        if pid in tree or previous.get(pid) == started:
            identities[pid] = started
    if len(identities) > 1024:
        raise ValueError("Worker cleanup ownership exceeds capacity")
    return identities


def signal_owned_process(pid: int, started: int, operation: int) -> None:
    try:
        descriptor = os.pidfd_open(pid)
        try:
            if process_start_time(pid) == started:
                signal.pidfd_send_signal(descriptor, operation)
        finally:
            os.close(descriptor)
    except (ProcessLookupError, FileNotFoundError):
        pass


class SupervisedEngine:
    def __init__(self, settings: WorkerSettings, isolation: dict[str, Any]) -> None:
        self.settings = settings
        self.isolation = isolation
        self.child: asyncio.subprocess.Process | None = None
        self.start_time: int | None = None
        self.pidfd: int | None = None
        self.owned_identities: dict[int, int] = {}
        self.client = httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=settings.request_timeout, limits=httpx.Limits(max_connections=1, max_keepalive_connections=1))
        self.busy = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.settings.port}"

    def require_ready(self) -> None:
        child = self.child
        if child is None or child.returncode is not None or self.pidfd is None:
            raise ValueError("Managed engine identity or listener ownership is unavailable")
        monitor = select.poll()
        monitor.register(self.pidfd, select.POLLIN)
        if monitor.poll(0) or process_start_time(child.pid) != self.start_time or not owns_loopback_listener(child.pid, self.settings.port, self.isolation["namespace_inode"]):
            raise ValueError("Managed engine identity or listener ownership is unavailable")
        self.owned_identities = refresh_owned_identities(child.pid, self.owned_identities)

    async def start(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", self.settings.port))
        if not Path(self.settings.python_executable).is_file() or not Path(self.settings.model_path).is_dir():
            raise ValueError("Managed engine executable or local model is unavailable")
        self.child = await asyncio.create_subprocess_exec(*self.settings.command(), env=self.settings.child_environment(), stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL, close_fds=True)
        self.pidfd = os.pidfd_open(self.child.pid)
        self.start_time = process_start_time(self.child.pid)
        self.owned_identities[self.child.pid] = self.start_time
        async with asyncio.timeout(self.settings.startup_timeout):
            while True:
                if self.child.returncode is not None:
                    raise ValueError("Managed engine exited during startup")
                try:
                    self.require_ready()
                    async with self.client.stream("GET", self.url + "/health", timeout=2) as response:
                        if response.status_code == 200:
                            return
                except (OSError, ValueError, httpx.HTTPError):
                    pass
                await asyncio.sleep(0.1)

    async def finish(self, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("stream", False) is not False or self.busy:
            raise ValueError("Only one non-streaming request is supported")
        self.busy = True
        try:
            self.require_ready()
            async with asyncio.timeout(self.settings.request_timeout):
                result = await complete(self.client, payload, base_url=self.url, model=self.settings.model_path, timeout=self.settings.request_timeout)
            self.require_ready()
            return result
        finally:
            self.busy = False

    async def close(self) -> None:
        child = self.child
        cleanup_failure = None
        try:
            if child is not None:
                identities = dict(self.owned_identities)
                try:
                    if child.returncode is None and self.start_time is not None and process_start_time(child.pid) == self.start_time:
                        identities = refresh_owned_identities(child.pid, identities)
                except FileNotFoundError:
                    pass
                except (OSError, ValueError) as error:
                    cleanup_failure = error
                if self.pidfd is not None:
                    try:
                        signal.pidfd_send_signal(self.pidfd, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                for pid, started in identities.items():
                    signal_owned_process(pid, started, signal.SIGTERM)
                try:
                    await asyncio.wait_for(child.wait(), timeout=5)
                except asyncio.TimeoutError:
                    if self.pidfd is not None:
                        try:
                            signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    elif child.returncode is None:
                        child.kill()
                    await asyncio.wait_for(child.wait(), timeout=5)
                for pid, started in identities.items():
                    signal_owned_process(pid, started, signal.SIGKILL)
        finally:
            if self.pidfd is not None:
                os.close(self.pidfd)
                self.pidfd = None
            await self.client.aclose()
        if cleanup_failure is not None:
            raise cleanup_failure


def create_worker_app(engine: SupervisedEngine) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            await engine.start()
            yield
        finally:
            await engine.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    request_active = False

    @app.get("/health")
    async def health() -> JSONResponse:
        try:
            engine.require_ready()
        except (OSError, ValueError):
            return JSONResponse({"error":{"code":"ENGINE_UNAVAILABLE"}}, status_code=503)
        return JSONResponse({"status":"ready", "transport":"pathname-unix", "mode":"worker-only"})

    @app.post("/v1/chat/completions")
    async def chat(request: Request) -> JSONResponse:
        nonlocal request_active
        if request_active:
            return JSONResponse({"error":{"code":"ENGINE_BUSY"}}, status_code=503)
        request_active = True
        try:
            payload = await read_request(request)
            result = await engine.finish(payload)
        except (OSError, ValueError, RuntimeError, TimeoutError, httpx.HTTPError):
            return JSONResponse({"error":{"code":"ENGINE_UNAVAILABLE"}}, status_code=503)
        finally:
            request_active = False
        return JSONResponse(result)

    return app
