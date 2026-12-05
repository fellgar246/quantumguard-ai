"""Run a pinned scanner image through the trusted local Docker runner."""

import io
import json
import re
import socket
import struct
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from time import monotonic
from typing import Any
from urllib.parse import urlencode

from app.scan_worker import ScanLease
from app.scanner_contract import MAX_REPORT_BYTES

SCANNER_ARGS = [
    "scan",
    "--path",
    "/snapshot",
    "--format",
    "json",
    "--output",
    "-",
    "--timeout",
    "120s",
]
MEMORY_LIMIT = 192 << 20
MAX_ARCHIVE_BYTES = 28 << 20
MAX_SNAPSHOT_BYTES = 20 << 20
MAX_FILE_BYTES = 1 << 20
MAX_ENTRIES = 4096
ENGINE_TIMEOUT = 3
RUNNER_DEADLINE = 125
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
PATH_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")


class RunnerError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ScanOutput:
    exit_code: int
    report: bytes


class DockerConnection(HTTPConnection):
    def __init__(self, socket_path: Path) -> None:
        super().__init__("localhost", timeout=ENGINE_TIMEOUT)
        self.socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(ENGINE_TIMEOUT)
        self.sock.connect(str(self.socket_path))


def manifest_digest(entries: Mapping[str, str | None]) -> str:
    """Hash sorted relative paths and SHA-256 file bytes. A null hash denotes a directory."""
    manifest = json.dumps(sorted(entries.items()), separators=(",", ":")).encode()
    return f"sha256:{sha256(manifest).hexdigest()}"


def verify_snapshot(archive: bytes, expected_digest: str) -> None:
    entries: dict[str, str | None] = {}
    total = 0
    root_seen = False
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as files:
            for member in files:
                name = member.name
                if name == "snapshot" and member.isdir() and not root_seen:
                    root_seen = True
                    continue
                path = name.removeprefix("snapshot/")
                segments = path.split("/")
                if (
                    path == name
                    or path in entries
                    or len(entries) >= MAX_ENTRIES
                    or len(segments) > 33
                    or any(not PATH_SEGMENT.fullmatch(segment) for segment in segments)
                ):
                    raise RunnerError("snapshot_mismatch")
                if member.isdir():
                    entries[path] = None
                    continue
                if (
                    member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE}
                    or member.sparse is not None
                    or not 0 <= member.size <= MAX_FILE_BYTES
                ):
                    raise RunnerError("snapshot_mismatch")
                total += member.size
                if total > MAX_SNAPSHOT_BYTES:
                    raise RunnerError("snapshot_mismatch")
                stream = files.extractfile(member)
                if stream is None:
                    raise RunnerError("snapshot_mismatch")
                with stream:
                    content = stream.read()
                if len(content) != member.size:
                    raise RunnerError("snapshot_mismatch")
                entries[path] = sha256(content).hexdigest()
    except (OSError, ValueError, tarfile.TarError) as error:
        raise RunnerError("snapshot_mismatch") from error
    if not root_seen or manifest_digest(entries) != expected_digest:
        raise RunnerError("snapshot_mismatch")


class DockerScanRunner:
    """A trusted runner may use Docker. It never forwards the socket to the scanner."""

    def __init__(self, socket_path: Path) -> None:
        self.socket_path = socket_path

    def prepare(self, lease: ScanLease, image: str, expected_digest: str) -> str:
        if not DIGEST.fullmatch(image) or not DIGEST.fullmatch(expected_digest):
            raise RunnerError("snapshot_unavailable")
        path = f"/containers/create?{urlencode({'name': self._name(lease)})}"
        config = {
            "Image": image,
            "Entrypoint": ["/quantumguard"],
            "Cmd": SCANNER_ARGS,
            "User": "65532:65532",
            "WorkingDir": "/",
            "Env": [],
            "Tty": False,
            "Healthcheck": {"Test": ["NONE"]},
            "Labels": self._labels(lease),
            "HostConfig": {
                "NetworkMode": "none",
                "ReadonlyRootfs": True,
                "Privileged": False,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "NanoCpus": 1_000_000_000,
                "Memory": MEMORY_LIMIT,
                "MemorySwap": MEMORY_LIMIT,
                "PidsLimit": 64,
                "LogConfig": {
                    "Type": "json-file",
                    "Config": {"max-size": "12m", "max-file": "1"},
                },
            },
        }
        _, body = self._request("POST", path, allowed=(201,), body=config)
        container_id = self._json(body).get("Id")
        if not isinstance(container_id, str) or not CONTAINER_ID.fullmatch(
            container_id
        ):
            raise RunnerError("runner_unavailable")
        inspected = self.inspect(container_id)
        self._verify_policy(inspected, image, lease)
        status, archive = self._request(
            "GET",
            f"/containers/{container_id}/archive?path=/snapshot",
            allowed=(200, 404),
            max_bytes=MAX_ARCHIVE_BYTES,
            overflow_code="snapshot_mismatch",
        )
        if status == 404:
            raise RunnerError("snapshot_unavailable")
        verify_snapshot(archive, expected_digest)
        return container_id

    def start(self, container_id: str) -> None:
        if not CONTAINER_ID.fullmatch(container_id):
            raise RunnerError("runner_unavailable")
        self._request("POST", f"/containers/{container_id}/start", allowed=(204,))

    def poll(self, container_id: str, started_at: float) -> ScanOutput | None:
        if monotonic() - started_at >= RUNNER_DEADLINE - ENGINE_TIMEOUT:
            raise RunnerError("scanner_failed")
        state = self.inspect(container_id)["State"]
        if state["Status"] == "running":
            return None
        if state["Status"] != "exited":
            raise RunnerError("runner_interrupted")
        exit_code = state["ExitCode"]
        if exit_code not in (0, 3):
            return ScanOutput(exit_code, b"")
        _, data = self._request(
            "GET",
            f"/containers/{container_id}/logs?stdout=1&stderr=0",
            allowed=(200,),
            max_bytes=MAX_REPORT_BYTES + (1 << 20),
            overflow_code="invalid_report",
        )
        report = bytearray()
        cursor = 0
        while cursor < len(data):
            if len(data) - cursor < 8:
                raise RunnerError("invalid_report")
            stream, count = struct.unpack_from("!B3xI", data, cursor)
            cursor += 8
            if (
                stream != 1
                or count > len(data) - cursor
                or len(report) + count > MAX_REPORT_BYTES
            ):
                raise RunnerError("invalid_report")
            report.extend(data[cursor : cursor + count])
            cursor += count
        return ScanOutput(exit_code, bytes(report))

    def fence(self, lease: ScanLease) -> bool:
        """Remove only the matching attempt. A missing attempt is already stopped."""
        name = self._name(lease)
        try:
            status, data = self._request(
                "GET", f"/containers/{name}/json", allowed=(200, 404)
            )
            if status == 404:
                return True
            inspected = self._json(data)
            container_id = inspected.get("Id")
            if (
                not isinstance(container_id, str)
                or not CONTAINER_ID.fullmatch(container_id)
                or not self._matches_labels(inspected, lease)
            ):
                return False
            self._request(
                "DELETE", f"/containers/{container_id}?force=1", allowed=(204, 404)
            )
            return True
        except RunnerError:
            return False

    def inspect(self, container_id: str) -> dict[str, Any]:
        if not CONTAINER_ID.fullmatch(container_id):
            raise RunnerError("runner_unavailable")
        _, data = self._request(
            "GET", f"/containers/{container_id}/json", allowed=(200,)
        )
        return self._json(data)

    def _verify_policy(
        self, inspected: dict[str, Any], image: str, lease: ScanLease
    ) -> None:
        host, config, state = (
            inspected["HostConfig"],
            inspected["Config"],
            inspected["State"],
        )
        # A scratch container may receive only the daemon's standard PATH.
        env = config["Env"] or []
        env_is_safe = not env or (len(env) == 1 and env[0].startswith("PATH="))
        if not (
            inspected["Image"] == image
            and state["Status"] == "created"
            and self._matches_labels(inspected, lease)
            and not inspected["Mounts"]
            and config["User"] == "65532:65532"
            and not config["Tty"]
            and config["Entrypoint"] == ["/quantumguard"]
            and config["Cmd"] == SCANNER_ARGS
            and env_is_safe
        ):
            raise RunnerError("runner_unavailable")
        if not (
            host["NetworkMode"] == "none"
            and host["ReadonlyRootfs"]
            and not host["Privileged"]
            and not host["CapAdd"]
            and host["CapDrop"] == ["ALL"]
            and host["SecurityOpt"] == ["no-new-privileges:true"]
            and host["PidsLimit"] == 64
            and host["Memory"] == host["MemorySwap"] == MEMORY_LIMIT
            and host["NanoCpus"] == 1_000_000_000
        ):
            raise RunnerError("runner_unavailable")

    @staticmethod
    def _name(lease: ScanLease) -> str:
        return f"qg-scan-{lease.organization_id.hex}-{lease.scan_id.hex}-{lease.attempt_id.hex}"

    @staticmethod
    def _labels(lease: ScanLease) -> dict[str, str]:
        return {
            "quantumguard.scan-attempt": str(lease.attempt_id),
            "quantumguard.scan-job": str(lease.scan_id),
            "quantumguard.organization": str(lease.organization_id),
        }

    def _matches_labels(self, inspected: dict[str, Any], lease: ScanLease) -> bool:
        labels = inspected["Config"]["Labels"] or {}
        return all(
            labels.get(key) == value for key, value in self._labels(lease).items()
        )

    @staticmethod
    def _json(data: bytes) -> dict[str, Any]:
        try:
            value = json.loads(data)
        except (ValueError, UnicodeError) as error:
            raise RunnerError("runner_unavailable") from error
        if not isinstance(value, dict):
            raise RunnerError("runner_unavailable")
        return value

    def _request(
        self,
        method: str,
        path: str,
        *,
        allowed: tuple[int, ...],
        body: object = None,
        max_bytes: int = 1 << 20,
        overflow_code: str = "runner_unavailable",
    ) -> tuple[int, bytes]:
        connection = DockerConnection(self.socket_path)
        try:
            connection.request(
                method,
                "/v1.47" + path,
                None if body is None else json.dumps(body),
                {"Content-Type": "application/json"} if body is not None else {},
            )
            with connection.getresponse() as response:
                if response.status not in allowed:
                    raise RunnerError("runner_unavailable")
                data = response.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise RunnerError(overflow_code)
                return response.status, data
        except (OSError, HTTPException) as error:
            raise RunnerError("runner_unavailable") from error
        finally:
            connection.close()
