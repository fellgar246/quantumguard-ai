"""Send a single approved job to the local TLS executor over its Unix socket."""

import json
import socket
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import BinaryIO, Literal, cast

from app.tls_evidence import TLSEvidence

TLSDenial = Literal[
    "authorization_inactive",
    "requester_not_permitted",
    "scope_mismatch",
    "address_policy",
    "resolution_unavailable",
]
TLSFailure = TLSDenial | Literal["invalid_tls_evidence", "tls_executor_unavailable"]
TLSResult = TLSEvidence | TLSFailure
_DIAL_PERMIT_SECONDS = 2.0


def read_message(stream: BinaryIO) -> object:
    message = stream.readline(4097)
    if not message.endswith(b"\n") or len(message) > 4096:
        raise ValueError("Invalid TLS executor response framing.")
    result: object = json.loads(message)
    return result


def execute_isolated_tls(
    socket_path: Path,
    request: dict[str, object],
    authorize_dial: Callable[[], AbstractContextManager[TLSDenial | None]],
) -> TLSResult:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(3.0)
            connection.connect(str(socket_path))
            with connection.makefile("rb") as stream:
                # Hold the live grant lock through DNS and the single numeric TCP dial.
                with authorize_dial() as denial:
                    if denial is not None:
                        return denial
                    expires_at = datetime.now(UTC) + timedelta(
                        seconds=_DIAL_PERMIT_SECONDS
                    )
                    expires_after = time.monotonic() + _DIAL_PERMIT_SECONDS
                    packet = json.dumps(
                        {**request, "dial_permit_expires_at": expires_at.isoformat()}
                    ).encode("ascii")
                    acknowledged = False
                    try:
                        connection.sendall(packet + b"\n")
                        reply = read_message(stream)
                        acknowledged = reply == {"state": "dial_finished"} or (
                            isinstance(reply, dict) and reply.get("state") == "blocked"
                        )
                    finally:
                        # An unacknowledged message may still be queued in the executor.
                        # Preserve the grant lock until the executor must reject that permit.
                        if not acknowledged:
                            time.sleep(max(0.0, expires_after - time.monotonic()))
                    if isinstance(reply, dict) and reply.get("state") == "blocked":
                        reason = reply.get("reason")
                        if reason in (
                            "authorization_inactive",
                            "scope_mismatch",
                            "address_policy",
                            "resolution_unavailable",
                        ):
                            return cast(TLSDenial, reason)
                        return "invalid_tls_evidence"
                    if reply != {"state": "dial_finished"}:
                        return "invalid_tls_evidence"

                reply = read_message(stream)
                if (
                    isinstance(reply, dict)
                    and reply.get("state") == "result"
                    and isinstance(reply.get("evidence"), dict)
                ):
                    return cast(TLSEvidence, reply["evidence"])
    except OSError:
        return "tls_executor_unavailable"
    except ValueError:
        return "invalid_tls_evidence"
    return "invalid_tls_evidence"
