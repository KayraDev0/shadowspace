"""Remembers, for one investigation, the `address:port` pairs that cannot be connected to.

Many names often share one address. Once the TCP connection to it was refused, or timed
out twice, trying again for every other name would only cost time. A single timeout is
not enough: busy servers drop connection requests. A port that did connect is never given
up on. Skipping applies to failures only: each name is still asked with its own SNI and
`Host`.

Only failures of the TCP connection itself count. A TLS or HTTP failure may concern one
name only, so it says nothing about the port.
"""

from collections.abc import Iterator
from enum import StrEnum

# Connecting only; reading and the TLS handshake have their own, longer limits.
CONNECT_TIMEOUT_S = 5.0
_MAX_CHAIN = 10
_TIMEOUTS_TO_GIVE_UP = 2
_DROPPED = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError)
# Types of the HTTP and TLS libraries. Not `PoolTimeout`: that one is our own queue.
_DROPPED_NAMES = frozenset(
    {
        "ConnectTimeout",
        "ReadTimeout",
        "WriteTimeout",
        "RemoteProtocolError",
        "EndOfStream",
        "BrokenResourceError",
        "SSLEOFError",
    }
)


class PortState(StrEnum):
    REFUSED = "refused"
    NO_ANSWER = "no_answer"


class PortUnavailableError(OSError):
    def __init__(self, state: PortState) -> None:
        super().__init__(state.value)
        self.state = state


class PortCache:
    def __init__(self) -> None:
        self._states: dict[tuple[str, int], PortState] = {}
        self._timeouts: dict[tuple[str, int], int] = {}
        self._open: set[tuple[str, int]] = set()
        # Names whose reset HTTPS connection was retried with the smaller ClientHello;
        # their later connections use it straight away.
        self.classic_hosts: set[str] = set()

    def get(self, address: str, port: int) -> PortState | None:
        return self._states.get((address, port))

    def mark(self, address: str, port: int, state: PortState) -> None:
        key = (address, port)
        if key in self._open:
            return
        if state is PortState.NO_ANSWER:
            self._timeouts[key] = self._timeouts.get(key, 0) + 1
            if self._timeouts[key] < _TIMEOUTS_TO_GIVE_UP:
                return
        self._states[key] = state

    def mark_open(self, address: str, port: int) -> None:
        self._open.add((address, port))
        self._states.pop((address, port), None)


def _causes(error: BaseException) -> Iterator[BaseException]:
    """`error` and what it wraps: libraries bury the socket error."""
    pending: list[BaseException] = [error]
    for _ in range(_MAX_CHAIN):
        if not pending:
            break
        current = pending.pop()
        yield current
        if isinstance(current, BaseExceptionGroup):
            pending.extend(current.exceptions)
        pending.extend(c for c in (current.__cause__, current.__context__) if c is not None)


def connect_failure(error: BaseException) -> PortState | None:
    """What a failed TCP connect says about the port; None when it says nothing."""
    for current in _causes(error):
        if isinstance(current, ConnectionRefusedError):
            return PortState.REFUSED
        # `ConnectTimeout` is the HTTP library's own timeout type.
        if isinstance(current, TimeoutError) or type(current).__name__ == "ConnectTimeout":
            return PortState.NO_ANSWER
    return None


_RESET = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)
_RESET_NAMES = frozenset(
    {"RemoteProtocolError", "EndOfStream", "BrokenResourceError", "SSLEOFError"}
)


def was_reset(error: BaseException) -> bool:
    """The connection was reset or cut off. Unlike `was_dropped`, silence does not count."""
    return any(
        isinstance(current, _RESET) or type(current).__name__ in _RESET_NAMES
        for current in _causes(error)
    )


def was_dropped(error: BaseException) -> bool:
    """The server reset, cut off or ignored a connection: a sign of too many at once.

    A refused port or a TLS alert is an answer, and so does not count.
    """
    return any(
        isinstance(current, _DROPPED) or type(current).__name__ in _DROPPED_NAMES
        for current in _causes(error)
    )
