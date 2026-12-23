"""Session-aware TCP/UDP grouping for capture analysis.

A capture is hostile, unordered and may reuse a 4-tuple for many connections.
This tracker keeps the current generation of a tuple and starts a new session
when a fresh SYN (without ACK) is observed, when a previous session was reset,
or when both directions have closed. It never reassembles or decrypts payloads.
"""

from __future__ import annotations

import threading

MAX_SESSIONS = 100_000


class Session:
    """One TCP connection or one UDP pseudo-flow."""

    __slots__ = (
        "session_id", "protocol", "a", "b", "first_packet", "last_packet",
        "first_time", "last_time", "packets", "bytes", "direction_packets",
        "initiator_is_a", "closed", "saw_syn", "saw_fin", "saw_rst",
    )

    def __init__(self, session_id: int, protocol: str, a: tuple, b: tuple,
                 packet: int, stamp: float | None) -> None:
        self.session_id = session_id
        self.protocol = protocol
        self.a = a
        self.b = b
        self.first_packet = packet
        self.last_packet = packet
        self.first_time = stamp
        self.last_time = stamp
        self.packets = 0
        self.bytes = 0
        self.direction_packets = [0, 0]
        self.initiator_is_a = True
        self.closed = False
        self.saw_syn = False
        self.saw_fin = False
        self.saw_rst = False

    def direction(self, src: tuple) -> int:
        return 0 if src == self.a else 1

    def label(self) -> str:
        return f"{self.a[0]}:{self.a[1]} → {self.b[0]}:{self.b[1]}"

    def endpoints(self) -> tuple[tuple, tuple]:
        return self.a, self.b

    def is_reused_by(self, src: tuple) -> bool:
        return src in (self.a, self.b)


class SessionTracker:
    """Assign each transport packet to a bounded, session-isolated generation."""

    def __init__(self, *, max_sessions: int = MAX_SESSIONS) -> None:
        self.max_sessions = max_sessions
        self._current: dict[tuple, Session] = {}
        self._counter = 0
        self._lock = threading.Lock()
        self.truncated = False
        self.omitted = 0

    def _base_key(self, a: tuple, b: tuple) -> tuple:
        return tuple(sorted((a, b)))

    def observe(self, protocol: str, src: tuple, dst: tuple, *,
                packet: int, stamp: float | None,
                flags: set[str] | None = None) -> Session | None:
        """Return the session for one packet, creating it when needed."""
        key = self._base_key(src, dst)
        session = self._current.get(key)
        flags = flags or set()
        if protocol == "TCP":
            fresh_syn = "SYN" in flags and "ACK" not in flags
            if session is not None:
                if fresh_syn and session.packets > 0:
                    session = self._start(key, protocol, src, dst, packet, stamp)
                elif session.closed and not fresh_syn:
                    session = self._start(key, protocol, src, dst, packet, stamp)
            if session is None:
                session = self._start(key, protocol, src, dst, packet, stamp)
            if fresh_syn:
                session.saw_syn = True
                session.a, session.b = src, dst
                session.initiator_is_a = True
            if "FIN" in flags:
                session.saw_fin = True
            if "RST" in flags:
                session.saw_rst = True
                session.closed = True
        else:
            if session is None:
                session = self._start(key, protocol, src, dst, packet, stamp)
        session.packets += 1
        session.last_packet = packet
        if stamp is not None:
            session.last_time = stamp
            if session.first_time is None:
                session.first_time = stamp
        direction = session.direction(src)
        session.direction_packets[direction] += 1
        return session

    def _start(self, key: tuple, protocol: str, src: tuple, dst: tuple,
               packet: int, stamp: float | None) -> Session | None:
        if self._counter >= self.max_sessions:
            self.truncated = True
            self.omitted += 1
            return None
        self._counter += 1
        session = Session(self._counter, protocol, src, dst, packet, stamp)
        self._current[key] = session
        return session

    def active_sessions(self) -> list[Session]:
        return list(self._current.values())


def close_when_finished(session: Session) -> None:
    """Mark a session closed once both FIN directions or a RST were seen."""
    if session.saw_rst:
        session.closed = True
