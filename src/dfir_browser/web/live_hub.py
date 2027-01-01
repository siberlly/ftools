"""Shared per-session SSE event pump for the Live Investigation Workspace."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

logger = logging.getLogger("dfir_browser.web.live")


class LiveEventHub:
    """One DB polling task per active session, fanned out to all SSE subscribers.

    MCP and Web may run in separate processes; SQLite WAL is the source of truth.
    Multiple active browser tabs share the same polling task per session.
    """

    def __init__(self, live_service, poll_interval: float = 0.4) -> None:
        self.live = live_service
        self.poll_interval = poll_interval
        self._sessions: dict[str, dict[str, Any]] = {}

    async def subscribe(
        self, session_id: str, *, after_seq: int = 0
    ) -> asyncio.Queue:
        state = self._sessions.get(session_id)
        if state is None or state.get("task") is None or state["task"].done():
            state = {
                "subscribers": set(),
                "last_seq": max(0, int(after_seq)),
                "task": None,
            }
            self._sessions[session_id] = state
        queue: asyncio.Queue = asyncio.Queue(maxsize=1000)
        state["subscribers"].add(queue)
        if state["task"] is None or state["task"].done():
            state["task"] = asyncio.create_task(self._pump(session_id))
        return queue

    async def unsubscribe(self, session_id: str, queue: asyncio.Queue) -> None:
        state = self._sessions.get(session_id)
        if state is None:
            return
        state["subscribers"].discard(queue)
        if not state["subscribers"]:
            task = state.get("task")
            if task is not None and not task.done():
                task.cancel()
            self._sessions.pop(session_id, None)

    async def _pump(self, session_id: str) -> None:
        state = self._sessions.get(session_id)
        if state is None:
            return
        try:
            while state["subscribers"]:
                try:
                    self.live.refresh_jobs(session_id)
                except Exception as exc:  # noqa: BLE001 - stream must stay alive
                    logger.debug("live job refresh for %s failed: %s", session_id, exc)
                try:
                    events = self.live.store.list_events(
                        session_id,
                        after_seq=state["last_seq"],
                        limit=200,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("live event poll for %s failed: %s", session_id, exc)
                    events = []
                for event in events:
                    seq = int(event.get("seq") or 0)
                    if seq <= state["last_seq"]:
                        continue
                    state["last_seq"] = seq
                    for queue in list(state["subscribers"]):
                        try:
                            queue.put_nowait(event)
                        except asyncio.QueueFull:
                            logger.warning(
                                "dropping live event for slow subscriber on %s", session_id
                            )
                await asyncio.sleep(self.poll_interval)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning("live event pump for %s stopped: %s", session_id, exc)
        finally:
            current = self._sessions.get(session_id)
            if current is state:
                state["task"] = None
