"""Unified ntfy notification client supporting default/high/urgent priorities and tags."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal, Protocol

import httpx

from amberindex.config import NtfyConfig

Priority = Literal["min", "low", "default", "high", "urgent"]


@dataclass(frozen=True, slots=True)
class NotificationMessage:
    message: str
    title: str | None = None
    priority: Priority = "default"
    tags: tuple[str, ...] = field(default_factory=tuple)


class Notifier(Protocol):
    def send(
        self,
        message: str,
        *,
        title: str | None = None,
        priority: Priority = "default",
        tags: Sequence[str] = (),
    ) -> None: ...


class NtfyNotifier:
    """HTTP client posting status & alert messages to a self-hosted ntfy server."""

    def __init__(
        self,
        config: NtfyConfig,
        *,
        http_client: httpx.Client | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.config = config
        self._http_client = http_client
        self._timeout = timeout_seconds

    def send(
        self,
        message: str,
        *,
        title: str | None = None,
        priority: Priority = "default",
        tags: Sequence[str] = (),
    ) -> None:
        if not self.config.enabled:
            return

        url = f"{self.config.url.rstrip('/')}/{self.config.topic.lstrip('/')}"
        headers: dict[str, str] = {"Priority": priority}
        if title:
            headers["Title"] = title
        if tags:
            headers["Tags"] = ",".join(tags)
        if self.config.token:
            headers["Authorization"] = f"Bearer {self.config.token}"

        if self._http_client is not None:
            resp = self._http_client.post(
                url, content=message.encode("utf-8"), headers=headers, timeout=self._timeout
            )
        else:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.post(url, content=message.encode("utf-8"), headers=headers)
        resp.raise_for_status()


class RecordingNotifier:
    """In-memory notifier recording every emitted alert for deterministic testing."""

    def __init__(self) -> None:
        self.messages: list[NotificationMessage] = []

    def send(
        self,
        message: str,
        *,
        title: str | None = None,
        priority: Priority = "default",
        tags: Sequence[str] = (),
    ) -> None:
        self.messages.append(
            NotificationMessage(
                message=message,
                title=title,
                priority=priority,
                tags=tuple(tags),
            )
        )
