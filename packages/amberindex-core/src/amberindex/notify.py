"""Unified ntfy notification client supporting default/high/urgent priorities and tags."""

from __future__ import annotations

import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal, Protocol

import httpx

from amberindex.config import NtfyConfig, PrivacyRuntimeConfig
from amberindex.desensitize import build_desensitizer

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
        desensitize_remote: bool = True,
        custom_redact_patterns: Sequence[str] = (),
        privacy_config: PrivacyRuntimeConfig | None = None,
    ) -> None:
        self.config = config
        self._http_client = http_client
        self._owned_client: httpx.Client | None = None
        self._client_lock = threading.Lock()
        self._timeout = timeout_seconds
        self._desensitize_remote = desensitize_remote
        self._custom_redact_patterns = tuple(custom_redact_patterns)
        self._privacy_config = privacy_config
        # Lazy-initialized ONLY if `config.locality == "remote"` so local CLI/workers stay light
        self._desensitizer = None

    def _get_client(self) -> httpx.Client:
        if self._http_client is not None:
            return self._http_client
        with self._client_lock:
            if self._owned_client is None:
                self._owned_client = httpx.Client(timeout=self._timeout)
            return self._owned_client

    def close(self) -> None:
        with self._client_lock:
            if self._owned_client is not None:
                self._owned_client.close()
                self._owned_client = None

    def _get_desensitizer(self):
        if self._desensitizer is None:
            self._desensitizer = build_desensitizer(
                self._custom_redact_patterns, privacy_config=self._privacy_config
            )
        return self._desensitizer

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

        out_message = message
        out_title = title
        if self.config.locality == "remote" and self._desensitize_remote:
            desensitizer = self._get_desensitizer()
            out_message = desensitizer.desensitize_text(out_message)
            if out_title:
                out_title = desensitizer.desensitize_text(out_title)

        url = f"{self.config.url.rstrip('/')}/{self.config.topic.lstrip('/')}"
        # Strip CR/LF from HTTP header values to prevent header injection / httpx protocol errors
        safe_priority = priority.replace("\r", " ").replace("\n", " ").strip()
        headers: dict[str, str] = {"Priority": safe_priority}
        if out_title:
            headers["Title"] = out_title.replace("\r", " ").replace("\n", " ").strip()[:256]
        if tags:
            clean_tags = [
                t.replace("\r", "").replace("\n", "").strip() for t in tags if t.strip()
            ]
            if clean_tags:
                headers["Tags"] = ",".join(clean_tags)
        if self.config.token:
            headers["Authorization"] = f"Bearer {self.config.token}"

        client = self._get_client()
        resp = client.post(
            url,
            content=out_message.encode("utf-8"),
            headers=headers,
            timeout=self._timeout,
        )
        resp.raise_for_status()


class NullNotifier:
    """No-op `Notifier` implementation used when alerts are disabled (`provider: 'null'`)."""

    def send(
        self,
        message: str,
        *,
        title: str | None = None,
        priority: Priority = "default",
        tags: Sequence[str] = (),
    ) -> None:
        return None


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
