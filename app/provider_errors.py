"""Failure handling shared by the APNs and FCM clients."""
from __future__ import annotations

import httpx


class ProviderResponseError(RuntimeError):
    """Provider response violated the JSON contract required for delivery."""


def post_with_retry(client: httpx.Client, url: str, *, headers: dict, json: dict) -> httpx.Response:
    """POST, repeated once when the provider closed the connection under it.

    APNs and FCM may end a kept-alive connection at any moment, which fails
    every request in flight on it. Nextcloud never resends a failed push, so
    the notification would be lost. The provider may already have accepted the
    first attempt; a repeated notification is the lesser harm.
    """
    try:
        return client.post(url, headers=headers, json=json)
    except (httpx.ProtocolError, httpx.ConnectError):
        return client.post(url, headers=headers, json=json)
