import ipaddress
import logging
import socket
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)


def is_safe_webhook_url(url: str) -> bool:
    """Allow only public HTTPS endpoints to prevent SSRF."""
    try:
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname:
            return False

        hostname = parsed.hostname.lower()
        if hostname in ("localhost", "127.0.0.1", "::1"):
            return False

        # Resolve DNS and block private, loopback, or cloud-metadata IP ranges
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
            ):
                return False
        return True
    except (ValueError, socket.gaierror):
        return False


def send_critical_alert(
    *,
    webhook_url: str,
    server_name: str,
    environment: str,
    review_id: int,
    risk_level: str,
    diff_summary: dict[str, Any],
) -> None:
    if not is_safe_webhook_url(webhook_url):
        logger.warning("Blocked unsafe webhook URL for review #%s", review_id)
        return

    added = ", ".join(diff_summary.get("added_tools", [])) or "None"
    modified = ", ".join(diff_summary.get("modified_tools", [])) or "None"

    payload = {
        "text": (
            f"🚨 *MCP Guard — {risk_level.upper()} Risk Change Detected*\n"
            f"• *Server:* `{server_name}` ({environment})\n"
            f"• *Review ID:* #{review_id}\n"
            f"• *Added tools:* {added}\n"
            f"• *Modified tools:* {modified}\n"
            f"Action required: Review and approve/reject in your MCP Guard dashboard."
        ),
        "event": "mcp.critical_change",
        "review_id": review_id,
        "server_name": server_name,
        "environment": environment,
        "risk_level": risk_level,
        "diff_summary": diff_summary,
    }

    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.post(webhook_url, json=payload)
            resp.raise_for_status()
    except httpx.HTTPError as exc:
        logger.warning("Webhook delivery failed for review #%s: %s", review_id, exc)