import httpx


def send_risk_alert(
    webhook_url: str,
    server_name: str,
    risk_level: str,
    review_id: int,
    diff_summary: dict,
    base_url: str = "https://mcp-guard-amber.vercel.app",
) -> None:
    """Send a Slack-compatible webhook alert for high/critical MCP manifest changes."""
    if not webhook_url:
        return

    added = diff_summary.get("added_tools") or []
    removed = diff_summary.get("removed_tools") or []
    modified = diff_summary.get("modified_tools") or []

    summary_lines = [
        f"*Server:* `{server_name}`",
        f"*Risk Level:* `{risk_level.upper()}`",
        f"*Changes:* +{len(added)} added | ~{len(modified)} modified | -{len(removed)} removed",
    ]
    if added:
        summary_lines.append(f"*Added Tools:* {', '.join(f'`{t}`' for t in added)}")
    if modified:
        summary_lines.append(f"*Modified Tools:* {', '.join(f'`{t}`' for t in modified)}")
    if removed:
        summary_lines.append(f"*Removed Tools:* {', '.join(f'`{t}`' for t in removed)}")

    review_link = f"{base_url.rstrip('/')}/reviews/{review_id}"
    payload = {
        "text": f"🚨 MCP Guard Alert: {risk_level.upper()} risk detected on {server_name}",
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"🚨 MCP Guard: {risk_level.upper()} Risk Detected",
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "\n".join(summary_lines),
                },
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Inspect Review"},
                        "url": review_link,
                        "style": "danger",
                    }
                ],
            },
        ],
    }

    try:
        with httpx.Client(timeout=5.0) as client:
            client.post(webhook_url, json=payload)
    except httpx.HTTPError as exc:
        print(f"Webhook alert failed for {server_name}: {exc}", flush=True)