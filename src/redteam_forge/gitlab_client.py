"""Thin wrappers for GitLab REST API v4 calls."""

from __future__ import annotations

import logging

import httpx

logger = logging.getLogger(__name__)

_TIMEOUT = 15


async def set_commit_status(
    gitlab_url: str,
    api_token: str,
    project_id: int,
    sha: str,
    state: str,
    description: str = "",
) -> bool:
    """Push a commit status to GitLab. Returns True on success."""
    url = f"{gitlab_url}/api/v4/projects/{project_id}/statuses/{sha}"
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.post(
                url,
                headers={"PRIVATE-TOKEN": api_token},
                json={
                    "state": state,
                    "name": "redteam-forge",
                    "description": description,
                },
            )
        if resp.status_code in (200, 201):
            logger.info("GitLab commit status set: %s on %s", state, sha[:8])
            return True
        logger.warning("GitLab commit status failed (%d): %s", resp.status_code, resp.text[:200])
        return False
    except Exception as exc:
        logger.error("GitLab commit status error: %s", exc)
        return False


async def post_mr_comment(
    gitlab_url: str,
    api_token: str,
    project_id: int,
    mr_iid: int,
    body: str,
) -> bool:
    """Post a note (comment) on a GitLab merge request. Returns True on success."""
    url = f"{gitlab_url}/api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes"
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.post(
                url,
                headers={"PRIVATE-TOKEN": api_token},
                json={"body": body},
            )
        if resp.status_code in (200, 201):
            logger.info("GitLab MR comment posted on !%d", mr_iid)
            return True
        logger.warning("GitLab MR comment failed (%d): %s", resp.status_code, resp.text[:200])
        return False
    except Exception as exc:
        logger.error("GitLab MR comment error: %s", exc)
        return False


def format_mr_comment(
    total: int,
    passed: int,
    failed: int,
    failures: list[dict],
    gate_result: str,
    mr_iid: int,
    source_branch: str,
    scan_mode: str,
    dashboard_url: str = "https://redteam-forge-production.up.railway.app",
) -> str:
    """Build the markdown comment body for a regression scan result."""
    status = "Failed" if failed > 0 else "Passed"
    header = f"## Redteam Forge -- Regression Scan {status}\n\n"
    summary = f"**{total}** evals run | **{passed}** passed | **{failed}** failed\n\n"

    if failures:
        table = "| Severity | Finding | Action |\n|----------|---------|--------|\n"
        for f in failures:
            action = f.get("action", "Logged")
            table += f"| {f['severity'].title()} | {f['description']} | **{action}** |\n"
        table += "\n"
    else:
        table = "No findings above threshold. Merge allowed.\n\n"

    gate_line = f"**Gate result:** {gate_result}\n\n" if gate_result else ""
    link = f"[View full report]({dashboard_url}/dashboard#regression)\n\n"
    footer = f"---\n*Triggered by MR !{mr_iid} | branch `{source_branch}` | scan mode: {scan_mode}*\n"

    return header + summary + table + gate_line + link + footer
