import demistomock as demisto
from CommonServerPython import *
from MCPApiModule import *

import asyncio
import json
import math
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, UTC
from typing import Any

import httpx2
from mcp.client.client import Client as MCPClient
from mcp.client.streamable_http import streamable_http_client

COMMAND_PREFIX = "koat"
KOAT_MCP_URL = "https://mcp.koat.ai/mcp"
SERVER_NAME = "koat"
# KOAT's summary tools run an LLM over many documents and can take a minute or more; the
# default httpx read timeout (5 s) would cut them off.
HTTP_TIMEOUT = httpx2.Timeout(240.0, connect=15.0)


DOC_COUNT_RE = re.compile(r"Document count:\s*([\d,]+)", re.IGNORECASE)
MAX_WINDOW_DAYS = 31  # KOAT limits each query to a 31-day window
ELEVATED_RATIO = 1.5
MIN_SPIKE_DOCS = 10  # below this many recent documents, never call it a spike
MIN_SPIKE_THRESHOLD = 1.01  # a ratio at or below 1 would make every topic a spike
# Summaries are LLM output over web content. Markdown and HTML images are removed because
# rendering one fetches a URL chosen by whoever wrote the page.
IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)|<img\b[^>]*>", re.IGNORECASE)


def parse_doc_count(text: str) -> int:
    """Pull the number out of doc_count's "Document count: N" answer."""
    match = DOC_COUNT_RE.search(text or "")
    if not match:
        raise DemistoException(f"Could not read a document count from the KOAT response: {(text or '')[:200]}")
    return int(match.group(1).replace(",", ""))


def classify_chatter(
    recent: int, baseline: int, lookback_days: int, baseline_days: int, spike_threshold: float = 3.0
) -> dict[str, Any]:
    """Compare the recent daily rate of conversation with the baseline daily rate.

    SpikeRatio is None when there is no baseline (the ratio is undefined); RatioText always
    holds a readable form (for example "3.2x baseline" or "new topic, no baseline").

    Level: None (no recent documents), Normal, Elevated (>= 1.5x baseline), Spike
    (>= spike_threshold x baseline, and at least MIN_SPIKE_DOCS recent documents so a
    handful of posts is never called a spike). A topic with no baseline at all is a
    Spike when it has MIN_SPIKE_DOCS or more recent documents, otherwise Elevated.
    """
    recent_per_day = recent / lookback_days
    baseline_per_day = baseline / baseline_days
    ratio: float | None = None
    if recent == 0:
        level = "None"
        ratio_text = "no recent documents"
    elif baseline == 0:
        level = "Spike" if recent >= MIN_SPIKE_DOCS else "Elevated"
        ratio_text = "new topic, no baseline"
    else:
        ratio = recent_per_day / baseline_per_day
        ratio_text = f"{ratio:.1f}x baseline"
        if ratio >= spike_threshold and recent >= MIN_SPIKE_DOCS:
            level = "Spike"
        elif ratio >= ELEVATED_RATIO:
            level = "Elevated"
        else:
            level = "Normal"
    return {
        "RecentCount": recent,
        "BaselineCount": baseline,
        "RecentPerDay": round(recent_per_day, 2),
        "BaselinePerDay": round(baseline_per_day, 2),
        "SpikeRatio": round(ratio, 2) if ratio is not None else None,
        "RatioText": ratio_text,
        "Level": level,
        "LookbackDays": lookback_days,
        "BaselineDays": baseline_days,
        "SpikeThreshold": spike_threshold,
    }


def strip_images(text: str) -> str:
    return IMAGE_RE.sub("[image removed]", text)


def number_arg(args: dict[str, Any], name: str, default: Any, whole: bool = True) -> Any:
    """A numeric argument, or the default when it is empty. Raises a readable error for anything else."""
    raw = args.get(name)
    if raw in (None, ""):
        return default
    try:
        value = float(str(raw).strip())
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or (whole and value != int(value)):  # NaN, infinity, or a fraction where a whole number is needed
        raise DemistoException(f"{name} must be {'a whole number' if whole else 'a number'}, got {raw!r}.")
    return int(value) if whole else value


def _tool_text(result: Any) -> str:
    """Join the text blocks of an MCP tool result; raise on a tool error."""
    content = result.model_dump(mode="json").get("content", [])
    text = "\n".join(c.get("text", "") for c in content if isinstance(c, dict))
    if result.is_error:
        raise DemistoException(f"KOAT tool error: {text[:300]}")
    return text


class KoatClient(Client):
    """MCP client for the KOAT server.

    The shared `Client` is used as is, with the API key passed as the `X-Api-Key` custom
    header (see `main`). KOAT also lets `Authorization: Bearer <key>` through the MCP
    handshake, but only X-Api-Key is exchanged for a real session token, so with Bearer
    every tool call fails in the backend ("DecodeError: Not enough segments").

    The only difference is the HTTP read timeout, raised to 240 s: the shared client's
    default is 5 s, and KOAT's summary tools run an LLM over many documents and can take a
    minute or more.
    """

    @asynccontextmanager
    async def _get_session(self):
        headers = await self._resolve_headers()
        async with (
            httpx2.AsyncClient(headers=headers, verify=self.verify, timeout=HTTP_TIMEOUT) as http_client,
            MCPClient(streamable_http_client(url=self.base_url, http_client=http_client), mode="auto") as session,
        ):
            server_info = session.server_info
            yield session, server_info.name if server_info else ""

    async def _count(self, session: Any, query: str, from_date: str, to_date: str) -> int:
        result = await session.call_tool("doc_count", {"boolean_query": query, "from_date": from_date, "to_date": to_date})
        return parse_doc_count(_tool_text(result))

    async def chatter_check(
        self, query: str, lookback_days: int = 7, baseline_days: int = 23, spike_threshold: float = 3.0
    ) -> CommandResults:
        """Count recent and baseline conversation for a query and classify the change."""
        if not query:
            raise DemistoException("query is required.")
        for name, days in (("lookback_days", lookback_days), ("baseline_days", baseline_days)):
            if not 1 <= days <= MAX_WINDOW_DAYS:
                raise DemistoException(f"{name} must be between 1 and {MAX_WINDOW_DAYS} (KOAT limits each query to 31 days).")
        if spike_threshold < MIN_SPIKE_THRESHOLD:
            raise DemistoException("spike_threshold must be greater than 1.")
        now = datetime.now(UTC)
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        baseline_to = (now - timedelta(days=lookback_days)).strftime(fmt)
        baseline_from = (now - timedelta(days=lookback_days + baseline_days)).strftime(fmt)
        async with self._get_session() as (session, _):
            recent = await self._count(session, query, f"now-{lookback_days}d", "now")
            baseline = await self._count(session, query, baseline_from, baseline_to)
        chatter = {"Query": query, **classify_chatter(recent, baseline, lookback_days, baseline_days, spike_threshold)}
        readable = tableToMarkdown(
            "KOAT conversation check",
            chatter,
            headers=[
                "Query",
                "Level",
                "RecentCount",
                "BaselineCount",
                "RecentPerDay",
                "BaselinePerDay",
                "SpikeRatio",
                "RatioText",
            ],
        )
        return CommandResults(readable_output=readable, outputs_prefix="KOAT.Chatter", outputs_key_field="Query", outputs=chatter)

    async def context_summary(self, query: str, question: str = "", lookback_days: int = 7) -> CommandResults:
        """Ask KOAT what is being said about a query, with cited sources."""
        if not query:
            raise DemistoException("query is required.")
        if not 1 <= lookback_days <= MAX_WINDOW_DAYS:
            raise DemistoException(f"lookback_days must be between 1 and {MAX_WINDOW_DAYS}.")
        question = question or (
            f"What is being said about {query}? Cover exploitation claims, proof-of-concept availability, "
            "targeted sectors, reported victims, vendor advisories and patch status."
        )
        async with self._get_session() as (session, _):
            result = await session.call_tool(
                "media_summary",
                {
                    "question": question,
                    "boolean_query": query,
                    "from_date": f"now-{lookback_days}d",
                    "to_date": "now",
                    "format": "markdown",  # default is "json" (structured themes); markdown carries the source links
                },
            )
        text = _tool_text(result)
        try:  # KOAT returns {"output": "<markdown>", "metadata": {...}}
            text = json.loads(text).get("output", text)
        except (ValueError, AttributeError):
            pass
        text = strip_images(text)
        return CommandResults(
            readable_output=text,
            outputs_prefix="KOAT.Summary",
            outputs_key_field="Query",
            outputs={"Query": query, "Question": question, "Text": text},
        )


def error_message(root_msg: str) -> str:
    """KOAT answers 404 to the MCP handshake when the API key is wrong; say so instead of just "Not Found"."""
    if "Not Found" in root_msg:
        return f"{root_msg}\nKOAT did not accept the request. Check that the API key is correct and has not expired."
    return root_msg


def validate_required_params(base_url: str, token: str) -> None:
    if not base_url:
        raise ValueError("Server URL must be provided.")
    if not token:
        raise ValueError("API Key is required.")


async def main() -> None:
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    client = None
    try:
        # The URL is preset (hidden parameter); fall back to the constant if a platform omits it.
        base_url = params.get("base_url") or KOAT_MCP_URL
        token = params.get("token", {}).get("password")

        validate_required_params(base_url, token)

        client = KoatClient(
            base_url=base_url,
            auth_type=AuthMethods.NO_AUTHORIZATION,
            command_prefix=COMMAND_PREFIX,
            custom_headers={"X-Api-Key": token},
            verify=True,  # KOAT always serves a valid certificate
        )
        demisto.debug(f"Command being called is {command}")

        if command == "test-module":
            result = await client.test_connection()
            return_results(result)

        elif command == "list-tools":
            result = await client.list_tools(SERVER_NAME)
            return_results(result)

        elif command == "call-tool":
            result = await client.call_tool(args["name"], args.get("arguments", ""))
            return_results(result)

        elif command == f"{COMMAND_PREFIX}-chatter-check":
            result = await client.chatter_check(
                args.get("query", ""),
                number_arg(args, "lookback_days", 7),
                number_arg(args, "baseline_days", 23),
                number_arg(args, "spike_threshold", 3.0, whole=False),
            )
            return_results(result)

        elif command == f"{COMMAND_PREFIX}-context-summary":
            result = await client.context_summary(
                args.get("query", ""), args.get("question", ""), number_arg(args, "lookback_days", 7)
            )
            return_results(result)

        elif command == f"{COMMAND_PREFIX}-auth-test":
            result = await client.test_connection(auth_test=True)
            return_results(result)

        else:
            raise NotImplementedError(f"Command {command} is not implemented")

    except Exception as eg:
        root_msg = error_message(extract_root_error_message(eg))
        return_error(f"Failed to execute {command} command.\nError:\n{root_msg}")

    finally:
        if client:
            demisto.debug(f"Closing client connection for {command}")
            await client.close()


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    asyncio.run(main())
