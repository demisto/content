"""ORCAPOT Threat Intel integration for Cortex XSOAR.

Feeds (the public AI-bot feed and, with an API token, the organisation IOC feed)
plus single-IP enrichment, all built against integrations/API-CONTRACT.md.
"""
import ipaddress
from typing import Any

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403
from CommonServerUserPython import *  # noqa: F401,F403

VENDOR = "ORCAPOT"
MAX_INDICATORS_PER_BATCH = 2000

# Map an organisation feed display label -> API path segment.
ORG_FEED_PATHS = {
    "Organisation - all pots": "all",
    "Organisation - clone": "clone",
    "Organisation - embedded": "embedded",
    "Organisation - marketplace": "marketplace",
}
AIBOT_FEED_LABEL = "AI-bot feed (public)"

# Verdict -> DBotScore.
VERDICT_TO_DBOT = {
    "malicious": Common.DBotScore.BAD,
    "suspicious": Common.DBotScore.SUSPICIOUS,
    "clean": Common.DBotScore.GOOD,
    "unknown": Common.DBotScore.NONE,
}


class Client(BaseClient):
    """HTTP client for the ORCAPOT public API."""

    def __init__(self, base_url: str, token: str | None, verify: bool, proxy: bool):
        super().__init__(base_url=base_url, verify=verify, proxy=proxy)
        self._token = token

    def _token_headers(self) -> dict:
        return {"X-API-Token": self._token} if self._token else {}

    def aibot_feed(self) -> list[str]:
        """Public, token-free AI-bot feed -> list of IPv4 strings."""
        text = self._http_request(
            "GET", "/api/v1/public/aibot", resp_type="text",
            headers={"Accept": "text/plain"},
        )
        return _parse_ip_lines(text)

    def org_feed(self, path: str, hours: str, aibot_only: bool) -> list[str]:
        """Token-gated organisation IOC feed -> list of IPv4 strings."""
        if not self._token:
            raise DemistoException(
                "An API token is required for the organisation feeds. "
                "Remove the organisation feeds or add a token in the instance settings."
            )
        params = {"hours": hours, "size": 10000}
        if aibot_only:
            params["aibot"] = "only"
        text = self._http_request(
            "GET", f"/api/v1/{path}", params=params, resp_type="text",
            headers={**self._token_headers(), "Accept": "text/plain"},
        )
        return _parse_ip_lines(text)

    def enrich_ip(self, ip: str) -> dict:
        """Enrich a single IP. Uses the token endpoint when a token is set."""
        if self._token:
            return self._http_request(
                "GET", f"/api/v1/ip/{ip}",
                headers={**self._token_headers(), "Accept": "application/json"},
                ok_codes=(200, 400, 401, 404),
            )
        return self._http_request(
            "GET", f"/api/v1/public/ip/{ip}",
            headers={"Accept": "application/json"},
            ok_codes=(200, 400, 404),
        )


def _parse_ip_lines(text: str) -> list[str]:
    out: list[str] = []
    for line in (text or "").splitlines():
        ip = line.strip()
        if not ip:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        out.append(ip)
    return out


def _selected_sources(params: dict) -> list[str]:
    raw = params.get("feed_sources") or [AIBOT_FEED_LABEL]
    return argToList(raw)


def _collect_feed(client: Client, params: dict) -> list[dict[str, Any]]:
    """Return a de-duplicated list of {'value', 'source'} across selected feeds."""
    hours = str(params.get("feed_hours") or "24")
    aibot_only = argToBoolean(params.get("feed_aibot_only") or False)
    seen: dict[str, str] = {}
    for source in _selected_sources(params):
        if source == AIBOT_FEED_LABEL:
            ips, tag = client.aibot_feed(), "ai-bot"
        elif source in ORG_FEED_PATHS:
            ips = client.org_feed(ORG_FEED_PATHS[source], hours, aibot_only)
            tag = "organisation"
        else:
            continue
        for ip in ips:
            # First source that sees an IP owns its tag; AI-bot wins if listed first.
            seen.setdefault(ip, tag)
    return [{"value": ip, "source_tag": tag} for ip, tag in seen.items()]


def build_indicators(items: list[dict], feed_tags: list, tlp_color: str | None) -> list[dict]:
    indicators = []
    for item in items:
        value = item["value"]
        tags = list(feed_tags) + ["ORCAPOT", item["source_tag"]]
        fields: dict[str, Any] = {
            "tags": tags,
            "service": VENDOR,
            "description": f"Seen by ORCAPOT deception traps ({item['source_tag']}).",
        }
        if tlp_color:
            fields["trafficlightprotocol"] = tlp_color
        indicators.append({
            "value": value,
            "type": FeedIndicatorType.IP,
            "service": VENDOR,
            "fields": fields,
            "rawJSON": {"value": value, "type": FeedIndicatorType.IP, "source": item["source_tag"]},
        })
    return indicators


def test_module(client: Client, params: dict) -> str:
    # The public feed is always reachable; validate it regardless of token.
    client.aibot_feed()
    # If org feeds are selected, a token is mandatory — surface that now.
    sources = _selected_sources(params)
    if any(s in ORG_FEED_PATHS for s in sources) and not client._token:
        return "The selected organisation feeds require an API token. Add one or select only the AI-bot feed."
    if client._token:
        # Cheap token check: 1-hour all-pots feed.
        client.org_feed("all", "1", False)
    return "ok"


def get_indicators_command(client: Client, params: dict, args: dict) -> CommandResults:
    limit = arg_to_number(args.get("limit")) or 50
    items = _collect_feed(client, params)[:limit]
    indicators = build_indicators(items, argToList(params.get("feedTags")), params.get("tlp_color"))
    hr = tableToMarkdown(
        f"ORCAPOT indicators (showing {len(indicators)})",
        [{"Value": i["value"], "Type": i["type"], "Tags": ", ".join(i["fields"]["tags"])} for i in indicators],
        headers=["Value", "Type", "Tags"],
    )
    return CommandResults(readable_output=hr, raw_response=indicators)


def fetch_indicators_command(client: Client, params: dict) -> None:
    items = _collect_feed(client, params)
    indicators = build_indicators(items, argToList(params.get("feedTags")), params.get("tlp_color"))
    for chunk in batch(indicators, batch_size=MAX_INDICATORS_PER_BATCH):
        demisto.createIndicators(chunk)
    demisto.debug(f"ORCAPOT: created {len(indicators)} indicators")


def ip_command(client: Client, args: dict, reliability: str) -> list[CommandResults]:
    ips = argToList(args.get("ip"))
    if not ips:
        raise DemistoException("No IP addresses supplied to the ip command.")
    results: list[CommandResults] = []
    for ip in ips:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise DemistoException(f"'{ip}' is not a valid IP address.")
        data = client.enrich_ip(ip)
        if not isinstance(data, dict) or data.get("error") or data.get("http_status"):
            results.append(CommandResults(
                readable_output=f"ORCAPOT: no data for {ip}.",
                indicator=Common.IP(
                    ip=ip,
                    dbot_score=Common.DBotScore(ip, DBotScoreType.IP, VENDOR, Common.DBotScore.NONE, reliability=reliability),
                ),
            ))
            continue
        verdict = (data.get("verdict") or "unknown").lower()
        score = VERDICT_TO_DBOT.get(verdict, Common.DBotScore.NONE)
        desc_bits = []
        if data.get("ai_bot"):
            desc_bits.append("AI-bot")
        if data.get("in_aibot_feed"):
            desc_bits.append("in public AI-bot feed")
        for flag in ("tor", "vpn", "proxy", "datacenter"):
            if data.get(flag):
                desc_bits.append(flag)
        if data.get("hit_your_pots"):
            desc_bits.append(f"hit your traps x{data.get('pot_hits', 0)}")
        dbot = Common.DBotScore(
            indicator=ip, indicator_type=DBotScoreType.IP, integration_name=VENDOR,
            score=score, reliability=reliability,
            malicious_description=", ".join(desc_bits) or None,
        )
        ip_indicator = Common.IP(
            ip=ip,
            asn=str(data["asn"]) if data.get("asn") is not None else None,
            geo_country=data.get("country"),
            organization_name=data.get("as_org"),
            dbot_score=dbot,
        )
        table = {
            "IP": ip,
            "Verdict": verdict,
            "Score (0-10)": data.get("score"),
            "AI bot": data.get("ai_bot"),
            "In AI-bot feed": data.get("in_aibot_feed"),
            "Classification": ", ".join(data.get("classification") or []),
            "ASN": data.get("asn"),
            "AS org": data.get("as_org"),
            "Country": data.get("country"),
            "First seen": data.get("first_seen"),
            "Last seen": data.get("last_seen"),
        }
        if "hit_your_pots" in data:
            table["Hit your traps"] = data.get("hit_your_pots")
            table["Requests to your traps"] = data.get("pot_hits")
            table["ATT&CK techniques"] = ", ".join(data.get("techniques") or [])
        results.append(CommandResults(
            outputs_prefix="ORCAPOT.IP",
            outputs_key_field="ip",
            outputs=data,
            indicator=ip_indicator,
            readable_output=tableToMarkdown(f"ORCAPOT IP enrichment: {ip}", table),
            raw_response=data,
        ))
    return results


def main() -> None:
    params = demisto.params()
    command = demisto.command()
    base_url = (params.get("url") or "https://orcapot.com").rstrip("/")
    token = (params.get("credentials") or {}).get("password") or None
    verify = not params.get("insecure", False)
    proxy = params.get("proxy", False)
    reliability = params.get("feedReliability") or DBotScoreReliability.B

    demisto.debug(f"ORCAPOT command: {command}")
    try:
        client = Client(base_url=base_url, token=token, verify=verify, proxy=proxy)
        if command == "test-module":
            return_results(test_module(client, params))
        elif command == "fetch-indicators":
            fetch_indicators_command(client, params)
        elif command == "orcapot-get-indicators":
            return_results(get_indicators_command(client, params, demisto.args()))
        elif command == "ip":
            if DBotScoreReliability.is_valid_type(reliability):
                reliability = DBotScoreReliability.get_dbot_score_reliability_from_str(reliability)
            return_results(ip_command(client, demisto.args(), reliability))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as exc:  # noqa: BLE001
        return_error(f"Failed to execute {command}. Error: {exc}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
