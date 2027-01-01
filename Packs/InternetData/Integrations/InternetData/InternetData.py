import ipaddress
import re
from typing import Any

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

INTEGRATION_NAME = "InternetData"
USER_AGENT = "internetdata-xsoar/1.0.1"
# An AS answer lists every prefix, peer and neighbor, thousands of rows for a large network: the context keeps
# their counts, and the raw response keeps the lists. hosted_domains is reverse_asn under its old name.
ASN_LISTS = ("prefixes", "peers", "upstreams", "downstreams", "reverse_asn", "hosted_domains")
AS_NUMBER = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)

# The detections an address answer can carry, in the order the War Room shows them. An anonymizer scores the
# address Suspicious; the rest only tag it.
SUSPICIOUS = (
    ("vpn", "VPN"),
    ("tor", "Tor"),
    ("resproxy", "Residential proxy"),
    ("dcproxy", "Datacenter proxy"),
    ("mobproxy", "Mobile proxy"),
    ("ispproxy", "ISP proxy"),
    ("pubproxy", "Public proxy"),
)
INFORMATIONAL = (
    ("relay", "Privacy relay"),
    ("hosting", "Hosting"),
    ("cdn", "CDN"),
    ("bot", "Bot"),
)
# A privacy relay's exits are shared by its users and often answer the proxy flags too. A relay counts as a relay
# alone, so those flags show but never score it.
NOT_FOR_RELAYS = ("resproxy", "dcproxy", "mobproxy", "ispproxy", "pubproxy")
# Flags a key's plan may leave out of the answer. A missing one was never checked, so it must not read as clean.
UNCHECKED_FLAGS = ("vpn", "resproxy", "dcproxy", "mobproxy", "ispproxy", "pubproxy", "hosting", "cdn", "bot")


class Client(BaseClient):
    """Calls the InternetData API with the key in a header, never in the URL, where it would end up in logs."""

    def __init__(self, base_url: str, api_key: str, verify: bool, proxy: bool, reliability: str):
        headers = {"X-Api-Key": api_key, "User-Agent": USER_AGENT, "Accept": "application/json"}
        super().__init__(base_url=base_url, verify=verify, proxy=proxy, headers=headers)
        self.reliability = reliability

    def get(self, path: str) -> dict[str, Any]:
        data = self._http_request("GET", url_suffix=path, error_handler=raise_api_error)
        if not isinstance(data, dict):
            raise DemistoException("The InternetData API returned a response that is not a JSON object.")
        if data.get("cap_reached") is True:
            raise DemistoException("Your InternetData organization has used its quota, so the lookup was refused.")
        return data


def raise_api_error(response: requests.Response) -> None:
    try:
        body = response.json()
    except ValueError:
        body = None
    message = body.get("error") if isinstance(body, dict) else None
    if response.status_code == 401:
        raise DemistoException("InternetData rejected the API key. Check the key in the instance settings.")
    if response.status_code == 429:
        # The API names a wait on its limit per minute alone. A used-up quota has none.
        wait = response.headers.get("Retry-After")
        if wait:
            seconds = f"{wait} seconds" if wait.isdigit() else "a minute"
            raise DemistoException(f"This API key is over its rate limit at InternetData. Try again in {seconds}.")
        raise DemistoException(
            "Your InternetData organization has used its quota, so the lookup was refused. Lookups resume when the quota resets."
        )
    raise DemistoException(f"InternetData API error {response.status_code}: {message or response.reason}")


def test_module(client: Client) -> str:
    # The entitlement checks the key and spends no lookup.
    client.get("api/v1/entitlement")
    return "ok"


def detections(raw: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Returns the suspicious detections and the informational ones, each as its display name."""
    suspicious = [name for flag, name in SUSPICIOUS if raw.get(f"is_{flag}") is True]
    informational = [name for flag, name in INFORMATIONAL if raw.get(f"is_{flag}") is True]
    return suspicious, informational


def scores_suspicious(raw: dict[str, Any]) -> bool:
    relay = raw.get("is_relay") is True
    return any(raw.get(f"is_{flag}") is True and not (relay and flag in NOT_FOR_RELAYS) for flag, _ in SUSPICIOUS)


def provider(raw: dict[str, Any], flag: str) -> str:
    detail = raw.get(flag)
    if not isinstance(detail, dict):
        return ""
    return detail.get("provider_name") or detail.get("provider") or ""


def venue(raw: dict[str, Any]) -> str:
    """The venue the address's network serves (an airport, a hotel, a campus) and its kind, where the plan answers it."""
    if raw.get("is_place") is not True:
        return ""
    place = raw.get("place")
    if not isinstance(place, dict) or not place.get("name"):
        return "Yes (the key's plan doesn't name it)"
    kind = (place.get("category") or "").replace("_", " ")
    return f"{place['name']} ({kind})" if kind else place["name"]


def ip_result(client: Client, ip: str, raw: dict[str, Any]) -> CommandResults:
    suspicious, informational = detections(raw)
    partial = any(raw.get(f"is_{flag}") is None for flag in UNCHECKED_FLAGS)
    location = raw.get("location") or {}
    asn = raw.get("asn") or {}
    company = raw.get("company") or {}
    abuse = raw.get("abuse") or {}
    vpn_provider = provider(raw, "vpn")

    score = Common.DBotScore.SUSPICIOUS if scores_suspicious(raw) else Common.DBotScore.NONE
    dbot_score = Common.DBotScore(
        indicator=ip,
        indicator_type=DBotScoreType.IP,
        integration_name=INTEGRATION_NAME,
        score=score,
        reliability=DBotScoreReliability.get_dbot_score_reliability_from_str(client.reliability),
    )
    city = ", ".join(part for part in (location.get("city"), location.get("region"), location.get("country_name")) if part)
    indicator = Common.IP(
        ip=ip,
        dbot_score=dbot_score,
        asn=f"AS{asn['asn']}" if asn.get("asn") else None,
        as_owner=asn.get("name") or None,
        hostname=raw.get("hostname") or None,
        geo_country=location.get("country") or None,
        geo_description=city or None,
        geo_latitude=str(location["latitude"]) if location.get("latitude") is not None else None,
        geo_longitude=str(location["longitude"]) if location.get("longitude") is not None else None,
        region=location.get("region") or None,
        organization_name=company.get("name") or None,
        organization_type=company.get("type") or None,
        registrar_abuse_name=abuse.get("name") or None,
        registrar_abuse_email=abuse.get("email") or None,
        registrar_abuse_phone=abuse.get("phone") or None,
        registrar_abuse_network=abuse.get("network") or None,
        tags=[name.lower() for name in suspicious + informational],
    )
    summary = {
        "IP": ip,
        "Detections": ", ".join(suspicious + informational) or ("None (partial)" if partial else "None"),
        "VPN provider": vpn_provider or None,
        "Country": location.get("country_name"),
        "City": location.get("city"),
        "Place": venue(raw) or None,
        "ASN": f"AS{asn['asn']}" if asn.get("asn") else None,
        "AS owner": asn.get("name"),
        "Company": company.get("name"),
        "Abuse contact": abuse.get("email"),
        "Hostname": raw.get("hostname") or None,
    }
    readable = tableToMarkdown(f"InternetData results for {ip}", summary, headers=list(summary), removeNull=True)
    if partial:
        readable += (
            "\nThis key's plan leaves out the VPN, proxy and hosting checks, so an address with none detected may still be one.\n"
        )
    return CommandResults(
        outputs_prefix="InternetData.IP",
        outputs_key_field="ip",
        outputs=raw,
        raw_response=raw,
        readable_output=readable,
        indicator=indicator,
    )


def ip_command(client: Client, args: dict[str, Any]) -> list[CommandResults]:
    ips = argToList(args.get("ip"))
    if not ips:
        raise ValueError("Give at least one IP address.")
    results = []
    for value in ips:
        try:
            ip = ipaddress.ip_address(value.strip())
        except ValueError:
            raise ValueError(f"{value} is not a valid IP address.")
        if not ip.is_global:
            results.append(CommandResults(readable_output=f"{ip} is a private or reserved address, so it wasn't looked up."))
            continue
        results.append(ip_result(client, str(ip), client.get(str(ip))))
    return results


def asn_lookup_command(client: Client, args: dict[str, Any]) -> CommandResults:
    value = str(args.get("asn") or "").replace(" ", "")
    match = AS_NUMBER.match(value)
    if not match:
        raise ValueError(f"{value or 'An empty value'} is not an AS number, such as AS15169 or 15169.")
    raw = client.get(f"asn/{match.group(1)}")
    summary = {
        "ASN": f"AS{raw.get('asn')}",
        "Name": raw.get("name"),
        "Country": raw.get("country"),
        "Registry": raw.get("registry"),
        "Allocated": raw.get("allocated"),
        "Domain": raw.get("domain"),
    }
    return CommandResults(
        outputs_prefix="InternetData.ASN",
        outputs_key_field="asn",
        outputs={key: value for key, value in raw.items() if key not in ASN_LISTS},
        raw_response=raw,
        readable_output=tableToMarkdown(
            f"InternetData results for AS{raw.get('asn')}", summary, headers=list(summary), removeNull=True
        ),
    )


def domain_lookup_command(client: Client, args: dict[str, Any]) -> CommandResults:
    domain = str(args.get("domain") or "").strip().lower().rstrip(".")
    if not domain or "/" in domain or "." not in domain:
        raise ValueError(f"{domain or 'An empty value'} is not a domain name, such as example.com.")
    raw = client.get(f"domain/{domain}")
    records = [name for name in ("a", "aaaa", "mx", "ns", "cname") if raw.get(f"has_{name}") is True]
    summary = {
        "Domain": raw.get("domain"),
        "Registered": raw.get("is_registered"),
        "DNS records": ", ".join(record.upper() for record in records) or "None",
    }
    return CommandResults(
        outputs_prefix="InternetData.Domain",
        outputs_key_field="domain",
        outputs=raw,
        raw_response=raw,
        readable_output=tableToMarkdown(f"InternetData results for {domain}", summary, headers=list(summary), removeNull=True),
    )


def main() -> None:  # pragma: no cover
    params = demisto.params()
    command = demisto.command()
    api_key = (params.get("credentials") or {}).get("password", "").strip()
    reliability = params.get("integrationReliability") or DBotScoreReliability.C
    try:
        if not api_key:
            raise DemistoException("Enter your InternetData API key in the instance settings.")
        if not DBotScoreReliability.is_valid_type(reliability):
            raise DemistoException("Choose a valid Source Reliability in the instance settings.")
        client = Client(
            base_url=(params.get("url") or "https://api.internetdata.io").rstrip("/") + "/",
            api_key=api_key,
            verify=not argToBoolean(params.get("insecure", False)),
            proxy=argToBoolean(params.get("proxy", False)),
            reliability=reliability,
        )
        args = demisto.args()
        if command == "test-module":
            return_results(test_module(client))
        elif command == "ip":
            return_results(ip_command(client, args))
        elif command == "internetdata-asn-lookup":
            return_results(asn_lookup_command(client, args))
        elif command == "internetdata-domain-lookup":
            return_results(domain_lookup_command(client, args))
        else:
            raise NotImplementedError(f"{command} is not implemented.")
    except Exception as e:
        return_error(f"Failed to run {command}: {e}", error=e)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
