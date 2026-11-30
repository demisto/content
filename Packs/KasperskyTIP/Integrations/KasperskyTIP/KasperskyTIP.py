"""Kaspersky Threat Intelligence Portal (TIP) integration.

Unified Cortex XSOAR integration for the Kaspersky Threat Intelligence Portal.
Combines two capabilities behind one instance and one API token:

1. Threat Lookup (enrichment) — reputation + verbose lookups for file hashes,
   IP addresses, domains and URLs, producing a DBotScore from the Kaspersky
   "Zone" verdict colour.

2. Digital Footprint Intelligence (DFI) — fetches DFI threat notifications into
   XSOAR as incidents (``fetch-incidents``).

DFI endpoint notes
------------------
The DFI ``get_list`` endpoint only supports ``date_start`` / ``date_end``, so
every notification is fetched and then tagged with its category and risk as
XSOAR labels for analysts to filter/triage downstream (nothing is silently
dropped client-side).

The DFI API returns a bare JSON array of notification objects (not wrapped in a
``return_data`` / ``publications`` envelope). Notable quirks handled here:

* ``date`` is a Unix-epoch integer (seconds).
* ``category`` is camelCase (e.g. ``compromisedAccount``), not title-case.
* ``risk`` can be ``NA`` in addition to the Critical / High / Medium / Low /
  Info severity levels.

Endpoints:
    Threat Lookup   https://tip.kaspersky.com/Help/api/apis/tip-threat-lookup-api
    DFI             https://tip.kaspersky.com/Help/api/apis/tip-investigation-api
"""

import json
import time
import traceback
from typing import Any, Dict, List, Optional, Tuple
import dateparser

# --- Threat Lookup configuration -------------------------------------------

# Sections per indicator type, restricted to the "Fast" (<10s) response-time
# group so enrichment never stalls a playbook. Long/Standard sections
# (SimilarFiles, FilesDownloadedFromIp, RelatedObjects, hostSimilarDomains ...)
# are intentionally omitted from the default set.
HASH_SECTIONS = "Zone,FileGeneralInfo,DetectionsInfo,FileNames,FilePaths,ExploitedVulnerabilities,DataFeeds,TTPs"
IP_SECTIONS = "Zone,IpGeneralInfo,IpWhoIs,IpDnsResolutions,HostedUrls,IpSpamInfo,IpPhishingInfo,DataFeeds"
DOMAIN_SECTIONS = "Zone,DomainGeneralInfo,DomainWhoIsInfo,DomainDnsResolutions,Subdomains,UrlReferrals,DataFeeds"
URL_SECTIONS = "Zone,UrlGeneralInfo,UrlDomainWhoIs,UrlReferrals,UrlPhishingInfo,UrlSpamInfo,DataFeeds"

# Kaspersky Zone colour -> DBotScore. Grey = "not trusted"/suspicious.
ZONE_DBOT_MAP = {
    "Red": Common.DBotScore.BAD,
    "Yellow": Common.DBotScore.SUSPICIOUS,
    "Grey": Common.DBotScore.SUSPICIOUS,
    "Green": Common.DBotScore.GOOD,
}

VERDICT = {
    Common.DBotScore.BAD: "Malicious",
    Common.DBotScore.SUSPICIOUS: "Suspicious",
    Common.DBotScore.GOOD: "Good",
    Common.DBotScore.NONE: "Unknown",
}


# --- DFI configuration -----------------------------------------------------

DEFAULT_FIRST_FETCH_DAYS = 7
THREATS_ENDPOINT = "/dfi/threats/get_list"

# camelCase (API) -> human-readable category names.
CATEGORY_LABELS = {
    "aptVictim": "APT victim",
    "botnetTracking": "Botnet tracking",
    "compromisedAccount": "Compromised account",
    "compromisedResource": "Compromised resource",
    "darknet": "Darknet",
    "defacement": "Defacement",
    "employeeEmailAddress": "Employee email address",
    "externalPerimeter": "External perimeter",
    "leakage": "Leakage",
    "malware": "Malware",
    "pastebinEntries": "Pastebin entries",
    "pdnsRecord": "pDNS record",
    "person": "Person",
    "supplyChain": "Supply chain",
    "surfaceWeb": "Surface web",
    "vulnerability": "Vulnerability",
}

SEVERITY_MAP = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "Info": 0,
    "NA": 1,
}


# === === === === === === === === === === === === === === ===
# CLIENT
# === === === === === === === === === === === === === === ===

class Client(BaseClient):
    def __init__(self, base_url: str, api_token: str, verify: bool = True,
                 proxy: bool = False, timeout: int = 60):
        headers = {
            "Authorization": f"Bearer {api_token}",
            "Accept": "application/json",
        }
        super().__init__(base_url=base_url, verify=verify, proxy=proxy,
                         headers=headers, timeout=timeout)

    # -- Threat Lookup ------------------------------------------------------

    def lookup(self, endpoint: str, sections: str, count: int = 10) -> dict:
        """GET a Threat Lookup endpoint.

        A 404 (Kaspersky has no data for the object) is a normal "unknown"
        result, not an error. Every other non-2xx is raised.
        """
        params: Dict[str, Any] = {"count": count}
        if sections:
            params["sections"] = sections
        resp = self._http_request("GET", endpoint, params=params, resp_type="response")
        if resp.status_code == 404:
            return {}
        if resp.status_code == 451:
            raise DemistoException(
                "Kaspersky TIP: Terms and Conditions not accepted. Accept them at "
                "https://tip.kaspersky.com before using the API."
            )
        if resp.status_code == 402:
            raise DemistoException("Kaspersky TIP: license expired (Payment Required).")
        if resp.status_code >= 500:
            raise DemistoException(f"Kaspersky TIP: server error ({resp.status_code}).")
        try:
            return resp.json()
        except ValueError:
            raise DemistoException(f"Kaspersky TIP: non-JSON response: {resp.text[:500]}")

    # -- DFI ----------------------------------------------------------------

    def get_threats(self, date_start: Optional[int] = None,
                    date_end: Optional[int] = None) -> List[Dict[str, Any]]:
        """Fetch DFI threat notifications, optionally date-bounded.

        Returns a list of notification dicts. Handles the bare-array response
        as well as a ``return_data.publications`` envelope.

        Kaspersky's DFI ``get_list`` honors ``date_start``/``date_end`` as JSON
        BODY fields in practice (the OpenAPI declares them ``in: query`` but the
        official curl examples POST with ``Content-Length: 0`` and no query
        string). We send them in the POST JSON body and also filter client-side
        as a safety net so an over-broad API response never leaks out-of-window
        threats.
        """
        body: Dict[str, Any] = {}
        if date_start is not None:
            body["date_start"] = int(date_start)
        if date_end is not None:
            body["date_end"] = int(date_end)

        resp = self._http_request(
            method="POST",
            url_suffix=THREATS_ENDPOINT,
            json_data=body,
        )

        if isinstance(resp, list):
            return resp
        if isinstance(resp, dict):
            return_data = resp.get("return_data") or resp
            if isinstance(return_data, list):
                return return_data
            if isinstance(return_data, dict):
                pubs = return_data.get("publications")
                if isinstance(pubs, list):
                    return pubs
        return []

def _build_client() -> Client:
    params = demisto.params()
    base_url = params.get("base_url", "").rstrip("/") + "/api"
    api_token = params.get("api_token", "") or ""
    return Client(
        base_url=base_url,
        api_token=api_token,
        verify=not params.get("insecure", False),
        proxy=params.get("proxy", False),
        timeout=int(params.get("timeout", 60)),
    )


# === === === === === === === === === === === === === === ===
# SCORING HELPERS (Threat Lookup)
# === === === === === === === === === === === === === === ===

def zone_to_dbot_score(zone: Optional[str], threat_score: Optional[int] = None) -> Tuple[int, str]:
    """Kaspersky Zone colour -> (dbot_score, verdict). ThreatScore is a fallback."""
    key = (zone or "").capitalize()
    if key in ZONE_DBOT_MAP:
        score = ZONE_DBOT_MAP[key]
        return score, VERDICT[score]
    if threat_score is not None:
        if threat_score >= 75:
            return Common.DBotScore.BAD, "Malicious"
        if threat_score >= 50:
            return Common.DBotScore.SUSPICIOUS, "Suspicious"
    return Common.DBotScore.NONE, "Unknown"


def _dbot(entity: str, entity_type: str, score: int, verdict: str,
          reliability: Optional[str]) -> Common.DBotScore:
    return Common.DBotScore(
        indicator=entity,
        indicator_type=entity_type,
        integration_name="Kaspersky TIP",
        score=score,
        malicious_description=verdict if score == Common.DBotScore.BAD else None,
        reliability=reliability,
    )


# === === === === === === === === === === === === === === ===
# ENRICHMENT
# === === === === === === === === === === === === === === ===

def enrich_file(client: Client, hash_value: str, reliability: Optional[str]) -> Tuple[dict, dict, Common.Indicator]:
    data = client.lookup(f"/hash/{hash_value}", HASH_SECTIONS)
    zone = data.get("Zone")
    gen = data.get("FileGeneralInfo") or {}
    score, verdict = zone_to_dbot_score(zone, gen.get("ThreatScore"))

    detections = []
    seen: set = set()
    for d in data.get("DetectionsInfo") or []:
        name = d.get("DetectionName")
        if name and name not in seen:
            seen.add(name)
            detections.append({
                "DetectionName": name,
                "Zone": d.get("Zone"),
                "LastDetectDate": d.get("LastDetectDate"),
            })
    detection_name = detections[0]["DetectionName"] if detections else None

    md5 = gen.get("Md5")
    sha1 = gen.get("Sha1")
    sha256 = gen.get("Sha256")
    dbot = _dbot(hash_value, DBotScoreType.FILE, score, verdict, reliability)

    kwargs: Dict[str, Any] = {}
    if md5:
        kwargs["md5"] = md5
    if sha1:
        kwargs["sha1"] = sha1
    if sha256:
        kwargs["sha256"] = sha256
    if gen.get("Size") is not None:
        kwargs["size"] = gen.get("Size")
    file_obj = Common.File(dbot_score=dbot, **kwargs)

    outputs = {
        "KasperskyTIP.File(val.SHA256 && val.SHA256 == obj.SHA256 || val.MD5 && val.MD5 == obj.MD5 || val.SHA1 && val.SHA1 == obj.SHA1)": {
            "SHA256": sha256 or hash_value,
            "MD5": md5,
            "SHA1": sha1,
            "Size": gen.get("Size"),
            "Type": gen.get("Type"),
            "Packer": gen.get("Packer"),
            "Signer": gen.get("Signer"),
            "Zone": zone,
            "Verdict": verdict,
            "DetectionName": detection_name,
            "FirstSeen": gen.get("FirstSeen"),
            "LastSeen": gen.get("LastSeen"),
            "Detections": detections,
            "ExploitedVulnerabilities": data.get("ExploitedVulnerabilities"),
            "DataFeeds": data.get("DataFeeds"),
        }
    }
    return data, outputs, file_obj


def enrich_ip(client: Client, ip_value: str, reliability: Optional[str]) -> Tuple[dict, dict, Common.Indicator]:
    data = client.lookup(f"/ip/{ip_value}", IP_SECTIONS)
    zone = data.get("Zone")
    gen = data.get("IpGeneralInfo") or {}
    threat_score = gen.get("ThreatScore")
    score, verdict = zone_to_dbot_score(zone, threat_score)
    dbot = _dbot(ip_value, DBotScoreType.IP, score, verdict, reliability)
    ip_obj = Common.IP(dbot_score=dbot, ip=ip_value, geo_country=gen.get("CountryCode"))

    outputs = {
        "KasperskyTIP.IP(val.IP == obj.IP)": {
            "IP": ip_value,
            "Zone": zone,
            "Verdict": verdict,
            "ThreatScore": threat_score,
            "CountryCode": gen.get("CountryCode"),
            "FirstSeen": gen.get("FirstSeen"),
            "DnsResolutions": data.get("IpDnsResolutions"),
            "WhoIs": data.get("IpWhoIs"),
            "HostedUrls": data.get("HostedUrls"),
            "SpamInfo": data.get("IpSpamInfo"),
            "PhishingInfo": data.get("IpPhishingInfo"),
            "DataFeeds": data.get("DataFeeds"),
        }
    }
    return data, outputs, ip_obj


def enrich_domain(client: Client, domain_value: str, reliability: Optional[str]) -> Tuple[dict, dict, Common.Indicator]:
    data = client.lookup(f"/domain/{domain_value}", DOMAIN_SECTIONS)
    zone = data.get("Zone")
    gen = data.get("DomainGeneralInfo") or {}
    score, verdict = zone_to_dbot_score(zone)
    dbot = _dbot(domain_value, DBotScoreType.DOMAIN, score, verdict, reliability)
    domain_obj = Common.Domain(dbot_score=dbot, domain=domain_value)

    outputs = {
        "KasperskyTIP.Domain(val.Domain == obj.Domain)": {
            "Domain": domain_value,
            "Zone": zone,
            "Verdict": verdict,
            "IPv4Count": gen.get("Ipv4Count"),
            "FilesCount": gen.get("FilesCount"),
            "UrlsCount": gen.get("UrlsCount"),
            "WhoIs": data.get("DomainWhoIsInfo"),
            "DnsResolutions": data.get("DomainDnsResolutions"),
            "Subdomains": data.get("Subdomains"),
            "DataFeeds": data.get("DataFeeds"),
        }
    }
    return data, outputs, domain_obj


def enrich_url(client: Client, url_value: str, reliability: Optional[str]) -> Tuple[dict, dict, Common.Indicator]:
    data = client.lookup(f"/url/{url_value}", URL_SECTIONS)
    zone = data.get("Zone")
    gen = data.get("UrlGeneralInfo") or {}
    score, verdict = zone_to_dbot_score(zone)
    dbot = _dbot(url_value, DBotScoreType.URL, score, verdict, reliability)
    url_obj = Common.URL(dbot_score=dbot, url=url_value)

    outputs = {
        "KasperskyTIP.URL(val.URL == obj.URL)": {
            "URL": url_value,
            "Zone": zone,
            "Verdict": verdict,
            "Host": gen.get("Host"),
            "WhoIs": data.get("UrlDomainWhoIs"),
            "Referrals": data.get("UrlReferrals"),
            "PhishingInfo": data.get("UrlPhishingInfo"),
            "SpamInfo": data.get("UrlSpamInfo"),
            "DataFeeds": data.get("DataFeeds"),
        }
    }
    return data, outputs, url_obj


# === === === === === === === === === === === === === === ===
# COMMANDS (Threat Lookup)
# === === === === === === === === === === === === === === ===

def file_reputation_command(client: Client, args: Dict[str, Any],
                            reliability: Optional[str]) -> CommandResults:
    value = args["file"]
    _, outputs, indicator = enrich_file(client, value, reliability)
    f = outputs["KasperskyTIP.File(val.SHA256 && val.SHA256 == obj.SHA256 || val.MD5 && val.MD5 == obj.MD5 || val.SHA1 && val.SHA1 == obj.SHA1)"]
    return CommandResults(
        readable_output=tableToMarkdown(f"Kaspersky TIP - File: {value}",
                                        {"Zone": f.get("Zone"), "Verdict": f.get("Verdict"),
                                         "SHA256": f.get("SHA256"), "MD5": f.get("MD5"),
                                         "SHA1": f.get("SHA1"), "DetectionName": f.get("DetectionName")}),
        outputs=outputs,
        indicator=indicator,
    )


def ip_reputation_command(client: Client, args: Dict[str, Any],
                          reliability: Optional[str]) -> CommandResults:
    value = args["ip"]
    _, outputs, indicator = enrich_ip(client, value, reliability)
    i = outputs["KasperskyTIP.IP(val.IP == obj.IP)"]
    return CommandResults(
        readable_output=tableToMarkdown(f"Kaspersky TIP - IP: {value}",
                                        {"Zone": i.get("Zone"), "Verdict": i.get("Verdict"),
                                         "ThreatScore": i.get("ThreatScore"), "Country": i.get("CountryCode")}),
        outputs=outputs,
        indicator=indicator,
    )


def domain_reputation_command(client: Client, args: Dict[str, Any],
                              reliability: Optional[str]) -> CommandResults:
    value = args["domain"]
    _, outputs, indicator = enrich_domain(client, value, reliability)
    d = outputs["KasperskyTIP.Domain(val.Domain == obj.Domain)"]
    return CommandResults(
        readable_output=tableToMarkdown(f"Kaspersky TIP - Domain: {value}",
                                        {"Zone": d.get("Zone"), "Verdict": d.get("Verdict"),
                                         "IPv4Count": d.get("IPv4Count")}),
        outputs=outputs,
        indicator=indicator,
    )


def url_reputation_command(client: Client, args: Dict[str, Any],
                           reliability: Optional[str]) -> CommandResults:
    value = args["url"]
    _, outputs, indicator = enrich_url(client, value, reliability)
    u = outputs["KasperskyTIP.URL(val.URL == obj.URL)"]
    return CommandResults(
        readable_output=tableToMarkdown(f"Kaspersky TIP - URL: {value}",
                                        {"Zone": u.get("Zone"), "Verdict": u.get("Verdict")}),
        outputs=outputs,
        indicator=indicator,
    )


def verbose_lookup_command(client: Client, args: Dict[str, Any],
                           indicator_type: str) -> CommandResults:
    """kaspersky-tip-<type>: return the full API response for deep-dive investigations."""
    value = args[indicator_type]
    count = int(args.get("count") or 10)
    sections_map = {"file": HASH_SECTIONS, "ip": IP_SECTIONS, "domain": DOMAIN_SECTIONS, "url": URL_SECTIONS}
    path_map = {"file": "hash", "ip": "ip", "domain": "domain", "url": "url"}

    data = client.lookup(f"/{path_map[indicator_type]}/{value}", sections_map[indicator_type], count=count)
    if not data:
        return CommandResults(readable_output=f"No Kaspersky TIP data found for {value}.")
    return CommandResults(
        readable_output=tableToMarkdown(f"Kaspersky TIP - {indicator_type.upper()} lookup: {value}", data),
        outputs=data,
        outputs_prefix="KasperskyTIP.Lookup",
    )


# === === === === === === === === === === === === === === ===
# DFI helpers
# === === === === === === === === === === === === === === ===

def _title_case_camel(text: str) -> str:
    """Convert a camelCase token to Title Case (``compromisedAccount`` ->
    ``Compromised account``), falling back to a known map first."""
    if not text:
        return ""
    if text in CATEGORY_LABELS:
        return CATEGORY_LABELS[text]
    out = []
    for i, ch in enumerate(text):
        if ch.isupper() and i > 0:
            out.append(" ")
        out.append(ch)
    return "".join(out).strip()


def _to_incident(notification: Dict[str, Any]) -> Dict[str, Any]:
    """Map a DFI notification to a XSOAR incident.

    Every incident is tagged with its category and risk as XSOAR labels so
    analysts can filter/triage in the UI without losing any notifications.
    """
    threat_id = notification.get("id", "") or ""
    name = notification.get("name", "") or f"DFI threat {threat_id}"
    risk = notification.get("risk", "") or "NA"
    category_raw = notification.get("category", "") or ""
    category = _title_case_camel(category_raw)
    date = notification.get("date", 0)

    occurred = ""
    if date:
        try:
            occurred = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(date)))
        except (ValueError, OSError):
            occurred = ""

    severity = SEVERITY_MAP.get(risk, 1)

    labels = [
        {"type": "Category", "value": category or category_raw or "Unknown"},
        {"type": "Risk", "value": risk},
        {"type": "ThreatID", "value": threat_id},
    ]

    return {
        "name": f"[{risk}] {name}",
        "severity": severity,
        "occurred": occurred,
        "type": category or "Kaspersky DFI",
        "labels": labels,
        "rawJSON": json.dumps(notification),
        "Details": json.dumps(notification, indent=2),
    }


def fetch_incidents(
    client: Client,
    last_run: Dict[str, Any],
    first_fetch_days: int,
    max_incidents: int,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Fetch DFI notifications and return (incidents, next_run).

    ``first_fetch_days`` is the fetch-history window: on the first run (or after
    a clock reset) we backfill every notification from ``first_fetch_days`` days
    ago up to now,.
    """
    demisto.debug("== Kaspersky TIP DFI fetch-incidents started ===")

    last_fetched = last_run.get("last_fetched")
    if last_fetched:
        date_start = int(last_fetched) + 1
    else:
        # First run (or after a reset): backfill from first_fetch_days ago.
        date_start = int(time.time()) - (first_fetch_days * 86400)

    date_end = int(time.time())

    demisto.debug(
        "DFI fetch window: date_start=%s (%s) date_end=%s (%s) first_fetch_days=%s "
        "max_incidents=%s last_run=%s",
        date_start,
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(date_start)),
        date_end,
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(date_end)),
        first_fetch_days,
        max_incidents,
        last_run,
    )

    raw_notifications = client.get_threats(date_start=date_start, date_end=date_end)

    # Client-side date guard: the API is not reliable about honoring the
    # date_start/date_end filter, so drop anything outside [date_start, date_end].
    notifications = [
        n for n in raw_notifications
        if date_start <= int(n.get("date", 0) or 0) <= date_end
    ]

    demisto.debug(
        "DFI get_list returned %d notifications, %d within the fetch window, "
        "window kept %s..%s",
        len(raw_notifications),
        len(notifications),
        date_start,
        date_end,
    )

    # Sort oldest-first so dedup and incident ordering are stable.
    notifications.sort(key=lambda n: n.get("date", 0))

    seen_ids: set = set(last_run.get("seen_ids", []) or [])

    incidents: List[Dict[str, Any]] = []
    new_last_fetched = date_start - 1

    for n in notifications:
        n_id = n.get("id", "")
        n_date = n.get("date", 0)

        if n_id and n_id in seen_ids:
            demisto.debug("DFI skipping already-seen threat %s", n_id)
            continue

        if max_incidents and len(incidents) >= max_incidents:
            demisto.debug("DFI hit max_incidents (%s), stopping", max_incidents)
            break

        incidents.append(_to_incident(n))

        if n_date and n_date > new_last_fetched:
            new_last_fetched = n_date
        if n_id:
            seen_ids.add(n_id)

    # Bound seen_ids to avoid unbounded growth.
    seen_list = list(seen_ids)[-10000:]

    next_run = {
        "last_fetched": new_last_fetched,
        "seen_ids": seen_list,
    }

    demisto.debug(
        "DFI fetch produced %d new incidents, new last_fetched=%s (%s), "
        "total seen_ids=%d",
        len(incidents),
        new_last_fetched,
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(new_last_fetched))
        if new_last_fetched > 0 else "unset",
        len(seen_list),
    )
    demisto.debug("== Kaspersky TIP DFI fetch-incidents finished ===")
    return incidents, next_run


def get_threats_command(client: Client, args: Dict[str, Any]) -> CommandResults:
    """Manual ``kaspersky-dfi-get-threats`` command."""
    date_from = args.get("date_from")
    date_to = args.get("date_to")
    limit = int(args.get("limit", 50))

    def _parse(dt: str) -> Optional[int]:
        try:
            parsed = dateparser.parse(dt)
            return int(parsed.timestamp()) if parsed else None
        except Exception:
            return None

    date_start = _parse(date_from) if date_from else None
    date_end = _parse(date_to) if date_to else None

    raw = client.get_threats(date_start=date_start, date_end=date_end)

    # Client-side date guard: the API is unreliable at honoring the date
    # filter, so enforce the requested window locally.
    if date_start is not None:
        raw = [n for n in raw if int(n.get("date", 0) or 0) >= date_start]
    if date_end is not None:
        raw = [n for n in raw if int(n.get("date", 0) or 0) <= date_end]

    notifications = raw

    if limit and limit > 0:
        notifications = notifications[:limit]

    rows = []
    for n in notifications:
        date = n.get("date", 0)
        cat = _title_case_camel(n.get("category", "") or "")
        rows.append({
            "ThreatID": n.get("id", ""),
            "Name": n.get("name", ""),
            "Risk": n.get("risk", ""),
            "Category": cat,
            "Date": (
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(date)))
                if date else ""
            ),
            "Objects": (
                ", ".join(n.get("objects", []) or [])
                if isinstance(n.get("objects"), list)
                else str(n.get("objects", ""))
            ),
            "Tags": (
                ", ".join(n.get("tags", []) or [])
                if isinstance(n.get("tags"), list)
                else str(n.get("tags", ""))
            ),
            "State": n.get("state", ""),
            "Description": (n.get("desc") or "")[:200],
            "Recommendation": (n.get("recommendation") or "")[:200],
        })

    md = tableToMarkdown(
        "Kaspersky TIP DFI Threats", rows,
        headers=["ThreatID", "Name", "Risk", "Category", "Date", "State"],
    )

    return CommandResults(
        readable_output=md,
        outputs_prefix="KasperskyTIP.DFI.Threat",
        outputs_key_field="ThreatID",
        outputs=rows,
        raw_response=notifications,
    )


def test_module(client: Client) -> str:
    """Validate connectivity/credentials for both capabilities."""
    # Threat Lookup probe (a fixed all-zero MD5 is always unknown, never an error).
    client.lookup("/zonelookup/hash/00000000000000000000000000000000", "", count=1)
    # DFI probe (a short-window fetch proves the DFI endpoint + terms are OK).
    try:
        client.get_threats(
            date_start=int(time.time()) - 3600,
            date_end=int(time.time()),
        )
    except DemistoException as e:
        if "401" in str(e):
            return (
                "Authorization failed (HTTP 401). Verify the API token is valid. "
                "If the token is correct, accept the Terms and Conditions at "
                "https://tip.kaspersky.com (an unaccepted agreement returns HTTP 451)."
            )
        if "451" in str(e):
            return (
                "Authorization failed (HTTP 451). Accept the Kaspersky Threat "
                "Intelligence Portal Terms and Conditions at https://tip.kaspersky.com."
            )
        raise
    return "ok"


def main():  # pragma: no cover
    try:
        params = demisto.params()
        command = demisto.command()
        args = demisto.args()

        handle_proxy()
        client = _build_client()
        reliability = params.get("integrationReliability")

        if command == "test-module":
            return_results(test_module(client))

        elif command == "fetch-incidents":
            first_fetch_days = arg_to_number(
                params.get("first_fetch_days"), DEFAULT_FIRST_FETCH_DAYS
            ) or DEFAULT_FIRST_FETCH_DAYS
            max_incidents = arg_to_number(params.get("max_fetch"), 200) or 200
            last_run = demisto.getLastRun() or {}
            incidents, next_run = fetch_incidents(
                client, last_run, first_fetch_days, max_incidents
            )
            demisto.setLastRun(next_run)
            demisto.incidents(incidents)

        elif command in ("file", "ip", "domain", "url"):
            result = (
                file_reputation_command(client, args, reliability) if command == "file"
                else ip_reputation_command(client, args, reliability) if command == "ip"
                else domain_reputation_command(client, args, reliability) if command == "domain"
                else url_reputation_command(client, args, reliability)
            )
            return_results(result)

        elif command in ("kaspersky-tip-file", "kaspersky-tip-ip",
                         "kaspersky-tip-domain", "kaspersky-tip-url"):
            indicator_type = command.replace("kaspersky-tip-", "")
            return_results(verbose_lookup_command(client, args, indicator_type))

        elif command in ("kaspersky-dfi-get-threats", "get-threats"):
            return_results(get_threats_command(client, args))

        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as e:
        demisto.error(traceback.format_exc())
        return_error(f"Kaspersky TIP integration error: {e}", error=e)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()