"""Enrich Issue - Dataminr CTTI.

Runs in the context of an XSIAM issue (usually from the "Enrich Issue - Dataminr CTTI"
playbook) and fills the Dataminr CTTI issue fields that the layout shows:

* real-time intelligence (live brief, intel agents, predictive intelligence, mitigations) as Markdown,
* the match reasons for the alert,
* one grid per entity type (vulnerability, threat actor, malware, IP, URL, ASN, hash)
  built from CTTI's ``/entity/bulk`` data, plus the decoded malware YARA rules,
* the alert's source media,
* and it links the entities' TIM indicators to the issue.

Every step is independent: a failure in one is reported and the others still run.
"""

import json
import traceback
from urllib.parse import unquote_plus

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F403
from CommonServerUserPython import *  # noqa: F401,F403

""" CONSTANTS """

# Issue field cliNames (see the pack's IncidentFields).
FIELD_LIVE_BRIEF = "dataminrcttilivebrief"
FIELD_INTEL_AGENTS = "dataminrcttiintelagentssummary"
FIELD_PREDICTIVE = "dataminrcttipredictiveintelligence"
FIELD_INTEL_TIMESTAMP = "dataminrcttiintelagentstimestamp"
FIELD_MATCH_REASONS = "dataminrcttimatchreasons"
FIELD_MEDIA = "dataminrcttimedia"
FIELD_YARA = "dataminrcttimalwareyararules"
FIELD_MITIGATIONS = "dataminrcttimitigations"

# What an empty intelligence card shows.
EMPTY = "N/A"

# argument name -> (CTTI entity type, grid field cliName, row builder name)
ENTITY_ARGS = {
    "vulnerabilities": ("vulnerability", "dataminrcttivulnerability", "vulnerability_row"),
    "threat_actors": ("threatActor", "dataminrcttithreatactor", "threat_actor_row"),
    "malware": ("malware", "dataminrcttimalware", "malware_row"),
    "ip_addresses": ("ipAddress", "dataminrcttiipaddress", "ip_row"),
    "urls": ("url", "dataminrcttiurl", "url_row"),
    "asns": ("asOrg", "dataminrcttiasn", "asn_row"),
    "hashes": ("hashValue", "dataminrcttihash", "hash_row"),
}
BULK_CHUNK = 100
PROBABILITY_ORDER = {"high": 0, "medium": 1, "low": 2}
VALID_HASH_TYPES = {"MD5", "SHA1", "SHA256"}
# Entity types whose TIM indicator value is the payload's display name (as in the collector).
NAMED_TYPES = ("malware", "threatActor")

""" HELPERS """


def as_list(value: Any) -> list[str]:
    """Accept a list, a JSON list string, or a comma separated string."""
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v]
    text = str(value).strip()
    if text.startswith("["):
        try:
            return [str(v) for v in json.loads(text) if v]
        except ValueError:
            pass
    return [part.strip() for part in text.split(",") if part.strip()]


def _join(items: Any, sep: str = ", ") -> str:
    return sep.join(str(i) for i in items or [] if i)


def _ttps(ttps: list | None) -> str:
    """One line per unique technique: ``T1133 External Remote Services (Persistence)``."""
    seen, lines = set(), []
    for ttp in ttps or []:
        tid = ttp.get("techniqueId")
        if not tid or tid in seen:
            continue
        seen.add(tid)
        tactic = f" ({ttp['tacticName']})" if ttp.get("tacticName") else ""
        lines.append(f"{tid} {ttp.get('techniqueName') or ''}{tactic}".strip())
    return "\n".join(lines)


def _yara_names(rules: list | None) -> str:
    """CTTI sends YARA rules as percent-encoded JSON ``{"tlp": {"file.yar": "rule ..."}}``.
    The grid shows the rule file names only; the rule bodies are long."""
    names = []
    for raw in rules or []:
        try:
            decoded = _decode_yara(raw)
        except (ValueError, TypeError):
            names.append(str(raw)[:60])
            continue
        for tlp, files in (decoded or {}).items():
            for name in (files or {}) if isinstance(files, dict) else []:
                names.append(f"{name} ({tlp})")
    return "\n".join(names)


def _decode_yara(raw: str) -> dict:
    """``{"tlp": {"file.yar": "rule ..."}}`` from CTTI's percent-encoded JSON."""
    return json.loads(unquote_plus(raw)) or {}


""" ROW BUILDERS: one grid row per entity; keys are the grid column keys """


def vulnerability_row(entity: str, p: dict) -> dict:
    products = [
        " ".join(x for x in (prod.get("productVendor"), prod.get("productName"), prod.get("productVersion")) if x)
        for prod in p.get("products") or []
    ]
    return {
        "id": p.get("id") or entity.upper(),
        "cvss": p.get("cvss") or p.get("cvssScore"),
        "epss": p.get("epssScore"),
        "publishdate": p.get("publishedDate"),
        "knownexploiteddate": p.get("knownExploitedDate"),
        "products": "\n".join(products),
        "description": p.get("description"),
        "exploitpoclinks": _join(p.get("exploitPocLinks"), "\n"),
        "isexploitable": p.get("exploitable"),
    }


def threat_actor_row(entity: str, p: dict) -> dict:
    return {
        "name": p.get("name") or entity,
        "description": p.get("description"),
        "countryoforigin": p.get("countryOfOrigin"),
        "aliases": _join(p.get("aliases")),
        "ttps": _ttps(p.get("ttps")),
    }


def malware_row(entity: str, p: dict) -> dict:
    return {
        "name": p.get("name") or entity,
        "description": p.get("description"),
        "attackvector": p.get("attackVector"),
        "yararules": _yara_names(p.get("yaraRules")),
    }


def ip_row(entity: str, p: dict) -> dict:
    geo = p.get("geoIpMapping") or {}
    return {
        "ip": p.get("ip") or entity,
        "port": _join(p.get("ports")),
        "type": p.get("ipType"),
        "asn": p.get("asnNumber"),
        "country": geo.get("country"),
        "region": geo.get("region"),
    }


def url_row(entity: str, p: dict) -> dict:
    reg = p.get("domainRegistration") or {}
    return {
        "url": p.get("url") or entity,
        "registrar": reg.get("registrarName"),
        "creationdate": reg.get("creationDate"),
        "expirationdate": reg.get("expirationDate"),
    }


def asn_row(entity: str, p: dict) -> dict:
    return {"asn": p.get("asn"), "asnorganization": p.get("asOrg")}


def hash_row(entity: str, p: dict) -> dict:
    hash_type = str(p.get("hashType") or "").upper()
    if hash_type not in VALID_HASH_TYPES:  # CTTI also sends "filepath" entries: filenames, not hashes
        return {}
    return {"value": p.get("hashValue") or entity, "type": hash_type}


ROW_BUILDERS = {
    "vulnerability_row": vulnerability_row,
    "threat_actor_row": threat_actor_row,
    "malware_row": malware_row,
    "ip_row": ip_row,
    "url_row": url_row,
    "asn_row": asn_row,
    "hash_row": hash_row,
}


def build_rows(builder: str, entities: list[dict]) -> list[dict]:
    rows = []
    for item in entities:
        row = ROW_BUILDERS[builder](str(item.get("entity") or ""), item.get("payload") or {})
        row = {k: v for k, v in row.items() if v not in (None, "")}
        if row:
            rows.append(row)
    return rows


def indicator_values(entity_type: str, ids: list[str], entities: list[dict]) -> list[str]:
    """The TIM indicator value of each fetched entity, by the collector's rules: the
    display name for malware and threat actors, the resolved ASN for asOrg (skipped if
    unresolved), MD5/SHA1/SHA256 hashes only, and the id for everything else. The bulk
    call lowercases ids, so the id is taken from the issue's own list."""
    by_lower = {i.lower(): i for i in ids}
    values = []
    for item in entities:
        entity = str(item.get("entity") or "")
        payload = item.get("payload") or {}
        if entity_type in NAMED_TYPES:
            value = payload.get("name") or entity
        elif entity_type == "asOrg":
            value = payload.get("asn")
        elif entity_type == "hashValue" and str(payload.get("hashType") or "").upper() not in VALID_HASH_TYPES:
            value = None
        else:
            value = by_lower.get(entity.lower(), entity)
        if value:
            values.append(str(value))
    return values


""" MARKDOWN RENDERING (real-time intelligence, match reasons, media, YARA) """


def render_media(media: list | None) -> str:
    """Every media item (photo, video, audio, ...) as a link. Not inline images: the
    XSIAM page's image policy blocks the CTTI media host, so an inline image shows broken."""
    lines = []
    for item in media or []:
        href = item.get("href")
        if not isinstance(href, str) or not href.startswith(("http://", "https://")):
            continue
        kind = str(item.get("type") or "media")
        lines.append(f"[{kind}]({href})")
    return "\n\n".join(lines)


def render_yara(entities: list[dict]) -> str:
    """One heading per malware, one code block per decoded YARA rule file."""
    parts = []
    for item in entities:
        payload = item.get("payload") or {}
        blocks = []
        for raw in payload.get("yaraRules") or []:
            try:
                decoded = _decode_yara(raw)
            except (ValueError, TypeError):
                blocks.append(f"```\n{raw}\n```")
                continue
            for tlp, files in decoded.items():
                for name, rule in (files or {}).items() if isinstance(files, dict) else []:
                    blocks.append(f"**{name}** ({tlp})\n```\n{rule}\n```")
        if blocks:
            parts.append(f"#### {payload.get('name') or item.get('entity')}\n" + "\n\n".join(blocks))
    return "\n\n".join(parts)


def _timestamp(value: Any) -> str:
    """Live brief timestamp format: ``21 Oct 2026, 05:43 PM UTC``."""
    parsed = arg_to_datetime(value) if value else None  # noqa: F405
    return parsed.strftime("%d %b %Y, %I:%M %p UTC") if parsed else ""


def _footer(text: str, alert_url: str) -> str:
    return f"\n\n---\n{text} [{alert_url}]({alert_url})" if alert_url else ""


def render_live_brief(rti: dict, alert_url: str = "") -> str:
    """Layout: timestamp, summary, rule, then a link to the alert."""
    brief = rti.get("tailoredLiveBrief") or {}
    summary = brief.get("summary") or rti.get("liveBrief")
    if not summary:
        return ""
    stamp = _timestamp(brief.get("timestamp"))
    text = f"{stamp}\n\n{summary}" if stamp else str(summary)
    return text + _footer("View latest in Dataminr CTTI:", alert_url)


def _bullets(items: list) -> list[str]:
    """Intel-agent bullets: ``- **Title**: content`` (content may be a list)."""
    lines = []
    for item in items:
        contents = item.get("content")
        for content in contents if isinstance(contents, list) else [contents]:
            if not content:
                continue
            title = item.get("title")
            lines.append(f"- **{title}**: {content}" if title else f"- {content}")
    return lines


def render_intel_agents(rti: dict, alert_url: str = "") -> str:
    """Grouped under Cyber Context / Physical Context headings."""
    items = [i for block in rti.get("agenticContext") or [] for i in block.get("summary") or []]
    groups = (("Cyber Context", "CYBER"), ("Physical Context", "PHYSICAL"))
    parts = []
    for heading, kind in groups:
        lines = _bullets([i for i in items if kind in str(i.get("type") or "")])
        if lines:
            parts.append(f"#### {heading}\n" + "\n".join(lines))
    other = _bullets([i for i in items if not any(k in str(i.get("type") or "") for _, k in groups)])
    if other:
        parts.append("\n".join(other))
    if not parts:
        return ""
    footer = "View more context, supporting information, and explore entities in Dataminr CTTI:"
    return "\n\n".join(parts) + _footer(footer, alert_url)


def _prediction_rank(report: dict) -> int:
    """Sort key: High, Medium, Low, then anything else; CTTI's order is kept within each."""
    return PROBABILITY_ORDER.get(str(report.get("probability") or "").lower(), len(PROBABILITY_ORDER))


def render_predictive(rti: dict) -> str:
    """The predictions (``tacticalPredictiveIntelligence.report[]``) as a table, most likely first."""
    reports = (rti.get("tacticalPredictiveIntelligence") or {}).get("report") or []
    if not reports:
        return ""
    parts = ["| Title | Timeframe | Probability | Likely next action |", "| --- | --- | --- | --- |"]
    for r in sorted(reports, key=_prediction_rank):
        cells = [r.get("title"), r.get("timeframe"), r.get("probability"), r.get("likelyNextAction")]
        parts.append("| " + " | ".join(str(c or "").replace("|", "/").replace("\n", " ") for c in cells) + " |")
    return "\n".join(parts)


def render_mitigations(rti: dict) -> str:
    """The recommended actions (``tacticalPredictiveIntelligence.summary[]``, ``{type, content}`` items) as bullets."""
    return "\n".join(_bullets((rti.get("tacticalPredictiveIntelligence") or {}).get("summary") or []))


def _match_values(matches: list) -> str:
    """Match entries are ``{value, label}`` or nested objects such as ``{name: {...}, aliases}``."""
    out = []
    for match in matches or []:
        if isinstance(match, dict):
            name = match.get("name")
            inner = name if isinstance(name, dict) else match
            out.append(str(inner.get("label") or inner.get("value") or ""))
        elif match is not None:
            out.append(str(match))
    return ", ".join(v for v in out if v)


def render_match_reasons(reasons: dict) -> str:
    """One heading per saved search (``savedSearchMatches[]``), one bullet per matched field."""
    groups = [(s.get("name") or s.get("id"), s) for s in reasons.get("savedSearchMatches") or []]
    groups.append(("", reasons))
    parts = []
    for name, group in groups:
        lines = [
            f"- **{q.get('fieldName')}** ({q.get('operator') or 'match'}): {_match_values(q.get('matches'))}"
            for q in group.get("queryMatches") or []
        ]
        for o in group.get("objectMatches") or []:
            keys = ", ".join(str(e.get("primaryKey")) for e in o.get("matchedEntities") or [] if e.get("primaryKey"))
            lines.append(f"- **{o.get('objectTypeName') or o.get('objectTypeId')}**: {keys}")
        if lines:
            parts.append((f"#### {name}\n" if name else "") + "\n".join(lines))
    return "\n\n".join(parts)


""" COMMAND CALLS """


def _context(entries: Any, prefix: str) -> Any:
    """Pull ``prefix`` out of executeCommand entries' EntryContext (keys may carry a ``(...)`` suffix)."""
    for entry in entries if isinstance(entries, list) else [entries]:
        context = (entry or {}).get("EntryContext") or {}
        for key, value in context.items():
            if key == prefix or key.startswith(prefix + "("):
                return value
    return None


def _run(command: str, args: dict) -> Any:
    entries = demisto.executeCommand(command, args)
    for entry in entries if isinstance(entries, list) else []:
        if is_error(entry):  # noqa: F405
            raise DemistoException(f"{command} failed: {get_error(entry)}")  # noqa: F405
    return entries


def fetch_rti(event_id: str) -> dict:
    data = _context(_run("dataminrctti-real-time-intelligence-get", {"event_id": event_id}), "DataminrCTTI.RealTimeIntelligence")
    items = data if isinstance(data, list) else [data] if data else []
    return items[0] if items else {}


def fetch_match_reasons(alert_id: str, saved_searches: list[str]) -> dict:
    """CTTI explains the match per saved search, so the alert's matched searches are passed."""
    args = {"alert_id": alert_id, "saved_search": ",".join(saved_searches)}
    data = _context(_run("dataminrctti-match-reasons-get", args), "DataminrCTTI.MatchReasons")
    return (data[0] if isinstance(data, list) and data else data) or {}


def fetch_media(alert_id: str) -> list:
    """The alert's ``coreAlert.source.media``, from a lookup by alert id (any age)."""
    data = _context(_run("dataminrctti-alerts-get", {"alert_id": alert_id}), "DataminrCTTI.Alerts")
    alert = (data[0] if isinstance(data, list) and data else data) or {}
    return ((alert.get("coreAlert") or {}).get("source") or {}).get("media") or []


def link_indicators(values: list[str]) -> None:
    """Link the TIM indicators to this issue in one call (the XSIAM command, as in
    content's SetIndicatorAgentix)."""
    _run("associateIndicatorsToAlert", {"issueId": demisto.incident()["id"], "indicatorsValues": values})


def fetch_entities(entity_type: str, ids: list[str]) -> list[dict]:
    found: list[dict] = []
    for start in range(0, len(ids), BULK_CHUNK):
        chunk = ids[start : start + BULK_CHUNK]
        data = _context(
            _run("dataminrctti-entity-bulk-get", {"entity_type": entity_type, "entity_ids": ",".join(chunk)}),
            "DataminrCTTI.Entity",
        )
        found += data if isinstance(data, list) else [data] if data else []
    return found


""" MAIN LOGIC """


def enrich(args: dict) -> tuple[dict, list[str]]:
    """Returns ``(fields_to_set, notes)``. Never raises for a single failed step."""
    fields: dict = {}
    notes: list[str] = []

    event_id = args.get("event_id")
    alert_url = args.get("alert_url") or ""
    if event_id:
        try:
            rti = fetch_rti(event_id)
            # Empty sections show "N/A".
            fields[FIELD_LIVE_BRIEF] = render_live_brief(rti, alert_url) or EMPTY
            fields[FIELD_INTEL_AGENTS] = render_intel_agents(rti, alert_url) or EMPTY
            fields[FIELD_PREDICTIVE] = render_predictive(rti) or EMPTY
            fields[FIELD_MITIGATIONS] = render_mitigations(rti) or EMPTY
            if rti.get("updatedAt"):
                fields[FIELD_INTEL_TIMESTAMP] = rti["updatedAt"]
            notes.append("real-time intelligence: " + ("ok" if rti else "none returned"))
        except Exception as exc:
            demisto.debug(traceback.format_exc())
            notes.append(f"real-time intelligence failed: {exc}")
    else:
        # An alert with no event carries no real-time intelligence (API spec).
        fields[FIELD_LIVE_BRIEF] = fields[FIELD_INTEL_AGENTS] = fields[FIELD_PREDICTIVE] = fields[FIELD_MITIGATIONS] = EMPTY
        notes.append("real-time intelligence: skipped, the alert has no event")

    alert_id = args.get("alert_id")
    # The rules write "none" when the alert matched no saved search.
    searches = [s for s in as_list(args.get("saved_search")) if s.lower() != "none"]
    if alert_id and searches:
        try:
            text = render_match_reasons(fetch_match_reasons(alert_id, searches))
            if text:
                fields[FIELD_MATCH_REASONS] = text
            notes.append("match reasons: " + ("ok" if text else "none returned"))
        except Exception as exc:
            demisto.debug(traceback.format_exc())
            notes.append(f"match reasons failed: {exc}")

    if alert_id:
        try:
            media = render_media(fetch_media(alert_id))
            fields[FIELD_MEDIA] = media or EMPTY
            notes.append("media: " + ("ok" if media else "none on the alert"))
        except Exception as exc:
            demisto.debug(traceback.format_exc())
            notes.append(f"media failed: {exc}")

    values: list[str] = []
    malware: list[dict] = []
    for arg, (entity_type, cli, builder) in ENTITY_ARGS.items():
        ids = as_list(args.get(arg))
        if not ids:
            continue
        try:
            entities = fetch_entities(entity_type, ids)
            rows = build_rows(builder, entities)
            if rows:
                fields[cli] = json.dumps(rows)
            notes.append(f"{arg}: {len(rows)} of {len(ids)} found")
            values += indicator_values(entity_type, ids, entities)
            if entity_type == "malware":
                malware = entities
        except Exception as exc:
            demisto.debug(traceback.format_exc())
            notes.append(f"{arg} failed: {exc}")

    if malware:
        try:
            yara = render_yara(malware)
            if yara:
                fields[FIELD_YARA] = yara
            notes.append("YARA rules: " + ("ok" if yara else "none on the malware"))
        except Exception as exc:
            demisto.debug(traceback.format_exc())
            notes.append(f"YARA rules failed: {exc}")

    if values:
        try:
            link_indicators(values)
            notes.append(f"indicators: linked {len(values)}")
        except Exception as exc:
            demisto.debug(traceback.format_exc())
            # The collector may not have created them yet (it sends events first); not retried.
            notes.append(f"indicators: linking failed, some may not be in TIM yet: {exc}")
    return fields, notes


def main() -> None:  # pragma: no cover
    try:
        fields, notes = enrich(demisto.args())
        if fields:
            result = demisto.executeCommand("setAlert", fields)
            failed = [e for e in result if is_error(e)] if isinstance(result, list) else []  # noqa: F405
            if failed:
                notes.append(f"setAlert failed: {get_error(failed[0])}")  # noqa: F405
                fields = {}
        return_results(
            CommandResults(  # noqa: F405
                readable_output="### Dataminr CTTI enrichment\n"
                + "\n".join(f"- {n}" for n in notes)
                + f"\n\nFields written: {', '.join(sorted(fields)) or 'none'}",
                outputs_prefix="DataminrCTTI.EnrichIssue",
                outputs={"fields": sorted(fields), "notes": notes},
            )
        )
    except Exception as exc:
        demisto.debug(traceback.format_exc())
        return_error(f"Failed to run DataminrCTTIEnrichIssue: {exc}", error=exc)  # noqa: F405


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
