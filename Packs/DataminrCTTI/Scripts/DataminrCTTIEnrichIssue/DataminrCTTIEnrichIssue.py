"""Enrich Issue - Dataminr CTTI.

Runs in the context of an XSIAM issue, one ``section`` per task of the "Enrich Issue -
Dataminr CTTI" playbook, so each section can be turned off on its own. Each section writes
only its own fields:

* ``match_reasons``: the match reasons for the alert;
* ``live_brief_refresh``: the live brief, intel agents, predictive intelligence and
  mitigations, when CTTI has a newer copy than the one fetched with the alert;
* ``vulnerabilities``, ``malware`` (with the decoded YARA rules), ``threat_actors`` and
  ``iocs`` (IP, URL, ASN, hash): one grid per entity type, from ``dataminrctti-ioc-enrich``,
  which also creates the TIM indicators; they are then linked to the issue.

The event context and media are filled at fetch time by the integration and its mapper.
"""

import json
import time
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
FIELD_YARA = "dataminrcttimalwareyararules"
FIELD_MITIGATIONS = "dataminrcttimitigations"

# What an empty intelligence card shows.
EMPTY = "N/A"

# The playbook task picks one section; each writes only its own fields.
ENTITY_SECTIONS = {
    "vulnerabilities": ("vulnerabilities",),
    "malware": ("malware",),
    "threat_actors": ("threat_actors",),
    "iocs": ("ip_addresses", "urls", "asns", "hashes"),
}
SECTIONS = ("match_reasons", "live_brief_refresh", *ENTITY_SECTIONS)

# Linking can fail until a just-created indicator is in TIM, so it is retried.
LINK_ATTEMPTS = 3
LINK_RETRY_SECONDS = 5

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
VALID_HASH_TYPES = {"MD5", "SHA1", "SHA256"}
# Entity types whose TIM indicator value is the payload's display name (as in the integration).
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
    """The TIM indicator value of each fetched entity, by the integration's rules: the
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


""" MARKDOWN RENDERING (match reasons, YARA) """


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


def fetch_rti(event_id: str, alert_url: str = "") -> dict:
    """The event's real-time intelligence, with the integration's rendered ``*_md`` sections."""
    args = {"event_id": event_id, "alert_url": alert_url}
    data = _context(_run("dataminrctti-real-time-intelligence-get", args), "DataminrCTTI.RealTimeIntelligence")
    items = data if isinstance(data, list) else [data] if data else []
    return items[0] if items else {}


def fetch_match_reasons(alert_id: str, saved_searches: list[str]) -> dict:
    """CTTI explains the match per saved search, so the alert's matched searches are passed."""
    args = {"alert_id": alert_id, "saved_search": ",".join(saved_searches)}
    data = _context(_run("dataminrctti-match-reasons-get", args), "DataminrCTTI.MatchReasons")
    return (data[0] if isinstance(data, list) and data else data) or {}


def link_indicators(values: list[str]) -> None:
    """Link the TIM indicators to this issue in one call (the XSIAM command, as in
    content's SetIndicatorAgentix). An indicator created a moment ago may not be in TIM
    yet, so a failure is retried before it is raised."""
    for attempt in range(1, LINK_ATTEMPTS + 1):
        try:
            _run("associateIndicatorsToAlert", {"issueId": demisto.incident()["id"], "indicatorsValues": values})
            return
        except Exception:
            if attempt == LINK_ATTEMPTS:
                raise
            time.sleep(LINK_RETRY_SECONDS)  # pylint: disable=E9003


def fetch_entities(entity_type: str, ids: list[str]) -> list[dict]:
    """Look the entities up with ``dataminrctti-ioc-enrich``, which also creates or refreshes
    their TIM indicators; one call per 100 IDs."""
    found: list[dict] = []
    for start in range(0, len(ids), BULK_CHUNK):
        chunk = ids[start : start + BULK_CHUNK]
        data = _context(
            _run("dataminrctti-ioc-enrich", {"entity_type": entity_type, "entity_ids": ",".join(chunk)}),
            "DataminrCTTI.Entity",
        )
        found += data if isinstance(data, list) else [data] if data else []
    return found


""" MAIN LOGIC """


def _parsed_time(value: Any) -> Any:
    """A date, or None when the value is missing, unparseable, or the platform's unset date
    (year 1, ``0001-01-01T00:00:00Z``)."""
    if not value:
        return None
    try:
        parsed = arg_to_datetime(value)  # noqa: F405
    except Exception:
        return None
    if parsed is None or parsed.year <= 1:
        return None
    return parsed


def refresh_live_brief(args: dict, fields: dict, notes: list[str]) -> None:
    """Write the event's intelligence only when CTTI's copy is newer than the issue's."""
    event_id = args.get("event_id")
    if not event_id:
        notes.append("live brief refresh: skipped, the alert has no event")
        return
    rti = fetch_rti(event_id, args.get("alert_url") or "")
    new = _parsed_time(rti.get("updatedAt"))
    issue = demisto.incident() or {}
    current = _parsed_time((issue.get("CustomFields") or {}).get(FIELD_INTEL_TIMESTAMP))
    if new is None:
        notes.append("live brief refresh: CTTI returned no update time; not written")
        return
    if current is not None and new <= current:
        notes.append("live brief refresh: the issue already has the latest copy")
        return
    fields[FIELD_LIVE_BRIEF] = rti.get("live_brief_md") or EMPTY
    fields[FIELD_INTEL_AGENTS] = rti.get("intel_agents_md") or EMPTY
    fields[FIELD_PREDICTIVE] = rti.get("predictive_md") or EMPTY
    fields[FIELD_MITIGATIONS] = rti.get("mitigations_md") or EMPTY
    fields[FIELD_INTEL_TIMESTAMP] = rti["updatedAt"]
    notes.append("live brief refresh: updated")


def enrich_match_reasons(args: dict, fields: dict, notes: list[str]) -> None:
    alert_id = args.get("alert_id")
    # "none" is written when the alert matched no saved search.
    searches = [s for s in as_list(args.get("saved_search")) if s.lower() != "none"]
    if not alert_id or not searches:
        notes.append("match reasons: skipped, no alert ID or saved search")
        return
    text = render_match_reasons(fetch_match_reasons(alert_id, searches))
    if text:
        fields[FIELD_MATCH_REASONS] = text
    notes.append("match reasons: " + ("ok" if text else "none returned"))


def enrich_entities(section: str, args: dict, fields: dict, notes: list[str]) -> None:
    """One grid per entity type of the section; each type is independent. The TIM
    indicators are created by the lookup and then linked to the issue."""
    values: list[str] = []
    for arg in ENTITY_SECTIONS[section]:
        entity_type, cli, builder = ENTITY_ARGS[arg]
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
                yara = render_yara(entities)
                if yara:
                    fields[FIELD_YARA] = yara
                notes.append("YARA rules: " + ("ok" if yara else "none on the malware"))
        except Exception as exc:
            demisto.debug(traceback.format_exc())
            notes.append(f"{arg} failed: {exc}")

    if values:
        try:
            link_indicators(values)
            notes.append(f"indicators: linked {len(values)}")
        except Exception as exc:
            demisto.debug(traceback.format_exc())
            notes.append(f"indicators: linking failed, some may not be in TIM yet: {exc}")


def enrich(args: dict) -> tuple[dict, list[str]]:
    """Returns ``(fields_to_set, notes)`` for the requested section."""
    section = args.get("section")
    if section not in SECTIONS:
        raise ValueError(f"section must be one of: {', '.join(SECTIONS)}.")
    fields: dict = {}
    notes: list[str] = []
    try:
        if section == "match_reasons":
            enrich_match_reasons(args, fields, notes)
        elif section == "live_brief_refresh":
            refresh_live_brief(args, fields, notes)
        else:
            enrich_entities(section, args, fields, notes)
    except Exception as exc:
        demisto.debug(traceback.format_exc())
        notes.append(f"{section} failed: {exc}")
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
                readable_output=f"### Dataminr CTTI enrichment: {demisto.args().get('section')}\n"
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
