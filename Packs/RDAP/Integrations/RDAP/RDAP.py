import demistomock as demisto
from CommonServerPython import *
from CommonServerUserPython import *

from typing import Any
from collections.abc import Callable
from collections import namedtuple


INTEGRATION_NAME = "RDAP"

VCARD_MAPPING = {"title": 0, "label": 1, "data_type": 2, "data": 3}

IndicatorResult = namedtuple("IndicatorResult", ["value", "context_output", "readable_output"])


class RDAPClient(BaseClient):
    def __init__(
        self,
        base_url: str,
        verify: bool,
        proxy: bool = False,
        proxy_url: str | None = None,
        reliability: str = DBotScoreReliability.A,
    ):
        # A dedicated proxy URL takes precedence over the system proxy.
        super().__init__(base_url=base_url, verify=verify, proxy=proxy and not proxy_url)
        if proxy_url:
            self._session.proxies = {"http": proxy_url, "https": proxy_url}
        self.reliability = reliability
        demisto.debug(f"RDAPClient initialized with base_url: {base_url}")

    def rdap_query(self, indicator_type: str, value: str):
        url_suffix = f"{indicator_type}/{value}"
        demisto.debug(f"Sending RDAP query for {indicator_type}: {value}")
        response = self._http_request(
            method="GET",
            url_suffix=url_suffix,
        )
        demisto.debug(f"RDAP query response received for {indicator_type}: {value}")
        return response


def parse_domain_response(
    indicator: str, response: dict[str, Any], reliability: str = DBotScoreReliability.A
) -> tuple[Common.Domain, dict[str, Any], str]:
    demisto.debug(f"Parsing domain response for: {indicator}")
    domain = Common.Domain(
        domain=indicator,
        dbot_score=Common.DBotScore(
            indicator=indicator,
            indicator_type=DBotScoreType.DOMAIN,
            score=Common.DBotScore.NONE,
            reliability=reliability,
        ),
    )

    if "Error" in response:
        context_output = {"Value": indicator, "IndicatorType": "Domain"}
        readable_output = f'### RDAP Information for {indicator}\n{response["Error"]}'
        return IndicatorResult(value=domain, context_output=context_output, readable_output=readable_output)

    events = response.get("events", []) if isinstance(response, dict) else []
    last_changed_date: str = ""

    for event in events:
        if isinstance(event, dict):
            if event.get("eventAction") == "registration":
                domain.creation_date = event.get("eventDate")
            elif event.get("eventAction") == "expiration":
                domain.expiration_date = event.get("eventDate")
            elif event.get("eventAction") == "last changed":
                last_changed_date = event.get("eventDate", "")

    secure_dns = response.get("secureDNS", {}) if isinstance(response, dict) else {}
    delegation_signed = secure_dns.get("delegationSigned", False) if isinstance(secure_dns, dict) else False

    # Human readable output
    readable_output = tableToMarkdown(
        name=f"RDAP Information for {indicator}",
        t=[
            {"Field": "Registration Date", "Value": domain.creation_date},
            {"Field": "Expiration Date", "Value": domain.expiration_date},
            {"Field": "Secure DNS", "Value": delegation_signed},
        ],
    )

    # Context output
    context_output = {
        "Value": indicator,
        "IndicatorType": "Domain",
        "RegistrationDate": domain.creation_date,
        "ExpirationDate": domain.expiration_date,
        "LastChangedDate": last_changed_date,
        "SecureDNS": str(delegation_signed),
    }

    return IndicatorResult(value=domain, context_output=context_output, readable_output=readable_output)


def get_vcard_properties(entity: dict[str, Any]) -> list:
    """Return the list of vCard properties of an RDAP entity, or an empty list if it has none."""
    vcard_array = entity.get("vcardArray") or []
    return vcard_array[1] if len(vcard_array) >= 2 else []


def find_abuse_entity(entities: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """
    Find the abuse contact, preferring top-level entities over nested ones.

    Some registries (for example ARIN) nest the abuse contact inside the registrant entity.

    Returns:
        The abuse entity and the entity that contains it (None when the abuse entity is top-level).
    """
    level: list[tuple[dict[str, Any], dict[str, Any] | None]] = [(entity, None) for entity in entities]
    while level:
        for entity, parent in level:
            if "abuse" in (entity.get("roles") or []) and get_vcard_properties(entity):
                return entity, parent
        level = [(child, entity) for entity, _ in level for child in entity.get("entities") or []]
    return None, None


def parse_ip_response(
    indicator: str, response: dict[str, Any], reliability: str = DBotScoreReliability.A
) -> tuple[Common.IP, dict[str, Any], str]:
    """
    Parse the RDAP response for an IP address and return a Common.IP object.

    This function takes the RDAP response for an IP address and extracts relevant information
    to create a Common.IP object. It populates various fields of the IP object including
    IP type, geographical country, description, and registrar abuse contact information.

    Args:
        indicator (str): The IP address being queried.
        response (dict[str, Any]): The RDAP response dictionary for the IP address.
        reliability (str): The reliability of the source.

    Returns:
        tuple[Common.IP, dict[str, Any], str]: A tuple containing:
            - Common.IP object with parsed information about the IP address
            - Context data dictionary for XSOAR
            - Human readable output string
    """
    demisto.debug(f"Parsing IP response for: {indicator}")

    ip = Common.IP(
        ip=indicator,
        dbot_score=Common.DBotScore(
            indicator=indicator, indicator_type=DBotScoreType.IP, score=Common.DBotScore.NONE, reliability=reliability
        ),
    )

    ip.ip_type = "IP" if response.get("ipVersion", "") == "v4" else "IPv6"

    if "Error" in response:
        context_output = {"Value": indicator, "IndicatorType": "IP"}
        readable_output = f'### RDAP Information for {indicator}\n{response["Error"]}'
        return IndicatorResult(value=ip, context_output=context_output, readable_output=readable_output)

    ip.geo_country = response.get("country", "")

    for remark in response.get("remarks", []):
        if remark.get("title") == "description":
            ip.description = remark.get("description", "")[0]
            break

    abuse_entity, parent_entity = find_abuse_entity(response.get("entities") or [])
    for vcard in get_vcard_properties(abuse_entity or {}):
        value = vcard[VCARD_MAPPING["data"]] or ""
        match vcard[0]:
            case "adr":  # Address
                ip.registrar_abuse_address = vcard[VCARD_MAPPING["label"]].get("label") or ""
            case "fn":  # Full Name
                ip.organization_name = value
                ip.registrar_abuse_name = value
            case "email":  # Email Address
                ip.registrar_abuse_email = value
            case "tel":  # Telephone Number
                ip.registrar_abuse_phone = value

    # A nested abuse contact belongs to its parent organization, so take the organization name from there.
    for vcard in get_vcard_properties(parent_entity or {}):
        if vcard[0] == "fn" and vcard[VCARD_MAPPING["data"]]:
            ip.organization_name = vcard[VCARD_MAPPING["data"]]

    # Human readable output
    readable_output = tableToMarkdown(
        name=f"RDAP Information for {indicator}",
        t=[
            {"Field": "Abuse Address", "Value": ip.registrar_abuse_address},
            {"Field": "Abuse Name", "Value": ip.registrar_abuse_name},
            {"Field": "Abuse Email", "Value": ip.registrar_abuse_email},
        ],
        headers=["Field", "Value"],
        removeNull=True,
    )

    # Context output
    context_output = {
        "Value": indicator,
        "IndicatorType": "IP",
        "RegistrarAbuseAddress": ip.registrar_abuse_address,
        "RegistrarAbuseName": ip.registrar_abuse_name,
        "RegistrarAbuseEmail": ip.registrar_abuse_email,
    }

    return IndicatorResult(value=ip, context_output=context_output, readable_output=readable_output)


def test_module(client: RDAPClient) -> str | None:
    demisto.debug("Running test_module")
    try:
        client.rdap_query(indicator_type="domain", value="example.com")

    except Exception as e:
        raise e

    return "ok"


def build_results(
    client: "RDAPClient", parse_command: Callable, indicators: List[str], outputs_prefix: str, command: str
) -> List[CommandResults]:
    """
    Builds command results for the given indicators.

    Args:
        client (RDAPClient): The RDAP client to use for queries.
        parse_command (Callable): The function to parse the RDAP response.
        indicators (List[str]): List of indicators to query.
        outputs_prefix (str): The prefix for the outputs context data.
        command (str): The indicator type/command being executed.

    Returns:
        List[CommandResults]: List of command results for each indicator.
    """

    results = []

    for value in indicators:
        demisto.debug(f"Executing {demisto.command()} command for value: {value}")
        try:
            response = client.rdap_query(indicator_type=command, value=value)

        except DemistoException as e:
            if e.res is None or e.res.status_code != 404:
                raise
            response = {"Error": "Indicator Not Found"}

        result = parse_command(value, response, client.reliability)
        indicator = result.value
        context = result.context_output
        readable_output = result.readable_output

        results.append(
            CommandResults(
                outputs_prefix=f"{INTEGRATION_NAME}.{outputs_prefix}",
                outputs_key_field=outputs_prefix,
                outputs=context,
                indicator=indicator,
                readable_output=readable_output,
                raw_response=response,
            )
        )

    return results


def main():
    args = demisto.args()
    params = demisto.params()
    command = demisto.command()
    outputs_prefix = ""
    indicators = argToList(args.get("ip", []) or args.get("domain", []))
    parse_command: Callable = parse_ip_response

    try:
        client = RDAPClient(
            base_url=params.get("base_url") or "https://rdap.org",
            verify=not argToBoolean(params.get("insecure") or False),
            proxy=argToBoolean(params.get("proxy") or False),
            proxy_url=params.get("proxy_url"),
            reliability=params.get("integrationReliability") or DBotScoreReliability.A,
        )

        if not indicators and command != "test-module":
            raise ValueError("An indicator is required.")

        if command == "test-module":
            demisto.debug("Executing test-module command")
            return_results(test_module(client))

        elif command == "ip":
            outputs_prefix = "IP"

        elif command == "domain":
            outputs_prefix = "Domain"
            parse_command = parse_domain_response

        else:
            raise DemistoException(f"Unknown command '{demisto.command()}'")

        results = build_results(client, parse_command, indicators, outputs_prefix, command)

        return_results(results)

    except Exception as e:
        return_error(str(e))


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
