# import demistomock as demisto
from CommonServerPython import *
# from CommonServerUserPython import *

import enum
import urllib3
from typing import Any
import copy

COMMAND_PREFIX = "iboss"
VENDOR_NAME = "iboss Zero Trust Secure Service Edge"
CONTEXT_PREFIX = "iboss"

# The iboss API expects this User-Agent from API clients.
IBOSS_API_USER_AGENT = "ibossAPI"
CLOUD_CLUSTERS_URL = "https://cloud.iboss.com/ibcloud/web/account/clusters"
AUTH_ERROR_MESSAGE = (
    "Authorization Error: make sure the API key is correct, the API user is enabled and its credential has not "
    "expired, this engine's public IP address is in the API user's allowed IP ranges, and the API user has full "
    "admin access on the gateway or access to the policy groups being edited."
)
ACCOUNT_ERROR_MESSAGE = "Account Error: make sure the Account Settings ID is correct and the API user belongs to that account."

# Disable insecure warnings
urllib3.disable_warnings()  # pylint: disable=no-member

""" CONSTANTS """
DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"  # ISO8601 format with UTC, default in XSOAR
URL_CATEGORIES_DICT = {
    0: "Streaming Radio/TV",
    1: "Ads",
    2: "Porn/Nudity",
    3: "Audio & Video",
    4: "Dictionary",
    5: "Dating & Personals",
    6: "Drugs",
    7: "Entertainment",
    8: "Finance",
    9: "Forums",
    10: "Gambling",
    11: "Games",
    12: "Education",
    13: "Jobs",
    14: "Mobile Phones",
    15: "News",
    16: "Private Websites",
    17: "Web Proxies",
    18: "Shopping",
    19: "Sports",
    20: "Travel",
    21: "Violence & Hate",
    22: "Malware",
    23: "Webmail",
    24: "UNDEFINED",
    25: "Guns & Weapons",
    26: "Friendship",
    27: "Religion",
    28: "Toolbars",
    29: "Search Engines",
    30: "File Sharing",
    31: "Government",
    32: "Image / Video Search",
    33: "Food",
    34: "Trasportation",
    35: "Business",
    36: "Parked Domains",
    37: "Health",
    38: "Real Estate",
    39: "Technology",
    40: "Organizations",
    41: "Auctions",
    42: "Art",
    43: "Political",
    44: "Services",
    45: "Swimsuit",
    46: "Sex Ed",
    47: "Adult Content",
    48: "Alcohol",
    49: "UNDEFINED",
    50: "Terrorism",
    51: "Abortion",
    52: "Messaging",
    53: "Infosec",
    54: "CDN",
    55: "Controlled Drugs",
    56: "Dynamic DNS",
    57: "Hacking",
    58: "Humor",
    59: "IoT",
    60: "Internet Communication",
    61: "Tech Infrastructure",
    62: "Online Meetings",
    63: "P2P",
    64: "Piracy",
    65: "Remote Access Tools",
    66: "Illegal Activity",
    67: "Scams",
    68: "Translation Services",
    69: "Phishing",
    70: "Suspicious",
    71: "Informational",
    72: "Extreme",
    73: "Marijuana",
    74: "Nudity",
    75: "Spam",
    76: "Freeware / Shareware",
    77: "Web Hosting",
    78: "Kids",
    79: "Suicide",
    80: "Malicious Sources",
    81: "Not Rated",
}

REPUTATION_MESSAGE_FIELDS = [
    "message",
    "googleSafeBrowsingDescription",
    "malwareEngineAnalysisDescription",
    "realtimeCloudLookupRiskDescription",
    "webRequestHeuristicDescription",
]

REPUTATION_MALICIOUS_FIELDS = [
    "googleSafeBrowsingIsSafeUrl",
    "malwareEngineIsSafeUrl",
    "reputationDatabaseIsSafeUrl",
    "realtimeCloudLookupIsSafeUrl",
]
REPUTATION_SUSPICIOUS_FIELDS = ["webRequestHeuristicIsSafeUrl"]
REPUTATION_SAFE_FIELDS = ["isSafeUrl"]

REPUTATION_HEADERS_COMMON = ["message", "categories", "isSafeUrl"]
REPUTATION_HEADERS_MALWARE_ENGINE_ANALYSIS_HEADERS = ["malwareEngineAnalysisSuccess", "malwareEngineAnalysisDescription"]
REPUTATION_HEADERS_REPUTATION_DATABASE = [
    "reputationDatabaseLookupSuccess",
    "reputationDatabaseMalwareDetection",
    "reputationDatabaseBotnetDetection",
]
REPUTATION_HEADERS_WEB_REQUEST_HEURISTIC_PROTECTION = [
    "webRequestHeuristicSuccess",
    "webRequestHeuristicProtectionLevel",
    "webRequestHeuristicDescription",
]
REPUTATION_HEADERS_GOOGLE_SAFE_BROWSING = [
    "googleSafeBrowsingSuccess",
    "googleSafeBrowsingIsSafeUrl",
    "googleSafeBrowsingDescription",
]
REPUTATION_HEADERS_REALTIME_CLOUD = [
    "realtimeCloudLookupSuccess",
    "realtimeCloudLookupDomainIsGrey",
    "realtimeCloudLookupRiskDescription",
]

# Starting with init of metadata_collector
metadata_collector = YMLMetadataCollector(
    integration_name="iboss",
    description="Manage block lists, manage allow lists, and perform domain, IP, and/or URL reputation and "
    "categorization lookups.",
    display="iboss",
    category="Data Enrichment & Threat Intelligence",
    docker_image="demisto/python3:3.10.4.29342",
    is_fetch=False,
    long_running=False,
    long_running_port=False,
    is_runonce=False,
    integration_subtype="python3",
    integration_type="python",
    fromversion="6.2.0",
    conf=[
        ConfKey(name="api_key", display="API Key", required=True, key_type=ParameterTypes.AUTH),
        ConfKey(name="account_settings_id", display="Account Settings ID", required=True, key_type=ParameterTypes.STRING),
        ConfKey(
            name="insecure",
            display="Trust any certificate (not secure)",
            required=False,
            default_value="false",
            key_type=ParameterTypes.BOOLEAN,
        ),
        ConfKey(
            name="proxy",
            display="Use system proxy settings",
            required=False,
            default_value="false",
            key_type=ParameterTypes.BOOLEAN,
        ),
    ],
)

""" CLIENT CLASS """


class Client(BaseClient):
    """Client class to interact with the iboss gateway API.

    Every request carries the iboss API key in the Authorization header. The account's primary gateway is looked up
    from the Account Settings ID on the first gateway request. The gateway validates the key, including the API
    user's expiry and allowed IP ranges, and manages the session itself.
    """

    def __init__(self, api_key, account_settings_id, proxy: bool, verify: bool):
        super().__init__(
            base_url="",
            proxy=proxy,
            verify=verify,
            headers={"Authorization": f"Token {api_key}", "User-Agent": IBOSS_API_USER_AGENT},
        )
        self.account_settings_id = account_settings_id
        self.gateway = None

    def _http_request(self, *args, **kwargs):
        if not kwargs.get("full_url") and not self._base_url:
            self._resolve_primary_gateway()
        return super()._http_request(*args, **kwargs)

    def _resolve_primary_gateway(self):
        """Look up the admin hostname of the account's primary gateway."""
        clusters = self._http_request(
            method="get",
            full_url=CLOUD_CLUSTERS_URL,
            params={"accountSettingsId": self.account_settings_id},
            timeout=60,
        )
        if not isinstance(clusters, list):
            message = clusters.get("message") if isinstance(clusters, dict) else None
            raise DemistoException(f"{ACCOUNT_ERROR_MESSAGE}\nDetails: {message or clusters}")

        swg_cluster = next((c for c in clusters if c.get("productFamily") == "swg"), None) or {}
        primary = next((m for m in swg_cluster.get("members") or [] if m.get("primary") == 1), None) or {}
        gateway = (primary.get("cloudNode") or {}).get("adminInterfaceDns")
        if not gateway:
            raise DemistoException(f"No primary gateway was found for Account Settings ID {self.account_settings_id}.")

        demisto.debug(f"Using primary gateway {gateway}")
        self.gateway = gateway
        self._base_url = f"https://{gateway}"

    def _list_error_handler(self, res):
        if res.status_code == 422:
            resp = res.json()
            if resp["errorCode"] == 0:
                return True
        raise DemistoException(f"Bad request. Origin response from server: {res.text}")

    def _remove_from_list_error_handler(self, res):
        if res.status_code == 422:
            return True
            # resp = {'message': 'URL not found in list.'}
        raise DemistoException(f"Bad request. Origin response from server: {res.text}")

    def get_block_list(self, current_policy_being_edited=0):
        result = self._http_request(
            method="get",
            url_suffix="/json/controls/blockList",
            params={"currentPolicyBeingEdited": current_policy_being_edited},
        )
        return result

    def add_entity_to_block_list(
        self,
        url,
        current_policy_being_edited=1,
        direction=2,
        end_port=0,
        apply_global=0,
        is_regex=0,
        note="",
        priority=0,
        start_port=0,
        override_zero_trust=0,
    ):
        params = {
            "url": url,
            "direction": direction,
            "endPort": end_port,
            "global": apply_global,
            "isRegex": is_regex,
            "note": note,
            "priority": priority,
            "startPort": start_port,
            "overrideZeroTrust": override_zero_trust,
        }

        result = self._http_request(
            method="put",
            url_suffix="/json/controls/blockList",
            json_data=params,
            params={"currentPolicyBeingEdited": current_policy_being_edited},
            error_handler=self._list_error_handler,
            ok_codes=(200, 201, 202, 204, 422),
        )
        return result

    def remove_entity_from_block_list(self, url, current_policy_being_edited=1, direction=2, end_port=0, start_port=0):
        params = {
            "url": url,
            "currentPolicyBeingEdited": current_policy_being_edited,
            "direction": direction,
            "endPort": end_port,
            "startPort": start_port,
        }

        result = self._http_request(
            method="delete",
            url_suffix="/json/controls/blockList",
            params=params,
            ok_codes=(200, 201, 202, 204, 422),
            error_handler=self._remove_from_list_error_handler,
        )
        return result

    def add_entity_to_allow_list(
        self,
        url,
        current_policy_being_edited=1,
        apply_keyword=0,
        direction=2,
        end_port=0,
        apply_global=0,
        is_regex=0,
        note="",
        priority=0,
        start_port=0,
        time_url_expires_in_seconds=0,
        do_malware_scan=1,
        do_dlp_scan=1,
        do_file_checks=1,
        override_zero_trust=0,
        ssl_bypass=0,
    ):
        params = {
            "url": url,
            "applyKeyword": apply_keyword,
            "direction": direction,
            "endPort": end_port,
            "global": apply_global,
            "isRegex": is_regex,
            "note": note,
            "priority": priority,
            "startPort": start_port,
            "timedUrl": time_url_expires_in_seconds,
            "doMalwareScan": do_malware_scan,
            "doDlpScan": do_dlp_scan,
            "doFileChecks": do_file_checks,
            "overrideZeroTrust": override_zero_trust,
            "sslBypass": ssl_bypass,
        }

        result = self._http_request(
            method="put",
            url_suffix="/json/controls/allowList",
            json_data=params,
            params={"currentPolicyBeingEdited": current_policy_being_edited},
            error_handler=self._list_error_handler,
            ok_codes=(200, 201, 202, 204, 422),
        )
        return result

    def remove_entity_from_allow_list(self, url, current_policy_being_edited=1, direction=2, end_port=0, start_port=0):
        params = {
            "url": url,
            "currentPolicyBeingEdited": current_policy_being_edited,
            "direction": direction,
            "endPort": end_port,
            "startPort": start_port,
        }

        result = self._http_request(
            method="delete",
            url_suffix="/json/controls/allowList",
            params=params,
            ok_codes=(200, 201, 202, 204, 422),
            error_handler=self._remove_from_list_error_handler,
        )
        return result

    def get_url_reputation(self, url):
        """
        Get the reputation of a domain, IP, or URL.

        The iboss API endpoint is specifically named urlLookup because iboss treats all entities as URLs.
        Domains and IPs will be redirected to their URL representation when performing website heuristics and
        content/redirect analysis, and the actual indicator value will be otherwise checked against feeds and
        other relevant detection engines.
        @param url: The domain, IP, or URL to perform the `urlLookup` check against.
        @return:
        """
        data = {"url": url}
        result = self._http_request(method="post", url_suffix="/json/controls/urlLookup", json_data=data)
        return result

    def get_policy_layers(self):
        result = self._http_request(method="get", url_suffix="/json/controls/policyLayers/all")
        return result

    def get_policy_layer_by_name(self, name):
        data = self.get_policy_layers()
        entries = data.get("entries", [])
        entry = next(filter(lambda d: d.get("customCategoryName", "") == name, entries), None)

        if not entry:
            raise Exception(f"Policy layer with name `{name}` not found")

        return entry

    def add_entity_to_policy_layer_list(
        self,
        custom_category_id,
        custom_category_number,
        url,
        direction=2,
        end_port=0,
        is_regex=0,
        do_dlp_scan=1,
        do_malware_scan=1,
        note="",
        priority="",
        start_port=0,
        time_url_expires_in_seconds=0,
        do_file_checks=1,
        override_zero_trust=0,
        ssl_bypass=0,
        exception=0,
        apply_keyword_and_safe_search=0,
    ):
        json_data = {
            "customCategoryId": custom_category_id,
            "customCategoryNumber": custom_category_number,
            "url": url,
            "applyKeyword": 0,
            "applyKeywordAndSafeSearch": apply_keyword_and_safe_search,
            "priority": priority,
            "direction": direction,
            "doDlpScan": do_dlp_scan,
            "doMalwareScan": do_malware_scan,
            "startPort": start_port,
            "endPort": end_port,
            "isRegex": is_regex,
            "timedUrl": time_url_expires_in_seconds,
            "note": note,
            "doFileChecks": do_file_checks,
            "overrideZeroTrust": override_zero_trust,
            "sslBypass": ssl_bypass,
            "exception": exception,
        }

        result = self._http_request(
            method="put",
            url_suffix="/json/controls/policyLayers/urls",
            json_data=json_data,
            error_handler=self._list_error_handler,
            ok_codes=(200, 201, 202, 204, 422),
        )
        return result

    def remove_entity_from_policy_layer_list(
        self,
        custom_category_id,
        custom_category_number,
        url,
        direction=2,
        end_port=0,
        is_regex=0,
        do_dlp_scan=1,
        do_malware_scan=1,
        note="",
        priority="",
        start_port=0,
        time_url_expires_in_seconds=0,
        do_file_checks=1,
        override_zero_trust=0,
        ssl_bypass=0,
        exception=0,
        apply_keyword_and_safe_search=0,
    ):
        params = {
            "customCategoryId": custom_category_id,
            "customCategoryNumber": custom_category_number,
            "url": url,
            "applyKeyword": 0,
            "applyKeywordAndSafeSearch": apply_keyword_and_safe_search,
            "priority": priority,
            "direction": direction,
            "doDlpScan": do_dlp_scan,
            "doMalwareScan": do_malware_scan,
            "startPort": start_port,
            "endPort": end_port,
            "isRegex": is_regex,
            "timedUrl": time_url_expires_in_seconds,
            "note": note,
            "doFileChecks": do_file_checks,
            "overrideZeroTrust": override_zero_trust,
            "sslBypass": ssl_bypass,
            "exception": exception,
        }

        result = self._http_request(
            method="delete",
            url_suffix="/json/controls/policyLayers/urls",
            params=params,
            error_handler=self._list_error_handler,
            ok_codes=(200, 201, 202, 204, 422),
        )
        return result

    def get_policy_layer_list_entries(self, custom_category_id):
        params = {
            "customCategoryId": custom_category_id,
        }
        result = self._http_request(
            method="get", url_suffix="/json/controls/policyLayers/urls", params=params, ok_codes=(200, 201, 202, 204)
        )
        return result

    def update_entity_in_policy_layer_list(
        self,
        original_entity,
        custom_category_id,
        custom_category_number,
        url,
        direction=2,
        end_port=0,
        is_regex=0,
        do_dlp_scan=1,
        do_malware_scan=1,
        note="",
        priority="",
        start_port=0,
        time_url_expires_in_seconds=0,
        do_file_checks=1,
        override_zero_trust=0,
        ssl_bypass=0,
        exception=0,
        apply_keyword_and_safe_search=0,
    ):
        new_entity = {
            "customCategoryId": custom_category_id,
            "customCategoryNumber": custom_category_number,
            "url": url,
            "applyKeyword": "0",
            "applyKeywordAndSafeSearch": apply_keyword_and_safe_search,
            "priority": priority,
            "direction": direction,
            "doDlpScan": do_dlp_scan,
            "doMalwareScan": do_malware_scan,
            "startPort": start_port,
            "endPort": end_port,
            "isRegex": is_regex,
            "timedUrl": time_url_expires_in_seconds,
            "note": note,
            "doFileChecks": do_file_checks,
            "overrideZeroTrust": override_zero_trust,
            "sslBypass": ssl_bypass,
            "exception": exception,
            "isUpdate": 1,
        }

        # Add isUpdate = 0 to indicate original indicator
        # Add customCategoryNumber if not returned in original indicator
        _original_entity = copy.deepcopy(original_entity)
        _original_entity.update({"isUpdate": 0, "customCategoryNumber": custom_category_number})

        json_data = {
            "customCategoryId": custom_category_id,
            "urls": [new_entity, _original_entity],
        }

        result = self._http_request(
            method="post",
            url_suffix="/json/controls/policyLayers/urls",
            json_data=json_data,
        )
        return result


""" HELPER FUNCTIONS """


def _iboss_entity_lookup(client, entity):
    response = client.get_url_reputation(entity)
    category_names = response.get("categoryNames")
    if isinstance(category_names, list):
        # Gateways from 2025 on return the category names, including categories added after this table.
        response["categories"] = category_names
    else:
        bits = response.get("categories") or ""
        response["categories"] = [name for i, name in URL_CATEGORIES_DICT.items() if i < len(bits) and bits[i] == "1"]
    return response


def _iboss_find_matching_policy_layer_list_entry(entries, url, start_port, end_port):
    for entry in entries:
        if entry["url"] == url and entry["startPort"] == int(start_port) and entry["endPort"] == int(end_port):
            return entry
    return None


def reputation_calculate_dbot_score(reputation_data) -> int:
    # Engine fields are 1 (safe), 0 (detected), or -1 (unknown, disabled, or failed).
    if reputation_data.get("externalThreatFeedsLookupSuccess") == 1:
        return Common.DBotScore.BAD
    if any(reputation_data.get(field, -1) == 1 for field in REPUTATION_SAFE_FIELDS):
        return Common.DBotScore.GOOD
    elif any(reputation_data.get(field, -1) == 0 for field in REPUTATION_MALICIOUS_FIELDS):
        return Common.DBotScore.BAD
    elif any(reputation_data.get(field, -1) == 0 for field in REPUTATION_SUSPICIOUS_FIELDS):
        return Common.DBotScore.SUSPICIOUS
    elif reputation_data.get("newlyRegisteredDomainEnabled") == 1 and reputation_data.get("newlyRegisteredDomain") == 1:
        return Common.DBotScore.SUSPICIOUS
    else:
        return Common.DBotScore.NONE


def reputation_get_malicious_message(reputation_data, score) -> str:
    if score == Common.DBotScore.BAD:
        messages = [reputation_data.get(x).strip(".") for x in REPUTATION_MESSAGE_FIELDS if reputation_data.get(x)]
        if reputation_data.get("externalThreatFeedsLookupSuccess") == 1:
            feed = reputation_data.get("externalThreatFeedFriendlyName") or "unnamed feed"
            messages.append(f"Listed in external threat feed: {feed}")
        return "; ".join(messages)
    return ""


def reputation_calculate_engines(reputation_data: dict) -> tuple[int, int]:
    """
    Calculate the number of engines used and the number of engines that detected the entity as malicious.

    Each engine returns a key ending with "isSafeUrl" with a boolean value indicating if the engine determined if the
    entity is malicious or not. We must ignore the key that is `isSafeUrl` as this represents the overall disposition
    and not a particular engine.
    Args:
        reputation_data: iboss return data from the URL lookup response

    Returns:
        tuple of (engines_used, engines_malicious)
    """
    num_engines = 0
    num_positive_engines = 0
    for key, value in reputation_data.items():
        # Skip -1 (unknown, disabled, or failed): that engine gave no verdict.
        if key != "isSafeUrl" and key.endswith("IsSafeUrl") and value in (0, 1):
            num_engines += 1
            if value == 0:
                num_positive_engines += 1
    if reputation_data.get("externalThreatFeedsEnabled") == 1:
        num_engines += 1
        if reputation_data.get("externalThreatFeedsLookupSuccess") == 1:
            num_positive_engines += 1
    return num_engines, num_positive_engines


def reputation_get_headers(reputation_data: dict) -> list[str]:
    headers = REPUTATION_HEADERS_COMMON[:]

    if reputation_data.get("malwareEngineAnalysisEnabled", -1) == 1:
        headers.extend(REPUTATION_HEADERS_MALWARE_ENGINE_ANALYSIS_HEADERS)
    if reputation_data.get("reputationDatabaseEnabled", -1) == 1:
        headers.extend(REPUTATION_HEADERS_REPUTATION_DATABASE)
    headers.extend(REPUTATION_HEADERS_WEB_REQUEST_HEURISTIC_PROTECTION)
    if reputation_data.get("googleSafeBrowsingEnabled", -1) == 1:
        headers.extend(REPUTATION_HEADERS_GOOGLE_SAFE_BROWSING)
    if reputation_data.get("realtimeCloudLookupEnabled", -1) == 1:
        headers.extend(REPUTATION_HEADERS_REALTIME_CLOUD)
    if reputation_data.get("newlyRegisteredDomainEnabled", -1) == 1:
        headers.append("newlyRegisteredDomain")
    if reputation_data.get("externalThreatFeedsEnabled", -1) == 1:
        headers.extend(["externalThreatFeedsLookupSuccess", "externalThreatFeedFriendlyName"])

    return headers


def _get_validate_argument(name, args, default=None, validator=None, message="invalid argument", return_type=None):
    value = args.get(name, default)
    if return_type:
        value = return_type(value)

    if validator and not validator(value):
        raise ValueError(f"{name} ({value}) - {message}")

    return value


def _get_flag_argument(name, args, default):
    """Read a 0/1 argument, using the default when it is not given."""
    value = args.get(name)
    if value is None or value == "":
        value = default
    return _get_validate_argument(
        name, {name: value}, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )


class ZeroOneEnum(enum.Enum):
    """YML configuration key types."""

    ZERO = "0"
    ONE = "1"


class ZeroOneTwoEnum(enum.Enum):
    """YML configuration key types."""

    ZERO = "0"
    ONE = "1"
    TWO = "2"


""" COMMAND FUNCTIONS """


@metadata_collector.command(command_name="test-module")
def test_module(client: Client) -> str:
    """Tests API connectivity and authentication

    Returning 'ok' indicates that the integration works like it is supposed to.
    Connection to the service is successful.
    Raises exceptions if something goes wrong.

    :type client: ``Client``
    :param Client: client to use

    :return: 'ok' if test passed, anything else will fail the test.
    :rtype: ``str``
    """

    try:
        client.get_policy_layers()
        return "ok"
    except Exception as e:
        if ACCOUNT_ERROR_MESSAGE in str(e) or "access.denied" in str(e):
            return f"{ACCOUNT_ERROR_MESSAGE}\nDetails: {e}"
        if any(x in str(e) for x in ["401", "403", "Forbidden", "Unauthorized", "Please login", "Access denied"]):
            return f"{AUTH_ERROR_MESSAGE}\nDetails: {e}"
        raise


@metadata_collector.command(
    command_name="ip",
    description="Lookup reputation data for IP addresses.",
    multiple_output_prefixes=True,
    inputs_list=[
        InputArgument(name="ip", description="IP(s) to lookup.", required=True, is_array=True, default=True),
    ],
    outputs_list=[
        OutputArgument(name="Indicator", description="The indicator.", prefix="DBotScore"),
        OutputArgument(name="Type", description="The indicator type.", prefix="DBotScore"),
        OutputArgument(name="Vendor", description="The vendor.", prefix="DBotScore"),
        OutputArgument(name="Score", description="The DBot score.", prefix="DBotScore", output_type=int),
        OutputArgument(
            name="Description", description="The indicator context description", prefix="IP.Malicious", output_type=str
        ),
        OutputArgument(
            name="Vendor",
            description="The vendor that indicator context originated from.",
            prefix="IP.Malicious",
            output_type=str,
        ),
        OutputArgument(name="Address", description="The IP address.", prefix="IP", output_type="str"),
        OutputArgument(name="isSafeUrl", description="Whether entity is deemed safe", prefix="iboss", output_type=int),
        OutputArgument(name="categories", description="The entity categories.", prefix="iboss", output_type=[str]),
        OutputArgument(
            name="activeMalwareSubscription",
            description="Whether active malware subscription is active",
            prefix="DBotScore",
            output_type=int,
        ),
        OutputArgument(name="categorized", description="Whether entity is categorized.", prefix="iboss", output_type=int),
        OutputArgument(
            name="googleSafeBrowsingDescription", description="Google safe browsing description", prefix="iboss", output_type=str
        ),
        OutputArgument(name="message", description="Entity lookup message.", prefix="iboss", output_type=str),
        OutputArgument(name="url", description="The entity to perforum URL check on.", prefix="iboss", output_type=str),
        OutputArgument(
            name="googleSafeBrowsingEnabled",
            description="Whether Google safe browsing is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="googleSafeBrowsingIsSafeUrl",
            description="Whether entity deemed safe by Google safe browsing.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="googleSafeBrowsingSuccess",
            description="Whether Google safe browsing check was successful.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="googleSafeBrowsingSupport", description="Whether Google safe browsing is supported", output_type=str
        ),
        OutputArgument(
            name="malwareEngineAnalysisDescription",
            description="Malware engine analysis description",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="malwareEngineAnalysisEnabled",
            description="Whether the malware engine analysis is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="malwareEngineAnalysisSuccess",
            description="Whether the malware engine analysis check was successful.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="malwareEngineIsSafeUrl",
            description="Whether the entity was deemed safe by the malware engine.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="malwareEngineResultCode", description="The result code from the malware engine analysis", output_type=str
        ),
        OutputArgument(
            name="realtimeCloudLookupDomainIsGrey",
            description="Whether realtime cloud lookup is grey.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="realtimeCloudLookupDomainEnabled",
            description="Whether realtime cloud lookup is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="realtimeCloudLookupIsSafeUrl",
            description="Whether realtime cloud lookup determined entity is safe.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="realtimeCloudLookupRiskDescription",
            description="Realtime cloud lookup risk description.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="realtimeCloudLookupSuccess", description="Whether realtime cloud lookup chec was successful.", output_type=int
        ),
        OutputArgument(
            name="reputationDatabaseBotnetDetection",
            description="Whether reputation database detected a botnet.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="reputationDatabaseMalwareDetection",
            description="Whether reputation database detected malware.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="reputationDatabaseEnabled",
            description="Whether reputation database check is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="reputationDatabaseIsSafeUrl",
            description="Whether reputation database check determined entity is safe.",
            output_type=str,
        ),
        OutputArgument(
            name="reputationDatabaseLookupSuccess",
            description="Whether reputation database lookup was successful.",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicBlockUnreachableSites",
            description="Whether unreachable sites will be blocked.",
            output_type=int,
            prefix="iboss",
        ),
        OutputArgument(
            name="webRequestHeuristicDescription",
            description="The web request heuristic description.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicIsSafeUrl",
            description="Whether web request heuristics determined URL is safe.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelHighScore",
            description="The web request heuristic score high threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelLowScore",
            description="The web request heuristic score low threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelMediumScore",
            description="The web request heuristic score low threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelNoneScore",
            description="The web request heuristic score none threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionActionHigh",
            description="The web request heuristic protection action high threshold.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionActionLow",
            description="The web request heuristic protection action low threshold.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionActionMedium",
            description="The web request heuristic protection action medium threshold.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionLevel",
            description="The web request heuristic protection level.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicSuccess",
            description="Whether web request heuristic check was successful.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicSupport",
            description="Whether web request heuristic support enabled.",
            prefix="iboss",
            output_type=int,
        ),
    ],
)
def ip_lookup(client: Client, args: dict[str, Any]) -> List[CommandResults]:
    """
    Returns IP's reputation
    """
    ips = argToList(args.get("ip"))
    results: List[CommandResults] = []
    for ip in ips:
        if not is_ip_valid(ip, accept_v6_ips=True):  # check IP's validity
            raise ValueError(f'IP "{ip}" is not valid')
        try:
            raw_response = _iboss_entity_lookup(client, ip)
        except Exception as exception:
            # If anything happens, handle like there are no results
            err_msg = f'Could not process IP: "{ip}"\n {str(exception)}'
            demisto.debug(err_msg)
            raw_response = {}
        if data := raw_response:
            score = reputation_calculate_dbot_score(reputation_data=data)
            num_engines, num_positive_engines = reputation_calculate_engines(reputation_data=data)

            malicious_description = reputation_get_malicious_message(reputation_data=data, score=score)
            dbot_score = Common.DBotScore(
                indicator=ip,
                indicator_type=DBotScoreType.IP,
                integration_name=VENDOR_NAME,
                score=score,
                malicious_description=malicious_description,
            )

            headers = reputation_get_headers(reputation_data=data)
            readable_output = tableToMarkdown(f"{CONTEXT_PREFIX} Result for IP {ip}", data, headers=headers)
            ip_indicator = Common.IP(
                ip=ip, dbot_score=dbot_score, detection_engines=num_engines, positive_engines=num_positive_engines
            )
        else:  # no data
            dbot_score = Common.DBotScore(
                indicator=ip,
                indicator_type=DBotScoreType.IP,
                integration_name=VENDOR_NAME,
                score=Common.DBotScore.NONE,
            )
            readable_output = f"{CONTEXT_PREFIX} does not have details about IP: {ip} \n"
            ip_indicator = Common.IP(
                ip=ip,
                dbot_score=dbot_score,
            )
        result = CommandResults(
            outputs_prefix=f"{CONTEXT_PREFIX}.IP",
            outputs_key_field="url",
            outputs=data,
            indicator=ip_indicator,
            readable_output=readable_output,
            raw_response=raw_response,
        )
        results.append(result)
    return results


@metadata_collector.command(
    command_name="domain",
    description="Lookup reputation for domain names.",
    multiple_output_prefixes=True,
    inputs_list=[
        InputArgument(name="domain", description="Domain(s) to lookup.", required=True, is_array=True),
    ],
    outputs_list=[
        OutputArgument(name="Indicator", description="The indicator.", prefix="DBotScore"),
        OutputArgument(name="Type", description="The indicator type.", prefix="DBotScore"),
        OutputArgument(name="Vendor", description="The vendor.", prefix="DBotScore"),
        OutputArgument(name="Score", description="The DBot score.", prefix="DBotScore", output_type=int),
        OutputArgument(
            name="Description", description="The indicator context description", prefix="Domain.Malicious", output_type=str
        ),
        OutputArgument(
            name="Vendor",
            description="The vendor that indicator context originated from.",
            prefix="Domain.Malicious",
            output_type=str,
        ),
        OutputArgument(name="Name", description="The domain.", prefix="Domain", output_type="str"),
        OutputArgument(name="isSafeUrl", description="Whether entity is deemed safe", prefix="iboss", output_type=int),
        OutputArgument(name="categories", description="The entity categories.", prefix="iboss", output_type=[str]),
        OutputArgument(
            name="activeMalwareSubscription",
            description="Whether active malware subscription is active",
            prefix="DBotScore",
            output_type=int,
        ),
        OutputArgument(name="categorized", description="Whether entity is categorized.", prefix="iboss", output_type=int),
        OutputArgument(
            name="googleSafeBrowsingDescription", description="Google safe browsing description", prefix="iboss", output_type=str
        ),
        OutputArgument(name="message", description="Entity lookup message.", prefix="iboss", output_type=str),
        OutputArgument(name="url", description="The entity to perforum URL check on.", prefix="iboss", output_type=str),
        OutputArgument(
            name="googleSafeBrowsingEnabled",
            description="Whether Google safe browsing is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="googleSafeBrowsingIsSafeUrl",
            description="Whether entity deemed safe by Google safe browsing.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="googleSafeBrowsingSuccess",
            description="Whether Google safe browsing check was successful.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="googleSafeBrowsingSupport", description="Whether Google safe browsing is supported", output_type=str
        ),
        OutputArgument(
            name="malwareEngineAnalysisDescription",
            description="Malware engine analysis description",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="malwareEngineAnalysisEnabled",
            description="Whether the malware engine analysis is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="malwareEngineAnalysisSuccess",
            description="Whether the malware engine analysis check was successful.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="malwareEngineIsSafeUrl",
            description="Whether the entity was deemed safe by the malware engine.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="malwareEngineResultCode", description="The result code from the malware engine analysis", output_type=str
        ),
        OutputArgument(
            name="realtimeCloudLookupDomainIsGrey",
            description="Whether realtime cloud lookup is grey.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="realtimeCloudLookupDomainEnabled",
            description="Whether realtime cloud lookup is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="realtimeCloudLookupIsSafeUrl",
            description="Whether realtime cloud lookup determined entity is safe.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="realtimeCloudLookupRiskDescription",
            description="Realtime cloud lookup risk description.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="realtimeCloudLookupSuccess", description="Whether realtime cloud lookup chec was successful.", output_type=int
        ),
        OutputArgument(
            name="reputationDatabaseBotnetDetection",
            description="Whether reputation database detected a botnet.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="reputationDatabaseMalwareDetection",
            description="Whether reputation database detected malware.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="reputationDatabaseEnabled",
            description="Whether reputation database check is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="reputationDatabaseIsSafeUrl",
            description="Whether reputation database check determined entity is safe.",
            output_type=str,
        ),
        OutputArgument(
            name="reputationDatabaseLookupSuccess",
            description="Whether reputation database lookup was successful.",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicBlockUnreachableSites",
            description="Whether unreachable sites will be blocked.",
            output_type=int,
            prefix="iboss",
        ),
        OutputArgument(
            name="webRequestHeuristicDescription",
            description="The web request heuristic description.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicIsSafeUrl",
            description="Whether web request heuristics determined URL is safe.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelHighScore",
            description="The web request heuristic score high threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelLowScore",
            description="The web request heuristic score low threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelMediumScore",
            description="The web request heuristic score low threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelNoneScore",
            description="The web request heuristic score none threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionActionHigh",
            description="The web request heuristic protection action high threshold.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionActionLow",
            description="The web request heuristic protection action low threshold.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionActionMedium",
            description="The web request heuristic protection action medium threshold.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionLevel",
            description="The web request heuristic protection level.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicSuccess",
            description="Whether web request heuristic check was successful.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicSupport",
            description="Whether web request heuristic support enabled.",
            prefix="iboss",
            output_type=int,
        ),
    ],
)
def domain_lookup(client: Client, args: dict[str, Any]) -> List[CommandResults]:
    domains = argToList(args.get("domain"))
    results: List[CommandResults] = []
    for domain in domains:
        try:
            raw_response = _iboss_entity_lookup(client, domain)
        except Exception as exception:
            # If anything happens, handle like there are no results
            err_msg = f'Could not process domain: "{domain}"\n {str(exception)}'
            demisto.debug(err_msg)
            raw_response = {}
        if data := raw_response:
            score = reputation_calculate_dbot_score(reputation_data=data)
            num_engines, num_positive_engines = reputation_calculate_engines(reputation_data=data)

            malicious_description = reputation_get_malicious_message(reputation_data=data, score=score)
            dbot_score = Common.DBotScore(
                indicator=domain,
                indicator_type=DBotScoreType.DOMAIN,
                integration_name=VENDOR_NAME,
                score=score,
                malicious_description=malicious_description,
            )

            headers = reputation_get_headers(reputation_data=data)
            readable_output = tableToMarkdown(f"{CONTEXT_PREFIX} Result for domain {domain}", data, headers=headers)
            domain_indicator = Common.Domain(
                domain=domain, dbot_score=dbot_score, detection_engines=num_engines, positive_detections=num_positive_engines
            )
        else:  # no data
            dbot_score = Common.DBotScore(
                indicator=domain,
                indicator_type=DBotScoreType.DOMAIN,
                integration_name=VENDOR_NAME,
                score=Common.DBotScore.NONE,
            )
            readable_output = f"{CONTEXT_PREFIX} does not have details about domain: {domain} \n"
            domain_indicator = Common.Domain(
                domain=domain,
                dbot_score=dbot_score,
            )
        result = CommandResults(
            outputs_prefix=f"{CONTEXT_PREFIX}.Domain",
            outputs_key_field="url",
            outputs=data,
            indicator=domain_indicator,
            readable_output=readable_output,
            raw_response=raw_response,
        )
        results.append(result)
    return results


@metadata_collector.command(
    command_name="url",
    description="Lookup reputation data for URLs.",
    multiple_output_prefixes=True,
    inputs_list=[
        InputArgument(name="url", description="URL(s) to lookup.", required=True, is_array=True),
    ],
    outputs_list=[
        OutputArgument(name="Indicator", description="The indicator.", prefix="DBotScore"),
        OutputArgument(name="Type", description="The indicator type.", prefix="DBotScore"),
        OutputArgument(name="Vendor", description="The vendor.", prefix="DBotScore"),
        OutputArgument(name="Score", description="The DBot score.", prefix="DBotScore", output_type=int),
        OutputArgument(
            name="Description", description="The indicator context description", prefix="URL.Malicious", output_type=str
        ),
        OutputArgument(
            name="Vendor",
            description="The vendor that indicator context originated from.",
            prefix="URL.Malicious",
            output_type=str,
        ),
        OutputArgument(name="Data", description="The URL.", prefix="URL", output_type="str"),
        OutputArgument(name="isSafeUrl", description="Whether entity is deemed safe", prefix="iboss", output_type=int),
        OutputArgument(name="categories", description="The entity categories.", prefix="iboss", output_type=[str]),
        OutputArgument(
            name="activeMalwareSubscription",
            description="Whether active malware subscription is active",
            prefix="DBotScore",
            output_type=int,
        ),
        OutputArgument(name="categorized", description="Whether entity is categorized.", prefix="iboss", output_type=int),
        OutputArgument(
            name="googleSafeBrowsingDescription", description="Google safe browsing description", prefix="iboss", output_type=str
        ),
        OutputArgument(name="message", description="Entity lookup message.", prefix="iboss", output_type=str),
        OutputArgument(name="url", description="The entity to perforum URL check on.", prefix="iboss", output_type=str),
        OutputArgument(
            name="googleSafeBrowsingEnabled",
            description="Whether Google safe browsing is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="googleSafeBrowsingIsSafeUrl",
            description="Whether entity deemed safe by Google safe browsing.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="googleSafeBrowsingSuccess",
            description="Whether Google safe browsing check was successful.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="googleSafeBrowsingSupport", description="Whether Google safe browsing is supported", output_type=str
        ),
        OutputArgument(
            name="malwareEngineAnalysisDescription",
            description="Malware engine analysis description",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="malwareEngineAnalysisEnabled",
            description="Whether the malware engine analysis is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="malwareEngineAnalysisSuccess",
            description="Whether the malware engine analysis check was successful.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="malwareEngineIsSafeUrl",
            description="Whether the entity was deemed safe by the malware engine.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="malwareEngineResultCode", description="The result code from the malware engine analysis", output_type=str
        ),
        OutputArgument(
            name="realtimeCloudLookupDomainIsGrey",
            description="Whether realtime cloud lookup is grey.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="realtimeCloudLookupDomainEnabled",
            description="Whether realtime cloud lookup is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="realtimeCloudLookupIsSafeUrl",
            description="Whether realtime cloud lookup determined entity is safe.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="realtimeCloudLookupRiskDescription",
            description="Realtime cloud lookup risk description.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="realtimeCloudLookupSuccess", description="Whether realtime cloud lookup chec was successful.", output_type=int
        ),
        OutputArgument(
            name="reputationDatabaseBotnetDetection",
            description="Whether reputation database detected a botnet.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="reputationDatabaseMalwareDetection",
            description="Whether reputation database detected malware.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="reputationDatabaseEnabled",
            description="Whether reputation database check is enabled.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="reputationDatabaseIsSafeUrl",
            description="Whether reputation database check determined entity is safe.",
            output_type=str,
        ),
        OutputArgument(
            name="reputationDatabaseLookupSuccess",
            description="Whether reputation database lookup was successful.",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicBlockUnreachableSites",
            description="Whether unreachable sites will be blocked.",
            output_type=int,
            prefix="iboss",
        ),
        OutputArgument(
            name="webRequestHeuristicDescription",
            description="The web request heuristic description.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicIsSafeUrl",
            description="Whether web request heuristics determined URL is safe.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelHighScore",
            description="The web request heuristic score high threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelLowScore",
            description="The web request heuristic score low threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelMediumScore",
            description="The web request heuristic score low threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicLevelNoneScore",
            description="The web request heuristic score none threshold.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionActionHigh",
            description="The web request heuristic protection action high threshold.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionActionLow",
            description="The web request heuristic protection action low threshold.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionActionMedium",
            description="The web request heuristic protection action medium threshold.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicProtectionLevel",
            description="The web request heuristic protection level.",
            prefix="iboss",
            output_type=str,
        ),
        OutputArgument(
            name="webRequestHeuristicSuccess",
            description="Whether web request heuristic check was successful.",
            prefix="iboss",
            output_type=int,
        ),
        OutputArgument(
            name="webRequestHeuristicSupport",
            description="Whether web request heuristic support enabled.",
            prefix="iboss",
            output_type=int,
        ),
    ],
)
def url_lookup(client: Client, args: dict[str, Any]) -> List[CommandResults]:
    urls = argToList(args.get("url"))
    results: List[CommandResults] = []
    for url in urls:
        try:
            raw_response = _iboss_entity_lookup(client, url)
        except Exception as exception:
            # If anything happens, handle like there are no results
            err_msg = f'Could not process url: "{url}"\n {str(exception)}'
            demisto.debug(err_msg)
            raw_response = {}
        if data := raw_response:
            score = reputation_calculate_dbot_score(reputation_data=data)
            num_engines, num_positive_engines = reputation_calculate_engines(reputation_data=data)

            malicious_description = reputation_get_malicious_message(reputation_data=data, score=score)
            dbot_score = Common.DBotScore(
                indicator=url,
                indicator_type=DBotScoreType.URL,
                integration_name=VENDOR_NAME,
                score=score,
                malicious_description=malicious_description,
            )

            headers = reputation_get_headers(reputation_data=data)
            readable_output = tableToMarkdown(f"{CONTEXT_PREFIX} Result for URL {url}", data, headers=headers)
            url_indicator = Common.URL(
                url=url, dbot_score=dbot_score, detection_engines=num_engines, positive_detections=num_positive_engines
            )
        else:  # no data
            dbot_score = Common.DBotScore(
                indicator=url,
                indicator_type=DBotScoreType.URL,
                integration_name=VENDOR_NAME,
                score=Common.DBotScore.NONE,
            )
            readable_output = f"{CONTEXT_PREFIX} does not have details about URL: {url} \n"
            url_indicator = Common.URL(
                url=url,
                dbot_score=dbot_score,
            )
        result = CommandResults(
            outputs_prefix=f"{CONTEXT_PREFIX}.URL",
            outputs_key_field="url",
            outputs=data,
            indicator=url_indicator,
            readable_output=readable_output,
            raw_response=raw_response,
        )
        results.append(result)
    return results


@metadata_collector.command(
    command_name="iboss-add-entity-to-block-list",
    outputs_prefix="iboss.AddEntityToBlockList",
    description="Adds domains, IPs, and/or URLs to a block list.",
    inputs_list=[
        InputArgument(
            name="entity", description="Domains, IPs, and/or URLs to add to the block list.", required=True, is_array=True
        ),
        InputArgument(name="current_policy_being_edited", description="The group/policy number to update.", default="1"),
        InputArgument(name="direction", description="Which direction(s) to match.", options=["0", "1", "2"], default="2"),
        InputArgument(name="start_port", description="Which start port(s) to match; 0 indicates all ports.", default="0"),
        InputArgument(name="end_port", description="Which end port(s) to match; 0 indicates all ports.", default="0"),
        InputArgument(name="global", description="Whether to apply to all groups.", options=["0", "1"], default="0"),
        InputArgument(
            name="is_regex", description="Whether entity consists of a regex pattern.", options=["0", "1"], default="0"
        ),
        InputArgument(
            name="priority",
            description="Priority of entry (higher number takes precedence) when conflicting entry in the block list.",
            default="0",
        ),
        InputArgument(
            name="override_zero_trust",
            description="Whether the entry overrides zero trust policy.",
            options=["0", "1"],
            default="0",
        ),
        InputArgument(name="note", description="Note added to the entry.", required=False),
    ],
    outputs_list=[
        OutputArgument(name="message", description="Operation result.", output_type=str),
    ],
)
def add_entity_to_block_list_command(client: Client, args: dict[str, Any]) -> list[CommandResults]:
    """Adds domains, IPs, and/or URLs to a block list
    Args:
        client (Client): iboss client to use.
        entity (str): required. Domains, IPs, and/or URLs to add to a block list.
        current_policy_being_edited: required. The group/policy number to update. defaultValue=1.
        allow_keyword (ZeroOneEnum): Whether to enforced blocked keywords. Options=[0, 1]. defaultValue=0.
        direction: Which direction(s) to match. Options=[0, 1, 2]. defaultValue=2.
        start_port (ZeroOneTwoEnum): Which start port(s) to match. 0 indicates all ports. defaultValue=0.
        end_port (ZeroOneTwoEnum): Which end ports(s) to match. 0 indicates all ports. defaultValue=0.
        global (ZeroOneEnum): Whether to apply to all groups. defaultValue=0. Options=[0, 1]. defaultValue=0
        is_regex (ZeroOneEnum): Whether entity consists of a regex pattern. Options=[0, 1]. defaultValue=0
        priority: Priority of entry (higher number takes precedence) when conflicting entry in allow list.
        defaultValue=0
        time_url_expires_in_minutes: The expiration time in minutes for the entry
        (0 indicates an entry that does not expire). defaultValue=0.

    Returns: A ``CommandResults`` object that is then passed to ``return_results``, that contains the update result
    of the entry.

    Context Outputs:
        message (str): Update result.
    """

    entities = _get_validate_argument("entity", args, validator=lambda x: x and len(x) > 0, message="value is not specified")

    current_policy_being_edited = _get_validate_argument(
        "current_policy_being_edited",
        args,
        validator=lambda x: (x or x == 0) and x > 0,
        message="value must be >= 0",
        return_type=int,
    )
    direction = _get_validate_argument(
        "direction", args, validator=lambda x: x in [0, 1, 2], message="value must be 0, 1, or 2", return_type=int
    )
    end_port = _get_validate_argument(
        "end_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )
    apply_global = _get_validate_argument(
        "global", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )
    is_regex = _get_validate_argument(
        "is_regex", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )
    priority = _get_validate_argument(
        "priority", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )
    start_port = _get_validate_argument(
        "start_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )
    override_zero_trust = _get_flag_argument("override_zero_trust", args, 0)

    note = _get_validate_argument("note", args)

    command_results = []

    for entry in argToList(entities):
        result = client.add_entity_to_block_list(
            url=entry,
            current_policy_being_edited=current_policy_being_edited,
            direction=direction,
            end_port=end_port,
            apply_global=apply_global,
            is_regex=is_regex,
            note=note,
            priority=priority,
            start_port=start_port,
            override_zero_trust=override_zero_trust,
        )

        # Update with friendlier message when user attempts to remove entry that is not present on list
        message = result.get("message", "")
        if "No changes made to list" in message:
            result["message"] = (
                f"`{entry}` is already in policy {current_policy_being_edited} block list and covers "
                f"the domain entry being added. No changes made to list. "
            )
        else:
            result["message"] = f"`{entry}` successfully added to policy {current_policy_being_edited} block list."

        command_results.append(
            CommandResults(
                readable_output=result.get("message"),
                outputs_prefix="iboss.AddEntityToBlockList",
                outputs_key_field="message",
                outputs=result,
            )
        )

    return command_results


@metadata_collector.command(
    command_name="iboss-remove-entity-from-block-list",
    description="Removes domains, IPs, and/or URLs to a block list.",
    outputs_prefix="iboss.RemoveEntityFromBlockList",
    inputs_list=[
        InputArgument(
            name="entity", description="Domains, IPs, and/or URLs to remove from a block list.", required=True, is_array=True
        ),
        InputArgument(name="current_policy_being_edited", description="The group/policy number to update.", default="1"),
    ],
    outputs_list=[OutputArgument(name="message", description="Operation result.", output_type=str)],
)
def remove_entity_from_block_list_command(client: Client, args: dict[str, Any]) -> list[CommandResults]:
    entities = _get_validate_argument("entity", args, validator=lambda x: x and len(x) > 0, message="value is not specified")

    current_policy_being_edited = _get_validate_argument(
        "current_policy_being_edited",
        args,
        validator=lambda x: (x or x == 0) and x > 0,
        message="value must be >= 0",
        return_type=int,
    )

    start_port = _get_validate_argument(
        "start_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    end_port = _get_validate_argument(
        "end_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    direction = _get_validate_argument(
        "direction", args, validator=lambda x: x in [0, 1, 2], message="value must be 0, 1, or 2", return_type=int
    )

    command_results = []
    for entry in argToList(entities):
        result = client.remove_entity_from_block_list(
            url=entry,
            current_policy_being_edited=current_policy_being_edited,
            start_port=start_port,
            end_port=end_port,
            direction=direction,
        )

        # Update with friendlier message when user attempts to remove entry that is not present on list
        if result.get("errorCode", -1) == 0 and result.get("message", "") == "Failed to remove URL.":
            result["message"] = f"`{entry}` not found in policy {current_policy_being_edited} block list."
            result.pop("errorCode", None)
        else:
            result["message"] = f"`{entry}` removed from policy {current_policy_being_edited} block list."

        command_results.append(
            CommandResults(
                readable_output=result["message"],
                outputs_prefix="iboss.RemoveEntityFromBlockList",
                outputs_key_field="message",
                outputs=result,
            )
        )

    return command_results


@metadata_collector.command(
    command_name="iboss-add-entity-to-allow-list",
    outputs_prefix="iboss.AddEntityToAllowList",
    description="Adds domains, IPs, and/or URLs to an allow list.",
    inputs_list=[
        InputArgument(
            name="entity", description="Domains, IPs, and/or URLs to add to an allow list.", required=True, is_array=True
        ),
        InputArgument(name="current_policy_being_edited", description="The group/policy number to update.", default="1"),
        InputArgument(
            name="allow_keyword",
            description="Whether to apply keyword filtering to the allowed entry.",
            options=["0", "1"],
            default="0",
        ),
        InputArgument(name="direction", description="Which direction(s) to match.", options=["0", "1", "2"], default="2"),
        InputArgument(name="start_port", description="Which start port(s) to match; 0 indicates all ports.", default="0"),
        InputArgument(name="end_port", description="Which end port(s) to match; 0 indicates all ports.", default="0"),
        InputArgument(name="global", description="Whether to apply to all groups.", options=["0", "1"], default="0"),
        InputArgument(
            name="is_regex", description="Whether entity consists of a regex pattern.", options=["0", "1"], default="0"
        ),
        InputArgument(
            name="priority",
            description="Priority of entry (higher number takes precedence) when conflicting entry in allow list.",
            default="0",
        ),
        InputArgument(
            name="time_url_expires_in_minutes",
            description="The expiration time in minutes for the entry (0 indicates an entry that does not expire).",
            default="0",
        ),
        InputArgument(
            name="do_malware_scan", description="Whether to scan allowed traffic for malware.", options=["0", "1"], default="1"
        ),
        InputArgument(
            name="do_dlp_scan",
            description="Whether to apply data loss prevention (DLP) scanning to allowed traffic.",
            options=["0", "1"],
            default="1",
        ),
        InputArgument(
            name="do_file_checks", description="Whether to apply file checks to allowed traffic.", options=["0", "1"], default="1"
        ),
        InputArgument(
            name="override_zero_trust",
            description="Whether the entry overrides zero trust policy.",
            options=["0", "1"],
            default="0",
        ),
        InputArgument(
            name="ssl_bypass", description="Whether to bypass SSL decryption for the entry.", options=["0", "1"], default="0"
        ),
        InputArgument(name="note", description="Note added to the entry.", required=False),
    ],
    outputs_list=[
        OutputArgument(name="message", description="Operation result.", output_type=str),
    ],
)
def add_entity_to_allow_list_command(client: Client, args: dict[str, Any]) -> list[CommandResults]:
    """Adds domains, IPs, and/or URLs to an allow list

    Args:
        client (Client): iboss client to use.
        entity: required. Domains, IPs, and/or URLs to add to an allow list.
        current_policy_being_edited: required. The group/policy number to update. defaultValue=1.
        allow_keyword (ZeroOneEnum): Whether to enforced blocked keywords. Options=[0, 1]. defaultValue=0.
        direction: Which direction(s) to match. Options=[0, 1, 2]. defaultValue=2.
        start_port (ZeroOneTwoEnum): Which start port(s) to match. 0 indicates all ports. defaultValue=0.
        end_port (ZeroOneTwoEnum): Which end ports(s) to match. 0 indicates all ports. defaultValue=0.
        global (ZeroOneEnum): Whether to apply to all groups. defaultValue=0. Options=[0, 1]. defaultValue=0
        is_regex (ZeroOneEnum): Whether entity consists of a regext pattern. Options=[0, 1]. defaultValue=0
        time_url_expires_in_minutes: The expiration time in minutes for the entry
            (0 indicates an entry that does not expire). defaultValue=0.

    Returns:
        A ``CommandResults`` object that is then passed to ``return_results``, t
            hat contains the update result of the entry.

    Context Outputs:
        message (str): Update result.
    """

    entities = _get_validate_argument("entity", args, validator=lambda x: x and len(x) > 0, message="value is not specified")

    current_policy_being_edited = _get_validate_argument(
        "current_policy_being_edited",
        args,
        validator=lambda x: (x or x == 0) and x > 0,
        message="value must be >= 0",
        return_type=int,
    )
    apply_keyword = _get_flag_argument("allow_keyword", args, 0)
    direction = _get_validate_argument(
        "direction", args, validator=lambda x: x in [0, 1, 2], message="value must be 0, 1, or 2", return_type=int
    )
    end_port = _get_validate_argument(
        "end_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )
    apply_global = _get_validate_argument(
        "global", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )
    is_regex = _get_validate_argument(
        "is_regex", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )
    note = _get_validate_argument("note", args)
    priority = _get_validate_argument(
        "priority", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )
    start_port = _get_validate_argument(
        "start_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )
    time_url_expires_in_minutes = _get_validate_argument(
        "time_url_expires_in_minutes",
        args,
        default="0",
        validator=lambda x: (x or x == 0) and x >= 0,
        message="value must be >= 0",
        return_type=int,
    )
    do_malware_scan = _get_flag_argument("do_malware_scan", args, 1)
    do_dlp_scan = _get_flag_argument("do_dlp_scan", args, 1)
    do_file_checks = _get_flag_argument("do_file_checks", args, 1)
    override_zero_trust = _get_flag_argument("override_zero_trust", args, 0)
    ssl_bypass = _get_flag_argument("ssl_bypass", args, 0)

    command_results = []

    for entry in argToList(entities):
        result = client.add_entity_to_allow_list(
            url=entry,
            current_policy_being_edited=current_policy_being_edited,
            apply_keyword=apply_keyword,
            direction=direction,
            end_port=end_port,
            apply_global=apply_global,
            is_regex=is_regex,
            note=note,
            priority=priority,
            start_port=start_port,
            time_url_expires_in_seconds=time_url_expires_in_minutes * 60,
            do_malware_scan=do_malware_scan,
            do_dlp_scan=do_dlp_scan,
            do_file_checks=do_file_checks,
            override_zero_trust=override_zero_trust,
            ssl_bypass=ssl_bypass,
        )

        # Update with friendlier message when user attempts to remove entry that is not present on list
        message = result.get("message", "")
        if "No changes made to list" in message:
            result["message"] = (
                f"`{entry}` is already in policy {current_policy_being_edited} allow list and covers "
                f"the domain entry being added. No changes made to list. "
            )
        else:
            result["message"] = f"`{entry}` successfully added to policy {current_policy_being_edited} allow list."

        command_results.append(
            CommandResults(
                readable_output=result.get("message"),
                outputs_prefix="iboss.AddEntityToAllowList",
                outputs_key_field="message",
                outputs=result,
            )
        )

    return command_results


@metadata_collector.command(
    command_name="iboss-remove-entity-from-allow-list",
    outputs_prefix="iboss.RemoveEntityFromAllowList",
    description="Removes domains, IPs, and/or URLs from an allow list",
    inputs_list=[
        InputArgument(
            name="entity", description="Domains, IPs, and/or URLs to remove from an allow list.", required=True, is_array=True
        ),
        InputArgument(name="current_policy_being_edited", description="The group/policy number to update.", default="1"),
        InputArgument(name="direction", description="Which direction(s) to match. Options=[0, 1, 2].", default="2"),
        InputArgument(name="start_port", description="Which start port(s) to match. 0 indicates all ports.", default="0"),
        InputArgument(name="end_port", description="Which end ports(s) to match. 0 indicates all ports.", default="0"),
    ],
    outputs_list=[OutputArgument(name="message", description="Operation result.", output_type=str)],
)
def remove_entity_from_allow_list_command(client: Client, args: dict[str, Any]) -> list[CommandResults]:
    entities = _get_validate_argument("entity", args, validator=lambda x: x and len(x) > 0, message="value is not specified")

    current_policy_being_edited = _get_validate_argument(
        "current_policy_being_edited",
        args,
        validator=lambda x: (x or x == 0) and x > 0,
        message="value must be >= 0",
        return_type=int,
    )

    start_port = _get_validate_argument(
        "start_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    end_port = _get_validate_argument(
        "end_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    direction = _get_validate_argument(
        "direction", args, validator=lambda x: x in [0, 1, 2], message="value must be 0, 1, or 2", return_type=int
    )

    command_results = []
    for entry in argToList(entities):
        result = client.remove_entity_from_allow_list(
            url=entry,
            current_policy_being_edited=current_policy_being_edited,
            start_port=start_port,
            end_port=end_port,
            direction=direction,
        )

        # Update with friendlier message when user attempts to remove entry that is not present on list
        if result.get("errorCode", -1) == 0 and result.get("message", "") == "Failed to remove URL.":
            result["message"] = f"`{entry}` not found in policy {current_policy_being_edited} allow list."
        else:
            result["message"] = f"`{entry}` removed from policy {current_policy_being_edited} allow list."

        command_results.append(
            CommandResults(
                readable_output=result["message"],
                outputs_prefix="iboss.RemoveEntityFromAllowList",
                outputs_key_field="message",
                outputs=result,
            )
        )

    return command_results


def add_entity_to_policy_layer_list_command(client: Client, args: dict[str, Any]) -> CommandResults:
    policy_layer_name = _get_validate_argument(
        "policy_layer_name", args, validator=lambda x: x and len(x) > 0, message="value is not specified"
    )

    urls = _get_validate_argument("entity", args, validator=lambda x: x and len(x) > 0, message="value is not specified")

    start_port = _get_validate_argument(
        "start_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    end_port = _get_validate_argument(
        "end_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    direction = _get_validate_argument(
        "direction", args, validator=lambda x: x in [0, 1, 2], message="value must be 0, 1, or 2", return_type=int
    )

    do_dlp_scan = _get_validate_argument(
        "do_dlp_scan", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )

    do_malware_scan = _get_validate_argument(
        "do_malware_scan", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )

    note = _get_validate_argument("note", args)

    priority = _get_validate_argument(
        "priority", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    upsert = _get_validate_argument(
        "upsert", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )

    time_url_expires_in_seconds = _get_validate_argument(
        "time_url_expires_in_seconds",
        args,
        validator=lambda x: (x or x == 0) and x >= 0,
        message="value must be >= 0",
        return_type=int,
    )

    is_regex = _get_validate_argument(
        "is_regex", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )

    do_file_checks = _get_flag_argument("do_file_checks", args, 1)
    override_zero_trust = _get_flag_argument("override_zero_trust", args, 0)
    ssl_bypass = _get_flag_argument("ssl_bypass", args, 0)
    exception = _get_flag_argument("exception", args, 0)
    apply_keyword_and_safe_search = _get_flag_argument("apply_keyword_and_safe_search", args, 0)

    policy_layer = client.get_policy_layer_by_name(policy_layer_name)
    custom_category_id = policy_layer.get("customCategoryId", None)
    custom_category_number = policy_layer.get("customCategoryNumber", None)

    results = []
    for url in argToList(urls):
        result = client.add_entity_to_policy_layer_list(
            url=url,
            custom_category_id=custom_category_id,
            custom_category_number=custom_category_number,
            start_port=start_port,
            end_port=end_port,
            direction=direction,
            do_dlp_scan=do_dlp_scan,
            do_malware_scan=do_malware_scan,
            note=note,
            priority=priority,
            time_url_expires_in_seconds=time_url_expires_in_seconds,
            is_regex=is_regex,
            do_file_checks=do_file_checks,
            override_zero_trust=override_zero_trust,
            ssl_bypass=ssl_bypass,
            exception=exception,
            apply_keyword_and_safe_search=apply_keyword_and_safe_search,
        )

        # Update with friendlier message when user attempts to remove entry that is not present on list
        message = result.get("message", "")
        if "No changes made to list" in message:
            result["message"] = (
                f"{url} is already in policy layer `{policy_layer_name}` and covers "
                f"the domain entry being added. No changes made to list. "
            )
        elif "success" in message.lower():
            result["message"] = f"{url} successfully added to policy layer `{policy_layer_name}`."

        # Update entity if upsert is enabled and entity already exists in policy layer
        if "No changes made to list" in message and upsert == 1:
            policy_layer_list_entries = client.get_policy_layer_list_entries(custom_category_id)
            policy_layer_list_entries = policy_layer_list_entries["entries"]

            original_entry = _iboss_find_matching_policy_layer_list_entry(
                entries=policy_layer_list_entries, url=url, start_port=start_port, end_port=end_port
            )

            result = client.update_entity_in_policy_layer_list(
                original_entity=original_entry,
                url=url,
                custom_category_id=custom_category_id,
                custom_category_number=custom_category_number,
                start_port=start_port,
                end_port=end_port,
                direction=direction,
                do_dlp_scan=do_dlp_scan,
                do_malware_scan=do_malware_scan,
                note=note,
                priority=priority,
                time_url_expires_in_seconds=time_url_expires_in_seconds,
                is_regex=is_regex,
                do_file_checks=do_file_checks,
                override_zero_trust=override_zero_trust,
                ssl_bypass=ssl_bypass,
                exception=exception,
                apply_keyword_and_safe_search=apply_keyword_and_safe_search,
            )

            if "Successfully" in result["message"]:
                result["message"] = f"Successfully updated {url} in policy layer `{policy_layer_name}`."
        result["entity"] = url
        results.append(result)

    return CommandResults(
        readable_output=tableToMarkdown("Results", results, headers=["entity", "message"]),  # result["message"],
        outputs_prefix="iboss.AddEntityToPolicyLayerList",
        outputs_key_field="message",
        outputs=results,
    )


def remove_entity_from_policy_layer_list_command(client: Client, args: dict[str, Any]) -> CommandResults:
    policy_layer_name = _get_validate_argument(
        "policy_layer_name", args, validator=lambda x: x and len(x) > 0, message="value is not specified"
    )

    urls = _get_validate_argument("entity", args, validator=lambda x: x and len(x) > 0, message="value is not specified")

    start_port = _get_validate_argument(
        "start_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    end_port = _get_validate_argument(
        "end_port", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    direction = _get_validate_argument(
        "direction", args, validator=lambda x: x in [0, 1, 2], message="value must be 0, 1, or 2", return_type=int
    )

    do_dlp_scan = _get_validate_argument(
        "do_dlp_scan", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )

    do_malware_scan = _get_validate_argument(
        "do_malware_scan", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )

    note = _get_validate_argument("note", args)

    priority = _get_validate_argument(
        "priority", args, validator=lambda x: (x or x == 0) and x >= 0, message="value must be >= 0", return_type=int
    )

    time_url_expires_in_seconds = _get_validate_argument(
        "time_url_expires_in_seconds",
        args,
        validator=lambda x: (x or x == 0) and x >= 0,
        message="value must be >= 0",
        return_type=int,
    )

    is_regex = _get_validate_argument(
        "is_regex", args, validator=lambda x: x in [0, 1], message="value must be 0 or 1", return_type=int
    )

    do_file_checks = _get_flag_argument("do_file_checks", args, 1)
    override_zero_trust = _get_flag_argument("override_zero_trust", args, 0)
    ssl_bypass = _get_flag_argument("ssl_bypass", args, 0)
    exception = _get_flag_argument("exception", args, 0)
    apply_keyword_and_safe_search = _get_flag_argument("apply_keyword_and_safe_search", args, 0)

    policy_layer = client.get_policy_layer_by_name(policy_layer_name)
    custom_category_id = policy_layer.get("customCategoryId", None)
    custom_category_number = policy_layer.get("customCategoryNumber", None)

    results = []
    for url in argToList(urls):
        result = client.remove_entity_from_policy_layer_list(
            url=url,
            custom_category_id=custom_category_id,
            custom_category_number=custom_category_number,
            start_port=start_port,
            end_port=end_port,
            direction=direction,
            do_dlp_scan=do_dlp_scan,
            do_malware_scan=do_malware_scan,
            note=note,
            priority=priority,
            time_url_expires_in_seconds=time_url_expires_in_seconds,
            is_regex=is_regex,
            do_file_checks=do_file_checks,
            override_zero_trust=override_zero_trust,
            ssl_bypass=ssl_bypass,
            exception=exception,
            apply_keyword_and_safe_search=apply_keyword_and_safe_search,
        )

        # Update with friendlier message when user attempts to remove entry that is not present on list
        message = result.get("message", "")
        if result.get("errorCode", -1) == 0 and "failed to remove" in message.lower():
            result["message"] = f"{url} not found in policy layer `{policy_layer_name}`."
        elif "success" in message:
            result["message"] = f"{url} removed from policy layer `{policy_layer_name}`."

        result["entity"] = url
        results.append(result)

    return CommandResults(
        readable_output=tableToMarkdown("Results", results, headers=["entity", "message"]),  # result["message"],
        outputs_prefix="iboss.RemoveEntityFromPolicyLayerList",
        outputs_key_field="message",
        outputs=results,
    )


""" MAIN FUNCTION """


def main() -> None:
    """main function, parses params and runs command functions"""

    demisto.debug("Enter MAIN method")

    args = demisto.args()
    params = demisto.params()
    command = demisto.command()

    api_key = (params.get("api_key") or {}).get("password")
    account_settings_id = str(params.get("account_settings_id") or "").strip()

    verify_certificate = not params.get("insecure", False)
    proxy = params.get("proxy", False)

    demisto.debug(f"Command being called is {command}")
    try:
        if not api_key:
            raise ValueError("API Key is required.")
        if not account_settings_id.isdigit():
            raise ValueError("Account Settings ID must be a number.")

        client = Client(api_key=api_key, account_settings_id=account_settings_id, verify=verify_certificate, proxy=proxy)

        if command == "test-module":
            return_results(test_module(client))
        elif command == "ip":
            return_results(ip_lookup(client, args))
        elif command == "url":
            return_results(url_lookup(client, args))
        elif command == "domain":
            return_results(domain_lookup(client, args))
        elif command == "iboss-add-entity-to-block-list":
            return_results(add_entity_to_block_list_command(client, args))
        elif command == "iboss-remove-entity-from-block-list":
            return_results(remove_entity_from_block_list_command(client, args))
        elif command == "iboss-add-entity-to-allow-list":
            return_results(add_entity_to_allow_list_command(client, args))
        elif command == "iboss-remove-entity-from-allow-list":
            return_results(remove_entity_from_allow_list_command(client, args))
        elif command == "iboss-add-entity-to-policy-layer-list":
            return_results(add_entity_to_policy_layer_list_command(client, args))
        elif command == "iboss-remove-entity-from-policy-layer-list":
            return_results(remove_entity_from_policy_layer_list_command(client, args))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")

    # Log exceptions and return errors
    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}")


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
