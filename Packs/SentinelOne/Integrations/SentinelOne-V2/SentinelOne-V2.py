import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
import io
import json
import time
import requests
import traceback
from datetime import datetime
import zipfile
from collections.abc import Callable

import urllib3

from dateutil.parser import parse

""" IMPORTS """

# Disable insecure warnings
urllib3.disable_warnings()

""" GLOBALS """

IS_VERSION_2_1: bool
OS_COUNT = 4

MIRROR_DIRECTION = {
    "None": None,
    "Incoming": "In",
    "Outgoing": "Out",
    "Incoming And Outgoing": "Both",
}

INCIDENT_STATUS = {"in_progress", "resolved", "unresolved"}
SENTINELONE_INCIDENT_OUTGOING_ARGS = {
    "analystVerdict": "Analyst verdict of the incident",
    "incidentStatus": "Incident status",
    "uamStatus": "UAM alert status",
    "uamAnalystVerdict": "UAM alert analyst verdict",
}
ANALYST_VERDICT = {
    "True positive": "true_positive",
    "Suspicious": "suspicious",
    "False positive": "false_positive",
    "Undefined": "undefined",
}
THREAT_STATUS = {
    "Unresolved": "unresolved",
    "Resolved": "resolved",
    "In progress": "in_progress",
}
UAM_ALERT_STATUS = {
    "New": "NEW",
    "In progress": "IN_PROGRESS",
    "Resolved": "RESOLVED",
}
# Reverse: API enum value → XSOAR display label (matches singleSelect field values)
UAM_ALERT_STATUS_INCOMING = {v: k for k, v in UAM_ALERT_STATUS.items()}
UAM_ANALYST_VERDICT = {
    "False positive - Benign": "FALSE_POSITIVE_BENIGN",
    "False positive - Benign but suspicious": "FALSE_POSITIVE_BENIGN_BUT_SUSPICIOUS",
    "False positive - System error": "FALSE_POSITIVE_SYSTEM_ERROR",
    "False positive - Undefined": "FALSE_POSITIVE_UNDEFINED",
    "False positive - User error": "FALSE_POSITIVE_USER_ERROR",
    "True positive - Advanced persistent threat": "TRUE_POSITIVE_ADVANCED_PERSISTENT_THREAT",
    "True positive - Benign": "TRUE_POSITIVE_BENIGN",
    "True positive - Benign but suspicious": "TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS",
    "True positive - Data exfiltration": "TRUE_POSITIVE_DATA_EXFILTRATION",
    "True positive - Denial of service": "TRUE_POSITIVE_DENIAL_OF_SERVICE",
    "True positive - Exploitation tools": "TRUE_POSITIVE_EXPLOITATION_TOOLS",
    "True positive - Insider threat": "TRUE_POSITIVE_INSIDER_THREAT",
    "True positive - Malware": "TRUE_POSITIVE_MALWARE",
    "True positive - Phishing attack": "TRUE_POSITIVE_PHISHING_ATTACK",
    "True positive - Policy violation": "TRUE_POSITIVE_POLICY_VIOLATION",
    "True positive - PUA/Adware": "TRUE_POSITIVE_PUA_ADWARE",
    "True positive - Ransomware": "TRUE_POSITIVE_RANSOMWARE",
    "True positive - Unauthorized access": "TRUE_POSITIVE_UNAUTHORIZED_ACCESS",
    "True positive - Undefined": "TRUE_POSITIVE_UNDEFINED",
    "Undefined": "UNDEFINED",
}
# Reverse: API enum value → XSOAR display label (matches singleSelect field values)
UAM_ANALYST_VERDICT_INCOMING = {v: k for k, v in UAM_ANALYST_VERDICT.items()}

UAM_SEVERITY_MAPPING = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0.5}

# Delay the UAM fetch window by this amount to allow S1 indexing to complete before querying.
# UAM team confirmed alert indexing takes "a few seconds to a minute" after creation.
UAM_FETCH_DELAY_MS = 5 * 60 * 1000  # 5 minutes in milliseconds
PLATFORM_RULE_TAGS = ("emergingThreat", "autoDefault", "core")
DEFAULT_PLATFORM_RULE_TAG = "emergingThreat"
PLATFORM_RULE_SCOPE_LEVELS = ("global", "account", "site", "group")
DEFAULT_PLATFORM_RULES_LIMIT = 50
DEFAULT_UAM_ALERTS_LIMIT = 50
UAM_ALERTS_MAX_PAGE_SIZE = 1000

# Fields requested for every alert by the UAM GraphQL queries.
UAM_ALERT_NODE_FIELDS = """
id
name
description
severity
status
result
analystVerdict
attackSurfaces
classification
confidenceLevel
externalId
createdAt
updatedAt
firstSeenAt
lastSeenAt
detectedAt
noteExists
dataSources
storylineId
ticketId
fileName
fileHash
analytics {
uid
name
type
typeValue
category
}
assignee {
userId
fullName
email
}
detectionSource {
product
vendor
engine
}
asset {
id
name
agentUuid
agentVersion
assetTypeClassifier
category
subcategory
type
connectivityToConsole
osType
osVersion
pendingReboot
lastLoggedInUser
policy
}
detectionTime {
asset {
    agentVersion
    consoleIpAddress
    domain
    ipV4
    ipV6
    lastLoggedInUser
    osName
    osRevision
    osType
    policy
    subscriptionTime
}
attacker {
    host
    ip
}
cloud {
    accountId
    cloudProvider
    image
    instanceId
    instanceSize
    location
    network
    providerDetails {
    ... on DetectionAws {
        accountId
        imageId
        instanceId
        instanceType
        region
        role
        securityGroups
        subnetIds
        tags
        vpcId
    }
    ... on DetectionAzure {
        imageId
        instanceId
        instanceType
        region
        resourceGroup
        subscriptionId
        tags
    }
    ... on DetectionGcp {
        imageId
        instanceId
        instanceType
        projectId
        serviceAccount
        tags
        vpcId
        zone
    }
    }
    tags
}
kubernetes {
    clusterName
    namespaceName
    nodeName
    podName
    containerId
    containerImageName
    containerLabels
    containerName
    containerNetworkStatus
    controllerName
    controllerType
    controllerLabels
    namespaceLabels
    nodeLabels
    podLabels
}
scope {
    accountId
    accountName
    groupName
    siteName
}
targetUser {
    name
    emailAddress
    domain
}
}
process {
cmdLine
parentName
file {
    certSubject
    md5
    name
    path
    sha1
    sha256
}
}
realTime {
scope {
    account {
    id
    name
    }
    group {
    id
    name
    }
    site {
    id
    name
    }
}
}
"""

""" HELPER FUNCTIONS """


def get_threats_outputs(threats, rank: int = 0):
    for threat in threats:
        threat_rank = int(threat.get("rank") or 0)
        if IS_VERSION_2_1 or threat_rank >= rank:
            threat_info = threat.get("threatInfo", {}) if IS_VERSION_2_1 else threat
            agent_realtime_info = threat.get("agentRealtimeInfo", {}) if IS_VERSION_2_1 else threat
            entry = {
                "ID": threat.get("id"),
                "AgentComputerName": agent_realtime_info.get("agentComputerName"),
                "CreatedDate": threat_info.get("createdAt"),
                "SiteID": agent_realtime_info.get("siteId"),
                "SiteName": agent_realtime_info.get("siteName"),
                "Classification": threat_info.get("classification"),
                "ClassificationSource": threat_info.get("classificationSource"),
                "MitigationStatus": threat_info.get("mitigationStatus"),
                "AgentID": agent_realtime_info.get("agentId"),
                "ConfidenceLevel": threat_info.get("confidenceLevel"),
                "FileContentHash": threat_info.get("sha1") if IS_VERSION_2_1 else threat_info.get("fileContentHash"),
                "ThreatName": threat_info.get("threatName"),
                "FileSha256": threat_info.get("fileSha256"),
                "AgentOsType": agent_realtime_info.get("agentOsType"),
                "FilePath": threat_info.get("filePath"),
                "Username": threat_info.get("processUser") if IS_VERSION_2_1 else threat_info.get("username"),
                "Description": threat_info.get("description"),  # Only available in 2.0
                "FileDisplayName": threat.get("fileDisplayName"),  # Only available in 2.0
                "Rank": threat_info.get("rank"),  # Only available in 2.0
                "MarkedAsBenign": threat_info.get("markedAsBenign"),  # Only available in 2.0
                "InQuarantine": threat_info.get("inQuarantine"),  # Only available in 2.0
                "FileMaliciousContent": threat_info.get("fileMaliciousContent"),  # Only available in 2.0
            }
            remove_nulls_from_dictionary(entry)
            yield entry


def get_agents_outputs(agents, column_to_display: list | None = None):
    for agent in agents:
        entry = {
            "ID": agent.get("id"),
            "NetworkStatus": agent.get("networkStatus"),
            "AgentVersion": agent.get("agentVersion"),
            "IsDecommissioned": agent.get("isDecommissioned"),
            "IsActive": agent.get("isActive"),
            "LastActiveDate": agent.get("lastActiveDate"),
            "RegisteredAt": agent.get("registeredAt"),
            "ExternalIP": agent.get("externalIp"),
            "ThreatCount": agent.get("activeThreats"),
            "EncryptedApplications": agent.get("encryptedApplications"),
            "OSName": agent.get("osName"),
            "ComputerName": agent.get("computerName"),
            "MachineType": agent.get("machineType"),
            "Domain": agent.get("domain"),
            "CreatedAt": agent.get("createdAt"),
            "SiteName": agent.get("siteName"),
            "Tags": agent.get("tags"),
        }

        for c in set(column_to_display or []).intersection(agent.keys()):
            entry[c] = agent[c]

        remove_nulls_from_dictionary(entry)
        yield entry


class Client(BaseClient):
    def __init__(self, base_url, verify=True, proxy=False, headers=None, block_site_ids=None):
        super().__init__(base_url, verify, proxy, headers=headers)
        self.block_site_ids = block_site_ids

    def remove_hash_from_blocklist_request(self, hash_id) -> dict:
        body = {"data": {"ids": [hash_id]}}
        response = self._http_request(method="DELETE", url_suffix="restrictions", json_data=body)
        return response.get("data") or {}

    def add_hash_to_blocklist_request(self, value, sha256Value, os_type, description="", source="") -> dict:
        """
        Only supports adding to the Global block list
        """
        # We do not use the assign_params function, because if these values are empty or None, we still want them
        # sent to the server

        value = value or ""
        sha256Value = sha256Value or ""

        data = {
            "value": value,
            "sha256Value": sha256Value,
            "source": source,
            "osType": os_type,
            "type": "black_hash",
            "description": description,
        }

        filt = {"tenant": True}

        body = {"data": data, "filter": filt}

        response = self._http_request(method="POST", url_suffix="restrictions", json_data=body)
        return response.get("data") or {}

    def add_hash_to_blocklists_request(
        self,
        value,
        sha256Value,
        os_type,
        site_ids="",
        description="",
        source="",
        group_ids="",
        account_ids="",
    ) -> dict:
        """
        Supports adding hashes to multiple scoped site blocklists
        """

        filt = {}
        if site_ids:
            filt["siteIds"] = site_ids
        if group_ids:
            filt["groupIds"] = group_ids
        if account_ids:
            filt["accountIds"] = account_ids
        # If no scoping fields, set tenant True for global
        if not filt:
            filt["tenant"] = True

        value = value or ""
        sha256Value = sha256Value or ""

        data = {
            "value": value,
            "sha256Value": sha256Value,
            "source": source,
            "osType": os_type,
            "type": "black_hash",
            "description": description,
        }

        body = {"data": data, "filter": filt}
        demisto.debug(f"Adding hash to blocklist with filter: {filt}")

        response = self._http_request(method="POST", url_suffix="restrictions", json_data=body, ok_codes=[200])
        return response.get("data") or {}

    def get_blocklist_request(
        self,
        tenant: bool,
        group_ids: str = None,
        site_ids: str = None,
        account_ids: str = None,
        skip: int = None,
        limit: int = None,
        os_type: str = None,
        sort_by: str = None,
        sort_order: str = None,
        value_contains: str = None,
    ) -> list[dict]:
        """
        We use the `value_contains` instead of `value` parameter because in our testing
        (API 2.1) the `value` parameter is case sensitive. So if an analyst put in the hash with uppercase entries
        and it's searched using lowercase, this search will not find it
        """
        params = assign_params(
            tenant=tenant,
            groupIds=group_ids,
            siteIds=site_ids,
            accountIds=account_ids,
            skip=skip,
            limit=limit,
            osTypes=os_type,
            sortBy=sort_by,
            sortOrder=sort_order,
            value__contains=value_contains,
        )

        response = self._http_request(method="GET", url_suffix="restrictions", params=params)
        return response.get("data", [])

    def fetch_file_request(self, agent_id, file_path, password) -> dict:
        body = {"data": {"password": password, "files": [file_path]}}

        response = self._http_request(
            method="POST",
            url_suffix=f"agents/{agent_id}/actions/fetch-files",
            json_data=body,
        )
        return response.get("data", {})

    def download_fetched_file_request(self, agent_id, activity_id) -> bytes:
        return self._http_request(
            method="GET",
            url_suffix=f"agents/{agent_id}/uploads/{activity_id}",
            resp_type="content",
        )

    def get_activities_request(
        self,
        created_after: str = None,
        user_emails: str = None,
        group_ids=None,
        created_until: str = None,
        activities_ids=None,
        include_hidden: str = None,
        created_before: str = None,
        threats_ids=None,
        activity_types=None,
        user_ids=None,
        created_from: str = None,
        created_between: str = None,
        agent_ids: str = None,
        sort_by: str = None,
        sort_order: str = None,
        limit: str = "50",
    ):
        params = assign_params(
            created_at__gt=created_after,
            userEmails=user_emails,
            groupIds=argToList(group_ids),
            created_at__lte=created_until,
            ids=argToList(activities_ids),
            includeHidden=include_hidden,
            created_at__lt=created_before,
            threatIds=argToList(threats_ids),
            activityTypes=activity_types,
            userIds=argToList(user_ids),
            created_at__gte=created_from,
            createdAt_between=created_between,
            agentIds=argToList(agent_ids),
            sortBy=sort_by,
            sortOrder=sort_order,
            limit=int(limit),
        )
        response = self._http_request(method="GET", url_suffix="activities", params=params)
        return response.get("data", {})

    def get_threats_request(
        self,
        content_hash=None,
        mitigation_status=None,
        created_before=None,
        created_after=None,
        created_until=None,
        created_from=None,
        updated_from=None,
        resolved="false",
        display_name=None,
        query=None,
        threat_ids=None,
        limit=20,
        classifications=None,
        site_ids=None,
        rank=None,
        include_resolved_param=True,
        incident_statuses=None,
    ):
        keys_to_ignore = ["displayName__like" if IS_VERSION_2_1 else "displayName"]

        created_before_parsed = None
        created_after_parsed = None
        created_until_parsed = None
        created_from_parsed = None
        updated_from_parsed = None

        if created_before:
            created_before_parsed = dateparser.parse(created_before, settings={"TIMEZONE": "UTC"})
        if created_after:
            created_after_parsed = dateparser.parse(created_after, settings={"TIMEZONE": "UTC"})
        if created_until:
            created_until_parsed = dateparser.parse(created_until, settings={"TIMEZONE": "UTC"})
        if created_from:
            created_from_parsed = dateparser.parse(created_from, settings={"TIMEZONE": "UTC"})
        if updated_from:
            updated_from_parsed = dateparser.parse(updated_from, settings={"TIMEZONE": "UTC"})

        params = assign_params(
            contentHashes=argToList(content_hash),
            mitigationStatuses=argToList(mitigation_status),
            createdAt__lt=created_before_parsed,
            createdAt__gt=created_after_parsed,
            createdAt__lte=created_until_parsed,
            createdAt__gte=created_from_parsed,
            updatedAt__gte=updated_from_parsed,
            resolved=argToBoolean(resolved) if argToBoolean(include_resolved_param) else None,
            displayName__like=display_name,
            displayName=display_name,
            query=query,
            ids=threat_ids,
            limit=int(limit),
            classifications=argToList(classifications),
            siteIds=site_ids,
            rank=int(rank) if rank else None,
            keys_to_ignore=keys_to_ignore,
            incidentStatuses=incident_statuses.lower() if incident_statuses else None,
        )
        response = self._http_request(method="GET", url_suffix="threats", params=params, ok_codes=[200])
        return response.get("data", {})

    def mark_as_threat_request(self, threat_ids, target_scope):
        endpoint_url = "threats/mark-as-threat"

        payload = {"filter": {"ids": threat_ids}, "data": {"targetScope": target_scope}}

        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def mitigate_threat_request(self, threat_ids, action):
        endpoint_url = f"threats/mitigate/{action}"

        payload = {"filter": {"ids": threat_ids}}

        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def resolve_threat_request(self, threat_ids):
        endpoint_url = "threats/mark-as-resolved"

        payload = {"filter": {"ids": threat_ids}}

        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def get_groups_request(self, params: dict):
        response = self._http_request(method="GET", url_suffix="groups", params=params)
        return response.get("data", {})

    def delete_group_request(self, group_id=None):
        endpoint_url = f"groups/{group_id}"
        response = self._http_request(method="DELETE", url_suffix=endpoint_url)
        return response.get("data", {})

    def get_sites_request(self, params):
        response = self._http_request(method="GET", url_suffix="sites", params=params)
        return response.get("data", {})

    def move_agent_request(self, group_id, agents_id):
        endpoint_url = f"groups/{group_id}/move-agents"

        payload = {"filter": {"ids": agents_id}}

        response = self._http_request(method="PUT", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def get_agent_processes_request(self, agents_ids=None):
        """
        [DEPRECATED BY SentinelOne] Returns empty array. To get processes of an Agent, see Applications.

        """
        endpoint_url = "agents/processes"

        params = {"ids": agents_ids}

        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params)
        return response.get("data", {})

    def get_site_request(self, site_id):
        endpoint_url = f"sites/{site_id}"
        response = self._http_request(method="GET", url_suffix=endpoint_url)
        return response.get("data", {})

    def reactivate_site_request(self, site_id, expiration, unlimited):
        endpoint_url = f"sites/{site_id}/reactivate"
        payload = {"data": {"expiration": expiration, "unlimited": unlimited}}
        response = self._http_request(method="PUT", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def get_threat_summary_request(self, site_ids=None, group_ids=None):
        endpoint_url = "private/threats/summary"
        params = {"siteIds": site_ids, "groupIds": group_ids}
        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params)
        return response.get("data", {})

    def get_threat_analysis_request(self, threat_id):
        endpoint_url = f"private/threats/{threat_id}/analysis"
        response = self._http_request(method="GET", url_suffix=endpoint_url)
        return response.get("data", {})

    def list_agents_request(self, params: dict):
        response = self._http_request(method="GET", url_suffix="agents", params=params)
        return response.get("data", {})

    def get_agent_request(self, agent_ids):
        # Accepts a comma-separated string
        if isinstance(agent_ids, list):
            agent_ids = ",".join(agent_ids)
        params = {"ids": agent_ids}

        response = self._http_request(method="GET", url_suffix="agents", params=params)
        return response.get("data", {})

    def connect_to_network_request(self, agent_ids):
        endpoint_url = "agents/actions/connect"

        payload = {"filter": {"ids": agent_ids}}

        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def disconnect_from_network_request(self, agents_id):
        endpoint_url = "agents/actions/disconnect"

        payload = {"filter": {"ids": agents_id}}

        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def broadcast_message_request(self, message, filters):
        endpoint_url = "agents/actions/broadcast"

        payload = {"data": {"message": message}, "filter": filters}
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)

        return response.get("data", {})

    def uninstall_agent_request(self, query, agent_id=None, group_id=None):
        endpoint_url = "agents/actions/uninstall"
        payload = {
            "filter": assign_params(
                query=query,
                ids=agent_id,
                groupIds=group_id,
            )
        }

        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def shutdown_agents_request(self, query, agent_id=None, group_id=None):
        endpoint_url = "agents/actions/shutdown"
        payload = {"filter": assign_params(query=query, ids=agent_id, groupIds=group_id)}

        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def create_query_request(self, query, from_date, to_date):
        endpoint_url = "dv/init-query"
        payload = {"query": query, "fromDate": from_date, "toDate": to_date}

        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {}).get("queryId")

    def create_status_request(self, query_id=None):
        endpoint_url = "dv/query-status"
        params = {"query_id": query_id}

        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params)
        return response.get("data", {})

    def get_events_request(self, query_id=None, limit=None, cursor=None):
        endpoint_url = "dv/events"

        params = {"query_id": query_id, "cursor": cursor, "limit": limit}

        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params)
        events = response.get("data", {})
        pagination = response.get("pagination")
        return events, pagination

    def get_processes_request(self, query_id=None, limit=None):
        endpoint_url = "dv/events/process"
        params = {"query_id": query_id, "limit": limit}

        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params)
        return response.get("data", {})

    def get_hash_reputation_request(self, hash_):
        """
        [DEPRECATED by S1] IN 2.1
        """
        endpoint_url = f"hashes/{hash_}/reputation"
        response = self._http_request(method="GET", url_suffix=endpoint_url)
        return response

    def get_hash_verdict_request(self, hash_):
        endpoint_url = f"hashes/{hash_}/verdict"
        response = self._http_request(method="GET", url_suffix=endpoint_url)
        return response

    def get_hash_classification_request(self, hash_):
        """
        [DEPRECATED by S1] IN BOTH 2.0 and 2.1
        """
        endpoint_url = f"hashes/{hash_}/classification"
        response = self._http_request(method="GET", url_suffix=endpoint_url)
        return response

    def get_exclusions_request(
        self,
        item_ids=None,
        os_types=None,
        exclusion_type: str = None,
        limit: int = 10,
        value_contains: str | None = None,
        ok_codes: list = [200],
        include_children: bool | None = None,
        include_parents: bool | None = None,
    ):
        """
        When includeChildren and includeParents are set to True in API request-
        it will return all items in the exclusion list.
        If left blank they default to false and the API call will return a subset of the exclusion list.
        """
        endpoint_url = "exclusions"

        params = assign_params(
            ids=item_ids,
            osTypes=os_types,
            type=exclusion_type,
            value__contains=value_contains,
            includeChildren=include_children,
            includeParents=include_parents,
            limit=limit,
        )

        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params, ok_codes=ok_codes)
        return response.get("data", {})

    def get_unified_exclusions_request(
        self,
        ids: list | None = None,
        account_ids: list | None = None,
        site_ids: list | None = None,
        os_types: list | None = None,
        mode_type: list | None = None,
        value_contains: str | None = None,
        exclusion_name_contains: str | None = None,
        include_children: bool | None = None,
        include_parents: bool | None = None,
        tenant: bool | None = None,
        limit: int = 10,
        cursor: str | None = None,
    ) -> dict:
        params = assign_params(
            ids=ids,
            accountIds=account_ids,
            siteIds=site_ids,
            osTypes=os_types,
            modeType=mode_type,
            value__contains=value_contains,
            exclusionName__contains=exclusion_name_contains,
            includeChildren=include_children,
            includeParents=include_parents,
            tenant=tenant,
            limit=limit,
            cursor=cursor,
        )
        return self._http_request(method="GET", url_suffix="unified-exclusions", params=params)

    def get_alert_with_raw_indicators_graphql_req(self, alert_id: str) -> dict:
        graphql_endpoint = "unifiedalerts/graphql"

        demisto.debug(f"Fetching alert with raw indicators, alert_id: {alert_id}")

        query = f"""
            query AlertWithRawIndicators {{
                alertWithRawIndicators(id: "{alert_id}") {{
                    hasNextPage
                    rawIndicators
                    eventSearchParams {{
                        accountId
                        startTime
                        endTime
                        filter
                        type
                    }}
                    alert {{
                        id
                        name
                        severity
                        classification
                        description
                        status
                        analystVerdict
                        confidenceLevel
                        primaryIndicatorType
                        rawData
                        result
                        storylineId
                        attackSurfaces
                        createdAt
                        detectedAt
                        firstSeenAt
                        lastSeenAt
                        updatedAt
                        externalId
                        indicators {{
                            id
                            type
                            severity
                            primary
                            eventTime
                            attacks {{
                                tactic {{
                                    name
                                    uid
                                }}
                                technique {{
                                    name
                                    uid
                                }}
                            }}
                        }}
                        asset {{
                            id
                            name
                            osType
                            osVersion
                            agentUuid
                            agentVersion
                            lastLoggedInUser
                            status
                        }}
                        detectionSource {{
                            product
                            vendor
                        }}
                        process {{
                            cmdLine
                            username
                            file {{
                                name
                                path
                                sha1
                                sha256
                            }}
                        }}
                        observables {{
                            name
                            type
                            value
                        }}
                        detectionTime {{
                            scope {{
                                accountId
                                accountName
                                siteId
                                siteName
                                groupId
                                groupName
                            }}
                        }}
                    }}
                }}
            }}
        """
        response = self._http_request(
            method="POST",
            url_suffix=graphql_endpoint,
            json_data={"query": query},
        )
        return response.get("data", {}).get("alertWithRawIndicators", {})

    def create_unified_exclusion_request(
        self,
        exclusion_name: str,
        os_type: str,
        mode_type: str,
        exclusion_type: str,
        value: str | None,
        scope_level: str,
        reason: str,
        threat_type: str,
        scope_level_id: str | None = None,
        description: str | None = None,
        engines: str | None = None,
        path_exclusion_type: str | None = None,
        sha256_value: str | None = None,
        child_process: bool | None = None,
        interaction_level: str | None = None,
    ) -> dict:
        payload = {
            "filter": assign_params(
                scopeLevel=scope_level,
                scopeLevelId=scope_level_id,
            ),
            "data": assign_params(
                exclusionName=exclusion_name,
                osType=os_type,
                modeType=mode_type,
                type=exclusion_type,
                value=value,
                reason=reason,
                description=description,
                threatType=threat_type,
                engines=engines,
                pathExclusionType=path_exclusion_type,
                sha256Value=sha256_value,
                childProcess=child_process,
                interactionLevel=interaction_level,
            ),
        }
        response = self._http_request(method="POST", url_suffix="unified-exclusions", json_data=payload)
        if "data" in response:
            return response.get("data")[0]
        return {}

    def create_firewall_rule_request(self, filter_data: dict, rule_data: dict) -> dict:
        payload = {
            "filter": filter_data,
            "data": rule_data,
        }
        response = self._http_request(method="POST", url_suffix="firewall-control", json_data=payload)
        return response.get("data") or {}

    def delete_firewall_rule_request(self, filter_data: dict) -> dict:
        payload = {"filter": filter_data}
        response = self._http_request(method="DELETE", url_suffix="firewall-control", json_data=payload, ok_codes=[200])
        return response.get("data") or {}

    def delete_unified_exclusion_request(self, exclusions: list[dict]) -> dict:
        body = {"data": {"exclusions": exclusions}}
        response = self._http_request(method="DELETE", url_suffix="unified-exclusions", json_data=body, ok_codes=[200])
        return response.get("data") or {}

    def create_exclusion_item_request(
        self,
        exclusion_type,
        exclusion_value,
        os_type,
        description=None,
        exclusion_mode=None,
        path_exclusion_type=None,
        group_ids=None,
        site_ids=None,
    ):
        if group_ids != []:
            demisto.debug(f"Group IDs: {group_ids}")
            payload = {
                "filter": {"groupIds": group_ids, "siteIds": site_ids},
                "data": assign_params(
                    type=exclusion_type,
                    value=exclusion_value,
                    osType=os_type,
                    description=description,
                    mode=exclusion_mode,
                    pathExclusionType=path_exclusion_type,
                ),
            }
        else:
            payload = {
                "filter": {"siteIds": site_ids},
                "data": assign_params(
                    type=exclusion_type,
                    value=exclusion_value,
                    osType=os_type,
                    description=description,
                    mode=exclusion_mode,
                    pathExclusionType=path_exclusion_type,
                ),
            }
        response = self._http_request(method="POST", url_suffix="exclusions", json_data=payload)
        if "data" in response:
            return response.get("data")[0]
        return {}

    def remove_exclusion_item_request(self, item_id) -> dict:
        body = {"data": {"ids": [item_id]}}
        response = self._http_request(method="DELETE", url_suffix="exclusions", json_data=body, ok_codes=[200])
        return response.get("data") or {}

    def update_threat_analyst_verdict_request(self, threat_ids, action):
        endpoint_url = "threats/analyst-verdict"

        payload = {
            "data": {"analystVerdict": action},
            "filter": {"ids": threat_ids, "tenant": "true"},
        }
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def update_alert_analyst_verdict_request(self, alert_ids, action):
        endpoint_url = "cloud-detection/alerts/analyst-verdict"

        payload = {
            "data": {"analystVerdict": action},
            "filter": {"ids": alert_ids, "tenant": "true"},
        }
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def _create_filter_dict(self, filter_dict):
        return {filter_key: filter_value for filter_key, filter_value in filter_dict.items() if filter_value}

    def create_star_rule_request(
        self,
        name,
        description,
        query,
        query_type,
        rule_severity,
        account_ids,
        group_ids,
        site_ids,
        expiration_mode,
        expiration_date,
        network_quarantine,
        treatAsThreat,
        query_lang,
    ):
        endpoint_url = "cloud-detection/rules"
        filter_dict = {
            "siteIds": site_ids,
            "groupIds": group_ids,
            "accountIds": account_ids,
        }
        filter_dict = self._create_filter_dict(filter_dict)
        payload = {
            "data": {
                "expiration": expiration_date,
                "networkQuarantine": network_quarantine,
                "status": "Draft",
                "queryType": query_type,
                "expirationMode": expiration_mode,
                "severity": rule_severity,
                "treatAsThreat": treatAsThreat,
                "s1ql": query,
                "name": name,
                "description": description,
            },
            "filter": {"tenant": "true", **filter_dict},
        }
        if query_lang:
            payload["data"]["queryLang"] = query_lang
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def get_star_rule_request(self, params):
        endpoint_url = "cloud-detection/rules"
        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params)
        return response.get("data", [])

    def update_star_rule_request(
        self,
        rule_id,
        name,
        description,
        query,
        query_type,
        rule_severity,
        account_ids,
        group_ids,
        site_ids,
        expiration_mode,
        expiration_date,
        network_quarantine,
        treatAsThreat,
        query_lang,
    ):
        endpoint_url = f"cloud-detection/rules/{rule_id}"
        filter_dict = {
            "siteIds": site_ids,
            "groupIds": group_ids,
            "accountIds": account_ids,
        }
        filter_dict = self._create_filter_dict(filter_dict)
        payload = {
            "data": {
                "expiration": expiration_date,
                "networkQuarantine": network_quarantine,
                "status": "Draft",
                "queryType": query_type,
                "expirationMode": expiration_mode,
                "severity": rule_severity,
                "treatAsThreat": treatAsThreat,
                "s1ql": query,
                "name": name,
                "description": description,
            },
            "filter": {"tenant": "true", **filter_dict},
        }
        if query_lang:
            payload["data"]["queryLang"] = query_lang
        response = self._http_request(method="PUT", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def enable_star_rule_request(self, rule_ids):
        endpoint_url = "cloud-detection/rules/enable"
        payload = {"filter": {"ids": rule_ids}}
        response = self._http_request(method="PUT", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def disable_star_rule_request(self, rule_ids):
        endpoint_url = "cloud-detection/rules/disable"
        payload = {"filter": {"ids": rule_ids}}
        response = self._http_request(method="PUT", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def delete_star_rule_request(self, rule_ids):
        endpoint_url = "cloud-detection/rules"
        payload = {"filter": {"ids": rule_ids}}
        response = self._http_request(method="DELETE", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def write_threat_note_request(self, threat_ids, note):
        endpoint_url = "threats/notes"
        payload = {"data": {"text": note}, "filter": {"ids": threat_ids}}
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def get_threat_notes_request(self, threatid):
        endpoint_url = f"threats/{threatid}/notes"
        response = self._http_request(method="GET", url_suffix=endpoint_url)
        return response.get("data", {})

    def create_ioc_request(
        self,
        name,
        source,
        ioc_type,
        method,
        validUntil,
        value,
        account_ids,
        externalId,
        description,
    ):
        endpoint_url = "threat-intelligence/iocs"
        payload = {
            "filter": {"accountIds": account_ids},
            "data": [
                {
                    "source": source,
                    "type": ioc_type,
                    "method": method,
                    "validUntil": validUntil,
                    "name": name,
                    "value": value,
                    "externalId": externalId,
                    "description": description,
                }
            ],
        }
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def create_bulk_ioc_request(self, iocs_from_file, account_ids):
        endpoint_url = "threat-intelligence/iocs"
        required_fields = {"source", "type", "value", "method", "validUntil", "name"}
        normalized_iocs: list[dict] = []
        for idx, ioc in enumerate(iocs_from_file):
            if not isinstance(ioc, dict):
                raise DemistoException(f"IOC at index {idx} is not an object.")
            missing = [field for field in required_fields if field not in ioc or ioc.get(field) in (None, "")]
            if missing:
                raise DemistoException(f"IOC at index {idx} missing required field(s): {', '.join(missing)}")
            # Normalize to API expectations (upper-case TYPE and METHOD)
            ioc_type = ioc.get("type", "").strip().upper()
            method = ioc.get("method", "").strip().upper()
            # Build the outbound object preserving optional fields if present
            outbound = {
                "source": ioc.get("source", ""),
                "type": ioc_type,
                "method": method,
                "value": ioc.get("value", ""),
                "validUntil": ioc.get("validUntil", ""),
                "name": ioc.get("name", ""),
            }
            # Optional fields as per current single-IOC code
            for opt in ("externalId", "description"):
                if opt in ioc and ioc.get(opt) not in (None, ""):
                    outbound[opt] = ioc.get(opt)
            normalized_iocs.append(outbound)

        payload = {
            "filter": {"accountIds": account_ids},
            "data": normalized_iocs,
        }
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def run_powerquery_request(
        self,
        sdl_url,
        sdl_api_key,
        query,
        start_time,
        end_time,
        priority,
        recurring,
        team_emails,
    ):
        if not sdl_url.startswith("https://"):
            raise DemistoException("Invalid URL: must start with https://")

        headers = {
            "Authorization": f"Bearer {sdl_api_key}",
            "Content-Type": "application/json",
        }

        payload = {"query": query}
        optional_params = {
            "startTime": start_time,
            "endTime": end_time,
            "priority": priority,
            "recurring": recurring,
            "teamEmails": team_emails,
        }

        payload.update(
            {param_name: param_value for param_name, param_value in optional_params.items() if param_value not in [None, ""]}
        )
        return self._http_request(
            method="POST",
            full_url=f"{sdl_url.rstrip('/')}/api/powerQuery",
            headers=headers,
            json_data=payload,
        )

    def delete_ioc_request(self, account_ids, uuids):
        endpoint_url = "threat-intelligence/iocs"
        payload = {"filter": {"accountIds": account_ids, "uuids": uuids}}
        response = self._http_request(method="DELETE", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def get_iocs_request(self, params):
        endpoint_url = "threat-intelligence/iocs"
        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params)
        data = response.get("data")
        pagination = response.get("pagination")
        return data, pagination

    def get_accounts_request(self, account_id: str = None):
        response = self._http_request(
            method="GET",
            url_suffix=f"accounts/{account_id}" if account_id else "accounts",
        )
        return response.get("data", {})

    def create_power_query_request(self, limit, query, from_date, to_date):
        endpoint_url = "dv/events/pq"
        payload = {
            "limit": limit,
            "query": query,
            "toDate": to_date,
            "fromDate": from_date,
        }
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def ping_power_query_request(self, params):
        endpoint_url = "dv/events/pq-ping"
        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params)
        return response.get("data", [])

    def update_threat_status_request(self, threat_ids, status):
        endpoint_url = "threats/incident"

        payload = {"data": {"incidentStatus": status}, "filter": {"ids": threat_ids}}
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def update_alert_status_request(self, alert_ids, status):
        endpoint_url = "cloud-detection/alerts/incident"

        payload = {"data": {"incidentStatus": status}, "filter": {"ids": alert_ids}}
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def expire_site_request(self, site_id):
        endpoint_url = f"sites/{site_id}/expire-now"

        response = self._http_request(method="POST", url_suffix=endpoint_url)
        return response.get("data", {})

    def fetch_threat_file_request(self, password, threat_ids):
        endpoint_url = "threats/fetch-file"

        payload = {"data": {"password": password}, "filter": {"ids": threat_ids}}
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def download_url_request(self, threat_id):
        endpoint_url = f"threats/{threat_id}/timeline"
        query_params = assign_params(
            skip=0,
            limit=30,
            sortOrder="desc",
        )
        response = self._http_request(
            method="GET",
            url_suffix=endpoint_url,
            params=query_params,
            retries=3,
            backoff_factor=5,
            status_list_to_retry=[200, 202],
        )
        urls_found = []
        data = []
        if response["data"] is not None:
            data = response["data"]
        for i in data:
            if i["data"].get("downloadUrl") is not None:
                urls_found.append(i["data"].get("downloadUrl"))
        for item in urls_found:
            if item[:8] == "/agents/":
                return item
        return "-1"

    def get_alerts_request(self, query_params):
        endpoint_url = "cloud-detection/alerts"

        response = self._http_request(method="GET", url_suffix=endpoint_url, params=query_params)
        alerts = response.get("data", {})
        pagination = response.get("pagination")
        return alerts, pagination

    def get_platform_rules_request(self, query_params: dict) -> tuple[list, dict | None]:
        """Get the Detection Library platform rules that match the given filters."""
        response = self._http_request(method="GET", url_suffix="detection-library/platform-rules", params=query_params)
        return response.get("data") or [], response.get("pagination")

    def get_uam_alerts_graphql_req(
        self, timestamp, view_type, limit, cursor=None, filter_by_updated_at=False, end_timestamp=None, severities=None
    ):
        graphql_endpoint = "unifiedalerts/graphql"

        after_clause = f'after: "{cursor}"' if cursor else "after: null"
        demisto.debug(after_clause)

        # Select filter field based on use case
        filter_field = "updatedAt" if filter_by_updated_at else "createdAt"
        sort_field = "updatedAt" if filter_by_updated_at else "createdAt"
        use_case = "mirroring (updatedAt)" if filter_by_updated_at else "polling (createdAt)"

        if end_timestamp:
            date_time_range = f"{{ start: {timestamp} end: {end_timestamp} }}"
        else:
            date_time_range = f"{{ start: {timestamp} }}"

        severity_filter = ""
        if severities:
            # Only the known severity names are inlined into the query, so no other value can reach it.
            valid_severities = [severity.upper() for severity in severities if severity.upper() in UAM_SEVERITY_MAPPING]
            if valid_severities:
                severity_values = ", ".join(f'"{severity}"' for severity in valid_severities)
                severity_filter = f'{{ fieldId: "severity" stringIn: {{ values: [{severity_values}] }} }}'

        demisto.debug(
            f"Fetching UAM alerts for {use_case}, from: {timestamp}, to: {end_timestamp or 'now'}, severities: {severities}"
        )

        query = f"""
            query Alerts {{
            alerts(
                first: {limit}
                viewType: {view_type}
                {after_clause}
                sort: {{ by: "{sort_field}", order: ASC }}
                filters: [
                {{
                    fieldId: "{filter_field}"
                    dateTimeRange: {date_time_range}
                }}
                {severity_filter}
                ]
            ) {{
                totalCount
                edges {{
                node {{
                    {UAM_ALERT_NODE_FIELDS}
                }}
                }}
                pageInfo {{
                hasNextPage
                hasPreviousPage
                startCursor
                endCursor
                }}
            }}
        }}
        """
        # demisto.debug(f"S1 UAM GraphQL Request Query: {query}")
        response = self._http_request(method="POST", url_suffix=graphql_endpoint, json_data={"query": query})

        alerts_data = response.get("data", {}).get("alerts", {})
        uam_alerts = alerts_data.get("edges", [])
        page_info = alerts_data.get("pageInfo", {})

        return uam_alerts, page_info

    def get_uam_alerts_by_name_graphql_req(
        self,
        alert_names: list[str],
        created_from: int | None,
        created_until: int | None,
        limit: int,
        scope: dict | None = None,
        cursor: str | None = None,
    ) -> tuple[list, dict]:
        """
        Get the UAM alerts whose name is one of `alert_names` (the names of the rules that triggered them) via
        GraphQL, newest first, in a single request.
        The user supplied values are sent as GraphQL variables, so they cannot alter the query.
        """
        query = f"""
            query GetAlerts(
                $filters: [FilterInput!], $scope: ScopeSelectorInput, $first: Int, $after: String, $sorts: [SortInput!]
            ) {{
                alerts(first: $first, after: $after, filters: $filters, scope: $scope, sorts: $sorts) {{
                    totalCount
                    edges {{
                        node {{
                            {UAM_ALERT_NODE_FIELDS}
                        }}
                    }}
                    pageInfo {{
                        hasNextPage
                        endCursor
                    }}
                }}
            }}
        """
        filters: list[dict] = [{"fieldId": "alertName", "stringIn": {"values": alert_names}}]
        if created_from is not None or created_until is not None:
            # Without a start or an end time the alerts are not limited by their creation time.
            time_range: dict = {}
            if created_from is not None:
                time_range.update({"start": created_from, "startInclusive": True})
            if created_until is not None:
                time_range["end"] = created_until
            filters.insert(0, {"fieldId": "createdAt", "dateTimeRange": time_range})
        variables = {
            "first": limit,
            "after": cursor,
            "scope": scope,
            "sorts": [{"by": "createdAt", "order": "DESC"}],
            "filters": filters,
        }
        response = self._http_request(
            method="POST", url_suffix="unifiedalerts/graphql", json_data={"query": query, "variables": variables}
        )

        # GraphQL reports a rejected query with HTTP 200 and an "errors" list, which would otherwise look like no alerts.
        if response.get("errors"):
            raise DemistoException(f"The UAM alerts query for the rule names {alert_names} failed: {response['errors']}")

        alerts_data = (response.get("data") or {}).get("alerts") or {}
        return alerts_data.get("edges") or [], alerts_data.get("pageInfo") or {}

    def update_uam_alert_status_request(self, alert_id: str, status: str) -> dict:
        """
        Update UAM alert status via GraphQL mutation

        Args:
            alert_id: The UAM alert ID
            status: The status value (NEW, IN_PROGRESS, RESOLVED)

        Returns:
            Dictionary containing the mutation response
        """
        graphql_endpoint = "unifiedalerts/graphql"
        demisto.debug(f"UAM GraphQL Mutation - Update status for alert ID: {alert_id}, status: {status}")
        query = """
        mutation AlertTriggerActions($id: String!, $status: Status!) {
            alertTriggerActions(
                filter: { or: [ { and: [ { fieldId: "id", stringEqual: { value: $id } } ] } ] },
                actions: [ { id: "S1/alert/statusUpdate", payload: { status: { value: $status } } } ]
            ) {
                __typename
                ... on ActionsTriggered {
                    actions {
                        actionId
                        alertCount
                        success {
                            id
                        }
                        failure {
                            id
                            errorType
                            errorMessage
                        }
                        skip {
                            id
                        }
                    }
                }
            }
        }
        """

        variables = {"id": alert_id, "status": status}

        response = self._http_request(
            method="POST",
            url_suffix=graphql_endpoint,
            json_data={"query": query, "variables": variables},
        )
        demisto.debug(f"UAM GraphQL Mutation - Update status response: {response}")
        return (response or {}).get("data", {})

    def update_uam_alert_analyst_verdict_request(self, alert_id: str, analyst_verdict: str) -> dict:
        """
        Update UAM alert analyst verdict via GraphQL mutation

        Args:
            alert_id: The UAM alert ID
            analyst_verdict: The analyst verdict value (e.g., TRUE_POSITIVE_MALWARE)

        Returns:
            Dictionary containing the mutation response
        """
        graphql_endpoint = "unifiedalerts/graphql"

        query = """
        mutation AlertTriggerActions($id: String!, $verdict: AnalystVerdict!) {
            alertTriggerActions(
                filter: { or: [ { and: [ { fieldId: "id", stringEqual: { value: $id } } ] } ] },
                actions: [ { id: "S1/alert/analystVerdictUpdate", payload: { analystVerdict: { value: $verdict } } } ]
            ) {
                __typename
                ... on ActionsTriggered {
                    actions {
                        actionId
                        alertCount
                        success {
                            id
                        }
                        failure {
                            id
                            errorType
                            errorMessage
                        }
                        skip {
                            id
                        }
                    }
                }
            }
        }
        """

        # 2. Map values into the variables dictionary
        variables = {"id": alert_id, "verdict": analyst_verdict}

        # 3. Send the request with query and variables separated
        demisto.debug(f"S1 UAM GraphQL Mutation - Update Analyst Verdict for ID: {alert_id}")
        response = self._http_request(
            method="POST",
            url_suffix=graphql_endpoint,
            json_data={"query": query, "variables": variables},
        )
        return (response or {}).get("data", {})

    def add_uam_alert_note_request(self, alert_id: str, note: str) -> dict:
        """
        Add a note to a UAM alert via GraphQL mutation

        Args:
            alert_id: The UAM alert ID
            note: The note text

        Returns:
            Dictionary containing the mutation response
        """
        graphql_endpoint = "unifiedalerts/graphql"

        query = """
        mutation AddNote($alertId: String!, $noteValue: String!) {
            alertTriggerActions(
                filter: { or: [ { and: [ { fieldId: "id", stringEqual: { value: $alertId } } ] } ] },
                actions: [ { id: "S1/alert/addNote", payload: { note: { value: $noteValue } } } ]
            ) {
                __typename
                ... on ActionsTriggered {
                    actions {
                        actionId
                        alertCount
                        success {
                            id
                        }
                        failure {
                            id
                            errorType
                            errorMessage
                        }
                        skip {
                            id
                        }
                    }
                }
            }
        }
        """

        demisto.debug(f"S1 UAM GraphQL Mutation - Add note for ID: {alert_id}")
        response = self._http_request(
            method="POST",
            url_suffix=graphql_endpoint,
            json_data={"query": query, "variables": {"alertId": alert_id, "noteValue": note}},
        )
        # GraphQL reports a rejected request, such as an invalid alert ID, with HTTP 200 and an "errors" list.
        if (response or {}).get("errors"):
            error_messages = "; ".join(str(error.get("message", error)) for error in response["errors"])
            raise DemistoException(error_messages)
        return (response or {}).get("data", {})

    def get_uam_alert_by_id(self, alert_id: str) -> dict:
        """
        Fetch a single UAM alert by ID using GraphQL query.

        Args:
            alert_id: The UAM alert UUID

        Returns:
            Dictionary containing the alert data
        """
        graphql_endpoint = "unifiedalerts/graphql"

        query = """
        query Alert($id: ID!) {
            alert(id: $id) {
                id
                name
                description
                severity
                status
                result
                analystVerdict
                attackSurfaces
                classification
                confidenceLevel
                externalId
                createdAt
                updatedAt
                firstSeenAt
                lastSeenAt
                detectedAt
                noteExists
                dataSources
                storylineId
                ticketId
                fileName
                fileHash
                analytics {
                    uid
                    name
                    type
                    typeValue
                    category
                }
                assignee {
                    userId
                    fullName
                    email
                }
                detectionSource {
                    product
                    vendor
                    engine
                }
                asset {
                    id
                    name
                    agentUuid
                    agentVersion
                    assetTypeClassifier
                    category
                    subcategory
                    type
                    connectivityToConsole
                    osType
                    osVersion
                    pendingReboot
                    lastLoggedInUser
                    policy
                }
                detectionTime {
                    asset {
                        agentVersion
                        consoleIpAddress
                        domain
                        ipV4
                        ipV6
                        lastLoggedInUser
                        osName
                        osRevision
                        osType
                        policy
                        subscriptionTime
                    }
                    scope {
                        accountId
                        accountName
                        groupName
                        siteName
                    }
                }
                realTime {
                    scope {
                        account {
                            id
                            name
                        }
                        group {
                            id
                            name
                        }
                        site {
                            id
                            name
                        }
                    }
                }
            }
        }
        """
        demisto.debug(f"S1 UAM GraphQL Query - Fetch Alert by ID {alert_id}")
        response = self._http_request(
            method="POST",
            url_suffix=graphql_endpoint,
            json_data={"query": query, "variables": {"id": alert_id}},
        )

        alert_data = response.get("data", {}).get("alert")
        if alert_data:
            # Wrap in node structure for consistency with _is_uam_alert and set_xsoar_incident_entries
            return {"node": alert_data}
        return {}

    def download_threat_file_request(self, endpoint_url):
        return self._http_request(method="GET", url_suffix=endpoint_url, resp_type="content")

    def download_threat_cloud_file(self, url):
        return self._http_request(
            method="GET",
            full_url=url,
            resp_type="content",
            headers={"Accept": "application/json"},
        )

    def get_installed_applications_request(self, query_params):
        endpoint_url = "agents/applications"
        response = self._http_request(method="GET", url_suffix=endpoint_url, params=query_params)
        return response.get("data", [])

    def initiate_endpoint_scan_request(self, agent_ids):
        endpoint_url = "agents/actions/initiate-scan"
        payload = {"filter": {"ids": agent_ids}, "data": {}}
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def abort_endpoint_scan_request(self, agent_ids):
        endpoint_url = "agents/actions/abort-scan"
        payload = {"filter": {"ids": agent_ids}, "data": {}}
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def endpoint_fetch_logs_request(self, agent_ids, agent_logs, customer_facing_logs, platform_logs):
        endpoint_url = "agents/actions/fetch-logs"
        payload = {
            "filter": {"ids": agent_ids},
            "data": {
                "agentLogs": agent_logs,
                "customerFacingLogs": customer_facing_logs,
                "platformLogs": platform_logs,
            },
        }
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def get_s1_threats_information(self, threat_ids: str) -> dict:
        response = self._http_request(method="GET", url_suffix=f"threats?ids={threat_ids}")
        return response.get("data", [])

    def get_power_query_request(
        self,
        account_ids: list,
        site_ids: list,
        query: str,
        from_date: str,
        to_date: str,
        limit: Any,
    ):
        endpoint_url = "dv/events/pq"
        payload = assign_params(
            accountIds=account_ids,
            siteIds=site_ids,
            limit=limit,
            query=query,
            toDate=to_date,
            fromDate=from_date,
        )
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def get_ping_power_query_request(self, query_id: str):
        endpoint_url = "dv/events/pq-ping"
        params = assign_params(queryId=query_id)
        response = self._http_request(method="GET", url_suffix=endpoint_url, params=params)
        return response.get("data", {})

    def run_remote_script_request(
        self,
        account_ids: list,
        script_id: str,
        output_destination: str,
        task_description: str,
        output_directory: str,
        agent_ids: list,
        singularity_xdr_keyword: str,
        singularity_xdr_url: str,
        api_key: str,
        input_params: str,
        password: str,
        script_runtime_timeout_seconds: int,
        requires_approval: bool,
    ) -> dict:
        endpoint_url = "remote-scripts/execute"
        payload = {
            "filter": {"accountIds": account_ids, "ids": agent_ids},
            "data": {
                "taskDescription": task_description,
                "outputDestination": output_destination,
                "scriptId": script_id,
                "outputDirectory": output_directory,
                "singularityxdrKeyword": singularity_xdr_keyword,
                "singularityxdrUrl": singularity_xdr_url,
                "apiKey": api_key,
                "inputParams": input_params,
                "password": password,
                "scriptRuntimeTimeoutSeconds": script_runtime_timeout_seconds,
                "requiresApproval": requires_approval,
            },
        }
        payload["data"] = self.remove_empty_fields(payload.get("data", {}))
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {})

    def get_remote_script_status_request(
        self,
        account_ids: str = None,
        computer_name_contains: str = None,
        count_only: str = None,
        created_at_gt: str = None,
        created_at_gte: str = None,
        created_at_lt: str = None,
        created_at_lte: str = None,
        cursor: str = None,
        description_contains: str = None,
        detailed_status_contains: str = None,
        group_ids: str = None,
        ids: str = None,
        initiated_by_contains: str = None,
        limit: str = "50",
        parent_task_id: str = None,
        parent_task_id_in: str = None,
        query: str = None,
        site_ids: str = None,
        status: str = None,
        tenant: str = None,
        updated_at_gt: str = None,
        updated_at_gte: str = None,
        updated_at_lt: str = None,
        updated_at_lte: str = None,
        uuid_contains: str = None,
    ):
        params = assign_params(
            accountIds=argToList(account_ids),
            computerName__contains=computer_name_contains,
            countOnly=count_only,
            createdAt__gt=created_at_gt,
            createdAt__gte=created_at_gte,
            createdAt__lt=created_at_lt,
            createdAt__lte=created_at_lte,
            cursor=cursor,
            description__contains=description_contains,
            detailedStatus__contains=argToList(detailed_status_contains),
            groupIds=argToList(group_ids),
            ids=argToList(ids),
            initiatedBy__contains=argToList(initiated_by_contains),
            limit=int(limit),
            parentTaskId=parent_task_id,
            parentTaskId__in=argToList(parent_task_id_in),
            query=query,
            siteIds=argToList(site_ids),
            status=status,
            tenant=tenant,
            updatedAt__gt=updated_at_gt,
            updatedAt__gte=updated_at_gte,
            updatedAt__lt=updated_at_lt,
            updatedAt__lte=updated_at_lte,
            uuid__contains=uuid_contains,
        )
        response = self._http_request(method="GET", url_suffix="remote-scripts/status", params=params)
        return response.get("data", {})

    def get_remote_script_results_request(self, computer_names: list, task_ids: list):
        endpoint_url = "remote-scripts/fetch-files"
        payload = {
            "data": {
                "taskIds": task_ids,
                "computerNames": computer_names,
            }
        }
        payload["data"] = self.remove_empty_fields(payload.get("data", {}))
        response = self._http_request(method="POST", url_suffix=endpoint_url, json_data=payload)
        return response.get("data", {}).get("download_links", [])

    def list_installed_applications_request(self, params: dict):
        response = self._http_request(
            method="GET",
            url_suffix="singularity-marketplace/applications",
            params=params,
        )
        return response.get("data", []), response.get("pagination", {})

    def get_service_users_request(self, params: dict):
        response = self._http_request(method="GET", url_suffix="service-users", params=params)
        return response.get("data", []), response.get("pagination", {})

    def remove_empty_fields(self, json_payload):
        """
        Removes empty fields from a JSON payload and returns a new JSON object with non-empty fields.

        Parameters:
        - json_payload (dict): The input JSON payload.

        Returns:
        - dict: A new JSON object containing only non-empty fields.
        """
        # Returning updated dictionary with non-empty fields
        return {key: value for key, value in json_payload.items() if str(value)}

    def threat_download_from_cloud_request(self, threat_id: str) -> dict[str, str]:
        """
        Returns Information to download the file for the given threat_id from the cloud

        Parameters:
        - threat_id (str): The threat_id to download the file for.

        Returns:
        - dict: A new JSON object containing information to download the file or a message, if it isn't available
        """
        endpoint_url = f"threats/{threat_id}/download-from-cloud"
        response = self._http_request(method="GET", url_suffix=endpoint_url)
        data: dict = response.get("data", {})
        if "errors" in response:
            data["message"] = response.get("errors", [{}])[0].get("detail", "An Unknown Error occurred")
        return data

    def threat_export_raw_threat_timeline(self, threat_id: str, max_entries: int = 5000) -> list[dict[str, str]]:
        endpoint_url = f"threats/{threat_id}/timeline"
        query_params = assign_params(
            skip=0,
            limit=1000,
            sortOrder="desc",
        )
        response = self._http_request(
            method="GET",
            url_suffix=endpoint_url,
            params=query_params,
            retries=3,
            backoff_factor=5,
        )
        timeline: list = response.get("data", [])
        cursor = dict_safe_get(response, ["pagination", "nextCursor"])
        while cursor and len(timeline) < max_entries:
            query_params["cursor"] = cursor
            response = self._http_request(
                method="GET",
                url_suffix=endpoint_url,
                params=query_params,
                retries=3,
                backoff_factor=5,
            )
            timeline.extend(response.get("data", []))
            cursor = dict_safe_get(response, ["pagination", "nextCursor"])

        return timeline[:max_entries]

    def threat_export_events(self, threat_id: str) -> dict[str, Any]:
        endpoint_url = f"export/threats/{threat_id}/explore/events"

        # The format parameter is mandatory. Options are CSV and JSON.
        query_params = assign_params(format="json", eventTypes="events")
        return self._http_request(
            method="GET",
            url_suffix=endpoint_url,
            params=query_params,
        )


""" COMMANDS + REQUESTS FUNCTIONS """


def test_module(client: Client, is_fetch: bool, first_fetch: str = None, fetch_uam_alert_type=None):
    """
    Performs basic get request to verify connection and creds.
    """
    resolve_uam_view_types(fetch_uam_alert_type)
    if is_fetch:
        first_fetch_date = dateparser.parse(first_fetch, settings={"TIMEZONE": "UTC"})  # type: ignore
        assert first_fetch_date is not None, f"could not parse {first_fetch}"
        last_fetch = date_to_timestamp(first_fetch_date)
        last_fetch_date_string = timestamp_to_datestring(last_fetch, "%Y-%m-%dT%H:%M:%S.%fZ")
        client.get_threats_request(limit=1, created_after=last_fetch_date_string)
    else:
        client._http_request(method="GET", url_suffix="activities/types")
    return "ok"


def get_activities_command(client: Client, args: dict) -> CommandResults:
    """
    Get a list of activities.
    """
    context_entries = []
    headers = [
        "ID",
        "PrimaryDescription",
        "Data",
        "UserID",
        "CreatedAt",
        "ThreatID",
        "UpdatedAt",
    ]
    activities = client.get_activities_request(**args)

    for activity in activities:
        context_entries.append(
            {
                "Hash": activity.get("hash"),
                "ActivityType": activity.get("activityType"),
                "OsFamily": activity.get("osFamily"),
                "PrimaryDescription": activity.get("primaryDescription"),
                "Comments": activity.get("comments"),
                "AgentUpdatedVersion": activity.get("agentUpdatedVersion"),
                "UserID": activity.get("userId"),
                "ID": activity.get("id"),
                "Data": activity.get("data"),
                "CreatedAt": activity.get("createdAt"),
                "SecondaryDescription": activity.get("secondaryDescription"),
                "ThreatID": activity.get("threatId"),
                "GroupID": activity.get("groupId"),
                "UpdatedAt": activity.get("updatedAt"),
                "Description": activity.get("description"),
                "AgentID": activity.get("agentId"),
                "SiteID": activity.get("siteId"),
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One Activities",
            context_entries,
            headers=headers,
            removeNull=True,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.Activity",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=activities,
    )


def get_groups_command(client: Client, args: dict) -> CommandResults:
    """
    Gets the group data.
    """

    headers = ["id", "name", "type", "creator", "creatorId", "createdAt", "rank"]

    query_params = assign_params(
        type=args.get("group_type"),
        id=args.get("id"),
        groupIds=argToList(args.get("group_ids")),
        isDefault=args.get("is_default"),
        name=args.get("name"),
        query=args.get("query"),
        rank=args.get("rank"),
        limit=int(args.get("limit", 50)),
    )
    groups = client.get_groups_request(query_params)

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One Groups",
            groups,
            headers,
            headerTransform=pascalToSpace,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Group",
        outputs_key_field="ID",
        outputs=groups,
        raw_response=groups,
    )


def delete_group(client: Client, args: dict) -> CommandResults:
    """
    Deletes a group by ID.
    """
    group_id = args.get("group_id")
    response = client.delete_group_request(group_id)
    if response.get("success"):
        success = f"Group: {group_id} was deleted successfully"
    success = f"The deletion of group: {group_id} has failed"
    context = {"Success": success}
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Delete Group",
            context,
            removeNull=True,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.DeleteGroup",
        outputs_key_field="Success",
        outputs=context,
        raw_response=response,
    )


def move_agent_to_group_command(client: Client, args: dict) -> CommandResults:
    """
    Move agents to a new group.
    """
    group_id = args.get("group_id")
    agents_id = argToList(args.get("agents_ids", []))

    agents_groups = client.move_agent_request(group_id, agents_id)

    # Parse response into context & content entries
    agents_moved = bool(agents_groups.get("agentsMoved") and int(agents_groups.get("agentsMoved")) > 0)
    date_time_utc = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    context_entries = {
        "Date": date_time_utc,
        "AgentsMoved": agents_groups.get("agentsMoved"),
        "AffectedAgents": agents_moved,
    }

    return CommandResults(
        readable_output=tableToMarkdown(
            f"Sentinel One - Moved Agents\nTotal of: {agents_groups.get('AgentsMoved', 0)}agents were Moved successfully",
            context_entries,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Agent",
        outputs_key_field="Date",
        outputs=context_entries,
        raw_response=agents_groups,
    )


def get_agent_processes(client: Client, args: dict):
    """
    Retrieve running processes for a specific agent.
    Note: This feature is obsolete and an empty array will always be returned
    """
    headers = [
        "ProcessName",
        "StartTime",
        "Pid",
        "MemoryUsage",
        "CpuUsage",
        "ExecutablePath",
    ]
    contents = []
    context = {}
    agents_ids = args.get("agents_ids")

    processes = client.get_agent_processes_request(agents_ids)

    if processes:
        for process in processes:
            contents.append(
                {
                    "ProcessName": process.get("processName"),
                    "CpuUsage": process.get("cpuUsage"),
                    "MemoryUsage": process.get("memoryUsage"),
                    "StartTime": process.get("startTime"),
                    "ExecutablePath": process.get("executablePath"),
                    "Pid": process.get("pid"),
                }
            )
        context["SentinelOne.Agent(val.Pid && val.Pid === obj.Pid)"] = processes

    demisto.results(
        {
            "Type": entryTypes["note"],
            "ContentsFormat": formats["json"],
            "Contents": contents,
            "ReadableContentsFormat": formats["markdown"],
            "HumanReadable": tableToMarkdown("Sentinel One Agent Processes", contents, headers, removeNull=True),
            "EntryContext": context,
        }
    )


def get_threats_command(client: Client, args: dict) -> CommandResults:
    """
    Gets a list of threats.
    Rank only relevant for API version 2.0
    """
    headers = [
        "ID",
        "AgentComputerName",
        "CreatedDate",
        "SiteID",
        "SiteName",
        "Classification",
        "MitigationStatus",
        "ConfidenceLevel" if IS_VERSION_2_1 else "Rank",
        "AgentID",
        "FileContentHash",
        "MarkedAsBenign",
    ]

    threats = client.get_threats_request(**args)
    outputs = list(get_threats_outputs(threats, int(args.get("rank", 0)))) if threats else None

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Getting Threat List",
            outputs,
            metadata="Provides summary information and details for all the threats that matched your search criteria.",
            headers=headers,
            headerTransform=pascalToSpace,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Threat",
        outputs_key_field="ID",
        outputs=outputs,
        raw_response=threats,
    )


def get_hash_command(client: Client, args: dict) -> CommandResults:
    """
    Get hash verdict.
    Removed hash reputation since SentinelOne has deprecated it - Breaking BC.
    Removed hash classification since SentinelOne has deprecated it - Breaking BC.
    """
    hash_ = args.get("hash")
    type_ = get_hash_type(hash_)
    if type_ == "Unknown":
        raise DemistoException("Enter a valid hash format.")

    hash_verdict = client.get_hash_verdict_request(hash_)
    reputation = hash_verdict.get("data", {})
    contents = {
        "Verdict": reputation.get("verdict"),
        "Hash": hash_,
    }

    return CommandResults(
        readable_output=tableToMarkdown(
            "SentinelOne - Hash Reputation Verdict\nProvides hash reputation verdict:",
            contents,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Hash",
        outputs_key_field="Hash",
        outputs=contents,
        raw_response=hash_verdict,
    )


def mark_as_threat_command(client: Client, args: dict) -> CommandResults:
    """
    Mark suspicious threats as threats.  Relevant for API version 2.0
    """
    context_entries = []

    threat_ids = argToList(args.get("threat_ids"))
    target_scope = args.get("target_scope")

    # Make request and get raw response
    affected_threats = client.mark_as_threat_request(threat_ids, target_scope)

    # Parse response into context & content entries
    if affected_threats.get("affected") and int(affected_threats.get("affected")) > 0:
        title = f"Total of {affected_threats.get('affected')} provided threats were marked successfully"
        affected = True
    else:
        affected = False
        title = "No threats were marked"
    for threat_id in threat_ids:
        context_entries.append(
            {
                "MarkedAsThreat": affected,
                "ID": threat_id,
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Marking suspicious threats as threats \n" + title,
            context_entries,
            headerTransform=pascalToSpace,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Threat",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=affected_threats,
    )


def mitigate_threat_command(client: Client, args: dict) -> CommandResults:
    """
    Apply a mitigation action to a group of threats. Relevant for API version 2.0
    """
    contents = []
    context_entries = []

    # Get arguments
    threat_ids = argToList(args.get("threat_ids"))
    action = args.get("action")

    # Make request and get raw response
    mitigated_threats = client.mitigate_threat_request(threat_ids, action)

    # Parse response into context & content entries
    if mitigated_threats.get("affected") and int(mitigated_threats.get("affected")) > 0:
        mitigated = True
        meta = f"Total of {mitigated_threats.get('affected')} provided threats were mitigated successfully"
    else:
        mitigated = False
        meta = "No threats were mitigated"
    for threat_id in threat_ids:
        contents.append(
            {
                "Mitigated": mitigated,
                "ID": threat_id,
                "Mitigation Action": action,
            }
        )
        context_entries.append(
            {
                "Mitigated": mitigated,
                "ID": threat_id,
                "Mitigation": {"Action": action},
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Mitigating threats",
            contents,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Threat",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=mitigated_threats,
    )


def update_threat_analyst_verdict(client: Client, args: dict) -> CommandResults:
    """
    Apply a update analyst verdict action to a group of threats. Relevant for API version 2.1
    """
    contents = []
    context_entries = []

    # Get arguments
    threat_ids = argToList(args.get("threat_ids"))
    action = args.get("verdict")

    # Make request and get raw response
    updated_threats = client.update_threat_analyst_verdict_request(threat_ids, action)

    # Parse response into context & content entries
    if updated_threats.get("affected") and int(updated_threats.get("affected")) > 0:
        updated = True
        meta = f"Total of {updated_threats.get('affected')} provided threats analyst verdict were updated successfully"
    else:
        updated = False
        meta = "No threats were updated"
    for threat_id in threat_ids:
        contents.append(
            {
                "Updated": updated,
                "ID": threat_id,
                "Analyst Verdict Action": action,
            }
        )
        context_entries.append(
            {
                "Updated": updated,
                "ID": threat_id,
                "Update": {"Action": action},
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Update threats analyst verdict",
            contents,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Threat",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=updated_threats,
    )


def update_alert_analyst_verdict(client: Client, args: dict) -> CommandResults:
    """
    Apply a update analyst verdict action to a group of alerts. Relevant for API version 2.1
    """
    contents = []
    context_entries = []

    # Get arguments
    alert_ids = argToList(args.get("alert_ids"))
    action = args.get("verdict")

    # Make request and get raw response
    updated_alerts = client.update_alert_analyst_verdict_request(alert_ids, action)

    # Parse response into context & content entries
    if updated_alerts.get("affected") and int(updated_alerts.get("affected")) > 0:
        updated = True
        meta = f"Total of {updated_alerts.get('affected')} provided alerts analyst verdict were updated successfully"
    else:
        updated = False
        meta = "No alerts were updated"
    for alert_id in alert_ids:
        contents.append(
            {
                "Updated": updated,
                "ID": alert_id,
                "Analyst Verdict Action": action,
            }
        )
        context_entries.append(
            {
                "Updated": updated,
                "ID": alert_id,
                "Update": {"Action": action},
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Update alerts analyst verdict",
            contents,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Alert",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=updated_alerts,
    )


def update_uam_alert_status(client: Client, args: dict) -> CommandResults:
    """
    Updates the status for a group of UAM Alerts.
    """
    alert_ids = argToList(args.get("alert_ids"))
    status = args.get("status")

    if status not in UAM_ALERT_STATUS:
        raise DemistoException(f"Invalid status. Choose from: {', '.join(UAM_ALERT_STATUS.keys())}")

    status_value = UAM_ALERT_STATUS[status]
    context_entries = []
    affected_count = 0

    for alert_id in alert_ids:
        response = client.update_uam_alert_status_request(alert_id, status_value)
        demisto.debug(f"UAM alert status mutation response for [{alert_id}]: {response}")
        # Check if mutation was successful for this specific ID
        actions = response.get("alertTriggerActions", {}).get("actions", [])
        demisto.debug(f"UAM alert status mutation actions for [{alert_id}]: {actions}")
        success = any(action.get("success") for action in actions)

        if success:
            affected_count += 1

        context_entries.append({"ID": alert_id, "Status": status, "Updated": success})

    meta = (
        f"Total of {affected_count} UAM alerts status were updated successfully."
        if affected_count > 0
        else "No alerts were updated."
    )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Update UAM Alerts Status",
            context_entries,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.UAMAlert",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=context_entries,
    )


def add_uam_alert_note(client: Client, args: dict) -> CommandResults:
    """
    Adds a note to a group of UAM Alerts.
    """
    alert_ids = argToList(args.get("alert_ids"))
    note = (args.get("note") or "").strip()

    if not note:
        raise DemistoException("The note cannot be empty.")

    context_entries = []
    affected_count = 0

    for alert_id in alert_ids:
        entry = {"ID": alert_id, "Note": note, "Updated": False}
        try:
            response = client.add_uam_alert_note_request(alert_id, note)
            actions = (response.get("alertTriggerActions") or {}).get("actions") or []
            entry["Updated"] = any(action.get("success") for action in actions)
            if not entry["Updated"]:
                failures = [failure for action in actions for failure in action.get("failure") or []]
                entry["Error"] = (
                    "; ".join(str(failure.get("errorMessage", failure)) for failure in failures)
                    or "The API did not report that the note was added."
                )
        except DemistoException as e:
            entry["Error"] = str(e)

        if entry["Updated"]:
            affected_count += 1
        else:
            demisto.debug(f"UAM alert note was not added to [{alert_id}]: {entry.get('Error')}")

        context_entries.append(entry)

    meta = (
        f"Total of {affected_count} out of {len(alert_ids)} UAM alerts were updated with the note successfully."
        if affected_count > 0
        else "No notes were added."
    )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Add UAM Alerts Note",
            context_entries,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.UAMAlert",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=context_entries,
    )


def update_uam_alert_analyst_verdict(client: Client, args: dict) -> CommandResults:
    """
    Updates the analyst verdict for a group of UAM Alerts.
    """
    alert_ids = argToList(args.get("alert_ids"))
    verdict = args.get("analyst_verdict")

    if verdict not in UAM_ANALYST_VERDICT:
        raise DemistoException(f"Invalid verdict. Choose from: {', '.join(UAM_ANALYST_VERDICT.keys())}")

    verdict_value = UAM_ANALYST_VERDICT[verdict]
    context_entries = []
    affected_count = 0

    for alert_id in alert_ids:
        response = client.update_uam_alert_analyst_verdict_request(alert_id, verdict_value)
        actions = response.get("alertTriggerActions", {}).get("actions", [])
        success = any(action.get("success") for action in actions)

        if success:
            affected_count += 1

        context_entries.append({"ID": alert_id, "AnalystVerdict": verdict, "Updated": success})

    meta = (
        f"Total of {affected_count} UAM alerts analyst verdicts were updated successfully."
        if affected_count > 0
        else "No alerts were updated."
    )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Update UAM Alerts Analyst Verdict",
            context_entries,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.UAMAlert",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=context_entries,
    )


def create_star_rule(client: Client, args: dict) -> CommandResults:
    """
    Creates the custom STAR rule (cloud detection rule). Relavent for API version 2.1
    """
    context = {}

    # Get arguments
    name = args.get("name")
    description = args.get("description")
    query = args.get("query")
    query_type = args.get("query_type")
    rule_severity = args.get("rule_severity")
    account_ids = argToList(args.get("account_ids"))
    group_ids = argToList(args.get("group_ids"))
    site_ids = argToList(args.get("site_ids"))
    expiration_mode = args.get("expiration_mode")
    expiration_date = args.get("expiration_date")
    network_quarantine = argToBoolean(args.get("network_quarantine"))
    treatAsThreat = args.get("treatAsThreat")
    query_lang = args.get("query_lang")
    # if the expiration_mode is Temporary then expiration_date is required
    if expiration_mode == "Temporary" and expiration_date is None:
        raise DemistoException("You must provide expiration_date argument when you selected the Temporary as expiration_mode")

    # Make request and get raw response
    rule = client.create_star_rule_request(
        name,
        description,
        query,
        query_type,
        rule_severity,
        account_ids,
        group_ids,
        site_ids,
        expiration_mode,
        expiration_date,
        network_quarantine,
        treatAsThreat,
        query_lang,
    )
    if rule:
        context = {
            "ID": rule.get("id"),
            "Name": rule.get("name"),
            "Status": rule.get("status"),
            "Severity": rule.get("severity"),
            "Description": rule.get("description"),
            "Network Quarantine": rule.get("networkQuarantine"),
            "Treat As Threat": rule.get("treatAsThreat"),
            "Expiration Mode": rule.get("expirationMode"),
            "Expiration Date": rule.get("expiration"),
            "Scope Hierarchy": rule.get("scope"),
            "Created At": rule.get("createdAt"),
            "Updated At": rule.get("updatedAt"),
            "Query Language": rule.get("queryLang"),
        }
    return CommandResults(
        readable_output=tableToMarkdown("Sentinel One - Create star rule", context, removeNull=True),
        outputs_prefix="SentinelOne.StarRule",
        outputs_key_field="ID",
        outputs=context,
        raw_response=rule,
    )


def get_star_rule(client: Client, args: dict) -> CommandResults:
    """
    Get the custom STAR rule(s) (cloud detection rule). Relavent for API version 2.1
    """
    context_entries = []
    query_params = assign_params(
        status=args.get("status"),
        creator__contains=args.get("creator_contains"),
        queryType=args.get("queryType"),
        query=args.get("query"),
        description__contains=args.get("description_contains"),
        ids=args.get("ruleIds"),
        name__contains=args.get("name_contains"),
        accountIds=args.get("accountIds"),
        expirationMode=args.get("expirationMode"),
        siteIds=args.get("siteIds"),
        limit=int(args.get("limit", 1000)),
    )

    # Make request and get raw response
    rules = client.get_star_rule_request(query_params)

    if rules:
        # Parse response into context & content entries
        for rule in rules:
            context_entries.append(
                {
                    "ID": rule.get("id"),
                    "Creator": rule.get("creator"),
                    "Name": rule.get("name"),
                    "Status": rule.get("status"),
                    "Severity": rule.get("severity"),
                    "Generated Alerts": rule.get("generatedAlerts"),
                    "Description": rule.get("description"),
                    "Status Reason": rule.get("statusReason"),
                    "Expiration Mode": rule.get("expirationMode"),
                    "Expiration Date": rule.get("expiration"),
                    "Expired": rule.get("expired"),
                }
            )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Getting List of Star Rules",
            context_entries,
            removeNull=True,
            metadata="Provides summary information and details for all star rules that matched your search criteria.",
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.StarRule",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=rules,
    )


def update_star_rule(client: Client, args: dict) -> CommandResults:
    """
    Get the custom STAR rule(s) (cloud detection rule). Relavent for API version 2.1
    """
    context = {}
    # Get arguments
    rule_id = args.get("rule_id")
    name = args.get("name")
    description = args.get("description")
    query = args.get("query")
    query_type = args.get("query_type")
    rule_severity = args.get("rule_severity")
    account_ids = argToList(args.get("account_ids"))
    group_ids = argToList(args.get("group_ids"))
    site_ids = argToList(args.get("site_ids"))
    expiration_mode = args.get("expiration_mode")
    expiration_date = args.get("expiration_date")
    network_quarantine = argToBoolean(args.get("network_quarantine"))
    treatAsThreat = args.get("treatAsThreat")
    query_lang = args.get("query_lang")
    # if the expiration_mode is Temporary then expiration_date is required
    if expiration_mode == "Temporary" and expiration_date is None:
        raise DemistoException("You must provide expiration_date argument when you selected the Temporary as expiration_mode")

    # Make request and get raw response
    rule = client.update_star_rule_request(
        rule_id,
        name,
        description,
        query,
        query_type,
        rule_severity,
        account_ids,
        group_ids,
        site_ids,
        expiration_mode,
        expiration_date,
        network_quarantine,
        treatAsThreat,
        query_lang,
    )
    if rule:
        context = {
            "ID": rule.get("id"),
            "Name": rule.get("name"),
            "Status": rule.get("status"),
            "Severity": rule.get("severity"),
            "Description": rule.get("description"),
            "Network Quarantine": rule.get("networkQuarantine"),
            "Treat As Threat": rule.get("treatAsThreat"),
            "Expiration Mode": rule.get("expirationMode"),
            "Expiration Date": rule.get("expiration"),
            "Scope Hierarchy": rule.get("scope"),
            "Created At": rule.get("createdAt"),
            "Updated At": rule.get("updatedAt"),
            "Query Language": rule.get("queryLang"),
        }
    return CommandResults(
        readable_output=tableToMarkdown("Sentinel One - Updated star rule", context, removeNull=True),
        outputs_prefix="SentinelOne.StarRule",
        outputs_key_field="ID",
        outputs=context,
        raw_response=rule,
    )


def enable_star_rules(client: Client, args: dict) -> CommandResults:
    """
    Enables the custom STAR rule (cloud detection rule). Relavent for API version 2.1
    """
    context_entries = []

    # Get arguments
    rule_ids = argToList(args.get("rule_ids"))

    # Make request and get raw response
    enabled_rules = client.enable_star_rule_request(rule_ids)

    # Parse response into context & content entries
    if enabled_rules.get("affected") and int(enabled_rules.get("affected")) > 0:
        enabled = True
        meta = f"Total of {enabled_rules.get('affected')} provided star rules were enabled successfully"
    else:
        enabled = False
        meta = "No star rules were enabled"
    for rule_id in rule_ids:
        context_entries.append({"ID": rule_id, "Enabled": enabled})
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Enable List of Star Rules",
            context_entries,
            removeNull=True,
            metadata=meta,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.StarRule",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=enabled_rules,
    )


def disable_star_rules(client: Client, args: dict) -> CommandResults:
    """
    Disables the custom STAR rule (cloud detection rule). Relavent for API version 2.1
    """
    context_entries = []

    # Get arguments
    rule_ids = argToList(args.get("rule_ids"))

    # Make request and get raw response
    disabled_rules = client.disable_star_rule_request(rule_ids)

    # Parse response into context & content entries
    if disabled_rules.get("affected") and int(disabled_rules.get("affected")) > 0:
        disabled = True
        meta = f"Total of {disabled_rules.get('affected')} provided star rules were disabled successfully"
    else:
        disabled = False
        meta = "No star rules were disabled"
    for rule_id in rule_ids:
        context_entries.append({"ID": rule_id, "Disabled": disabled})
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Disable List of Star Rules",
            context_entries,
            removeNull=True,
            metadata=meta,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.StarRule",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=disabled_rules,
    )


def delete_star_rule(client: Client, args: dict) -> CommandResults:
    """
    Deletes the custom STAR rule (cloud detection rule). Relavent for API version 2.1
    """
    context_entries = []

    # Get arguments
    rule_ids = argToList(args.get("rule_ids"))

    # Make request and get raw response
    deleted_rules = client.delete_star_rule_request(rule_ids)

    # Parse response into context & content entries
    if deleted_rules.get("affected") and int(deleted_rules.get("affected")) > 0:
        deleted = True
        meta = f"Total of {deleted_rules.get('affected')} provided star rules were deleted successfully"
    else:
        deleted = False
        meta = "No star rules were deleted"
    for rule_id in rule_ids:
        context_entries.append({"ID": rule_id, "Deleted": deleted})
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Deleted List of Star Rules",
            context_entries,
            removeNull=True,
            metadata=meta,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.StarRule",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=deleted_rules,
    )


def write_threat_note(client: Client, args: dict) -> CommandResults:
    """
    Write the notes for particular threat(s). Relavent for API version 2.1
    """
    context_entries = []

    # Get arguments
    note = args.get("note")
    threat_ids = argToList(args.get("threat_ids"))

    # Make request and get raw response
    threat_notes = client.write_threat_note_request(threat_ids, note)

    # Parse response into context & content entries
    if threat_notes.get("affected") and int(threat_notes.get("affected")) > 0:
        status = "Success"
        meta = f"Total of {threat_notes.get('affected')} provided threats. THreat notes were successfully Added for them"
    else:
        status = "Failed"
        meta = "No threat notes were Added"
    for threat_id in threat_ids:
        context_entries.append({"ID": threat_id, "Note": note, "Status": status})
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Write threat note",
            context_entries,
            removeNull=True,
            metadata=meta,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.Threat",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=threat_notes,
    )


def get_threat_notes(client: Client, args: dict) -> CommandResults:
    """
    Get the note of a particular threat.
    """
    threat_id = args.get("threat_id")

    context_entries = []
    notes = client.get_threat_notes_request(threat_id)
    if notes:
        for note in notes:
            context_entries.append(
                {
                    "CreatedAt": note.get("createdAt"),
                    "Creator": note.get("creator"),
                    "CreatorID": note.get("creatorId"),
                    "Edited": note.get("edited"),
                    "ID": note.get("id"),
                    "Text": note.get("text"),
                    "UpdatedAt": note.get("updatedAt"),
                }
            )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Get Threat Notes",
            context_entries,
            headerTransform=pascalToSpace,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Notes",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=notes,
    )


def create_ioc(client: Client, args: dict) -> CommandResults:
    """
    Add an IoC to the Threat Intelligence database. . Relavent for API version 2.1
    """
    context = {}

    # Get arguments
    name = args.get("name")
    source = args.get("source")
    ioc_type = args.get("type")
    method = args.get("method")
    validUntil = args.get("validUntil")
    value = args.get("value")
    account_ids = argToList(args.get("account_ids"))
    # not-requied arguments
    externalId = args.get("externalId")
    description = args.get("description")

    # Make request and get raw response
    ioc = client.create_ioc_request(
        name,
        source,
        ioc_type,
        method,
        validUntil,
        value,
        account_ids,
        externalId,
        description,
    )[0]

    if ioc:
        context = {
            "UUID": ioc.get("uuid"),
            "Name": ioc.get("name"),
            "Source": ioc.get("source"),
            "Type": ioc.get("type"),
            "Batch Id": ioc.get("batchId"),
            "Creator": ioc.get("creator"),
            "Scope": ioc.get("scope"),
            "Scope Id": ioc.get("scopeId")[0],
            "Valid Until": ioc.get("validUntil"),
            "Description": ioc.get("description"),
            "External Id": ioc.get("externalId"),
        }
    return CommandResults(
        readable_output=tableToMarkdown("Sentinel One - Create IOC", context, removeNull=True),
        outputs_prefix="SentinelOne.IOC",
        outputs_key_field="UUID",
        outputs=context,
        raw_response=ioc,
    )


def create_bulk_ioc(client: Client, args: dict) -> CommandResults:
    """
    Add bulk IoC's to the Threat Intelligence database. . Relavent for API version 2.1
    """
    context_list = []

    # Get arguments
    entry_id = args.get("entry_id")
    account_ids = argToList(args.get("account_ids"))

    # Resolve file path from entry_id
    try:
        file_info = demisto.getFilePath(entry_id)
    except Exception as e:
        raise DemistoException(f"Failed to retrieve file info for entry_id={entry_id}. Error: {str(e)}")
    if not file_info or not file_info.get("path"):
        raise DemistoException(f"Could not resolve file path for entry_id={entry_id}")
    file_path = file_info["path"]

    # Load JSON array of IOC objects
    try:
        with open(file_path, encoding="utf-8") as json_ioc_list:
            iocs_data = json.load(json_ioc_list)
    except json.JSONDecodeError as e:
        raise DemistoException(f"Invalid JSON in uploaded file: {str(e)}")
    except Exception as e:
        raise DemistoException(f"Failed reading uploaded file {file_path}: {str(e)}")
    if not isinstance(iocs_data, list):
        raise DemistoException("Uploaded JSON must be an array of IOC objects.")

    iocs = client.create_bulk_ioc_request(iocs_data, account_ids)

    for ioc in iocs:
        context_list.append(
            {
                "UUID": ioc.get("uuid"),
                "Name": ioc.get("name"),
                "Source": ioc.get("source"),
                "Type": ioc.get("type"),
                "Batch Id": ioc.get("batchId"),
                "Creator": ioc.get("creator"),
                "Scope": ioc.get("scope"),
                "Scope Id": ioc.get("scopeId")[0],
                "Valid Until": ioc.get("validUntil"),
                "Description": ioc.get("description"),
                "External Id": ioc.get("externalId"),
            }
        )

    # Create readable output (markdown table)
    readable_output = tableToMarkdown("SentinelOne - Create IOCs", context_list, removeNull=True)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SentinelOne.IOCs",
        outputs_key_field="UUID",
        outputs=context_list,
        raw_response=iocs,
    )


def run_powerquery(client: Client, args: dict) -> CommandResults:
    outputs = {}

    # Get arguments
    sdl_url = args.get("singularity_xdr_url")
    sdl_api_key = args.get("singularity_xdr_api_key")
    query = args.get("query")
    start_time = args.get("start_time")
    end_time = args.get("end_time")
    priority = args.get("priority")
    recurring = argToBoolean(args.get("recurring")) if args.get("recurring") else None
    team_emails = argToList(args.get("team_emails")) or None

    pq_response = client.run_powerquery_request(
        sdl_url,
        sdl_api_key,
        query,
        start_time,
        end_time,
        priority,
        recurring,
        team_emails,
    )

    # Extract columns and rows
    columns = [col.get("name") for col in pq_response.get("columns", [])]
    rows = pq_response.get("values", [])

    table_data = [dict(zip(columns, row)) for row in rows]

    summary = f"### SentinelOne PowerQuery Results\n**Query:** `{args.get('query')}`  \n\n"

    md = summary + tableToMarkdown("Query Output", table_data)

    outputs = {
        "status": pq_response.get("status"),
        "matchingEvents": pq_response.get("matchingEvents"),
        "omittedEvents": pq_response.get("omittedEvents"),
        "results": table_data,
    }

    return CommandResults(
        readable_output=md,
        outputs_prefix="SentinelOne.PowerQuery.Results",
        outputs=outputs,
        raw_response=pq_response,
    )


def delete_ioc(client: Client, args: dict) -> CommandResults:
    """
    Deletes an IoC from the Threat Intelligence database. Relavent for API version 2.1
    """
    context_entries = []

    # Get arguments
    account_ids = argToList(args.get("account_ids"))
    uuids = argToList(args.get("uuids"))

    # Make request and get raw response
    deleted_iocs = client.delete_ioc_request(account_ids, uuids)

    # Parse response into context & content entries
    if deleted_iocs.get("affected") and int(deleted_iocs.get("affected")) > 0:
        deleted = True
        meta = f"Total of {deleted_iocs.get('affected')} provided IOCs were deleted successfully"
    else:
        deleted = False
        meta = "No IOC were deleted"

    for uuid in uuids:
        context_entries.append({"UUID": uuid, "Deleted": deleted})
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Delete List of IOCs",
            context_entries,
            removeNull=True,
            metadata=meta,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.IOC",
        outputs_key_field="UUID",
        outputs=context_entries,
        raw_response=deleted_iocs,
    )


def get_iocs(client: Client, args: dict) -> CommandResults:
    """
    Get the IOCs of a specified Account that match the filter. Relavent for API version 2.1
    """
    context_entries = []
    query_params = assign_params(
        accountIds=args.get("account_ids"),
        uploadTime__gte=args.get("upload_time_gte"),
        uploadTime__lte=args.get("upload_time_lte"),
        limit=int(args.get("limit", 1000)),
        cursor=args.get("cursor"),
        uuids=args.get("uuids"),
        type=args.get("type"),
        batchId=args.get("batch_id"),
        source=args.get("source"),
        value=args.get("value"),
        externalId=args.get("external_id"),
        name__contains=args.get("name_contains"),
        creator__contains=args.get("creator_contains"),
        description__contains=args.get("description_contains"),
        category__in=args.get("category_in"),
        updatedAt__gte=args.get("updated_at_gte"),
        updatedAt__lte=args.get("updated_at_lte"),
        creationTime__gte=args.get("creation_time_gte"),
        creationTime__lte=args.get("creation_time_lte"),
    )

    # Make request and get raw response
    iocs, pagination = client.get_iocs_request(query_params)

    if pagination["nextCursor"] is not None:
        demisto.results("Use the below cursor value to get the next page iocs \n {}".format(pagination["nextCursor"]))

    if iocs:
        # Parse response into context & content entries
        for ioc in iocs:
            context_entries.append(
                {
                    "UUID": ioc.get("uuid"),
                    "Creator": ioc.get("creator"),
                    "Name": ioc.get("name"),
                    "Value": ioc.get("value"),
                    "Description": ioc.get("description"),
                    "Type": ioc.get("type"),
                    "External Id": ioc.get("externalId"),
                    "Source": ioc.get("source"),
                    "Upload Time": ioc.get("uploadTime"),
                    "Valid Until": ioc.get("validUntil"),
                }
            )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Getting List of IOCs",
            context_entries,
            removeNull=True,
            metadata="Provides summary information and details for all iocs that matched your search criteria.",
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.IOC",
        outputs_key_field="UUID",
        outputs=context_entries,
        raw_response=iocs,
    )


def create_power_query(client: Client, args: dict) -> CommandResults:
    """
    Create the power query and get the events or get the query ID. Relavent for API version 2.1
    """
    context_entries = []

    # Get arguments
    limit = int(args.get("limit", 1000))
    query = args.get("query")
    from_date = args.get("from_date")
    to_date = args.get("to_date")

    # Make request and get raw response
    response = client.create_power_query_request(limit, query, from_date, to_date)

    if response["status"] == "RUNNING":
        context_entries.append({"queryId": response["queryId"]})
        meta = "Ping a Deep Visibility Power Query using the queryId"

    elif response["status"] == "FINISHED":
        for row in response["data"]:
            temp = {}
            for i in range(len(row)):
                temp.update({response["columns"][i]["name"]: row[i]})
            context_entries.append(temp)

        meta = "Provides summary information and details aboput the power query and its id \n your search criteria."
    else:
        meta = ""
        demisto.debug(f"{response['status']=} -> {meta=}")

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Create a Power Query and Get QueryId",
            context_entries,
            removeNull=True,
            metadata=meta,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.PowerQuery",
        outputs=context_entries,
        raw_response=response,
    )


def ping_power_query(client: Client, args: dict) -> CommandResults:
    """
    Create the power query and get the events or get the query ID. Relavent for API version 2.1
    """
    context_entries = []
    query_params = assign_params(queryId=args.get("queryId"))

    response = client.ping_power_query_request(query_params)
    if response.get("data"):
        for row in response["data"]:
            temp = {}
            for i in range(len(row)):
                temp.update({response["columns"][i]["name"]: row[i]})
            context_entries.append(temp)
        return CommandResults(
            readable_output=tableToMarkdown(
                "Sentinel One - Ping the Power Query",
                context_entries,
                removeNull=True,
                metadata="Provides summary information and details aboput the power query and its id  your search criteria.",
                headerTransform=pascalToSpace,
            ),
            outputs_prefix="SentinelOne.PowerQuery",
            outputs=context_entries,
            raw_response=response,
        )
    else:
        return CommandResults(
            readable_output="There is no data returned by the id that you provided, please re-check the id to ping"
        )


def update_threat_status(client: Client, args: dict) -> CommandResults:
    """
    Apply a update status action to a group of threats. Relevant for API version 2.1
    """
    context_entries = []

    # Get arguments
    threat_ids = argToList(args.get("threat_ids"))
    status = args.get("status")
    affected = 0
    meta = "No threats were updated"

    for threat_id in threat_ids:
        # Make request and get raw response
        updated_threats = client.update_threat_status_request(threat_id, status)
        # Parse response into context & content entries
        if updated_threats.get("affected") and int(updated_threats.get("affected")) > 0:
            updated = True
            affected += 1
        else:
            updated = False
        context_entries.append(
            {
                "Updated": updated,
                "ID": threat_id,
                "Status": status,
            }
        )

    if affected > 0:
        meta = f"Total of {affected} provided threats status were updated successfully"

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Update threats status",
            context_entries,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Threat",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=updated_threats,
    )


def update_alert_status(client: Client, args: dict) -> CommandResults:
    """
    Updates the status for group of Alerts. Relevant for API version 2.1
    """
    context_entries = []

    # Get arguments
    alert_ids = argToList(args.get("alert_ids"))
    status = args.get("status")
    affected = 0
    meta = "No alerts were updated"

    for alert_id in alert_ids:
        # Make request and get raw response
        updated_alerts = client.update_alert_status_request(alert_id, status)
        # Parse response into content entries
        if updated_alerts.get("affected") and int(updated_alerts.get("affected")) > 0:
            updated = True
            affected += 1
        else:
            updated = False
        context_entries.append(
            {
                "Updated": updated,
                "ID": alert_id,
                "Status": status,
            }
        )

    if affected > 0:
        meta = f"Total of {affected} provided alerts status were updated successfully"

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Update alerts status",
            context_entries,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Alert",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=updated_alerts,
    )


def expire_site(client: Client, args: dict) -> CommandResults:
    """
    Expires the site from the server. Relavent to both API Versions
    """
    context_entries = {}

    # Get arguments
    site_id = args.get("site_id")

    # Make request and get raw response
    Expired_site = client.expire_site_request(site_id)

    if Expired_site:
        context_entries = {
            "ID": Expired_site.get("id"),
            "Name": Expired_site.get("name"),
            "State": Expired_site.get("state"),
            "SKU": Expired_site.get("sku"),
            "Site Type": Expired_site.get("siteType"),
            "Suite": Expired_site.get("suite"),
            "Total Licences": Expired_site.get("totalLicenses"),
            "Account ID": Expired_site.get("accountId"),
            "Creator": Expired_site.get("creator"),
            "Creator ID": Expired_site.get("creatorId"),
            "Description": Expired_site.get("description"),
            "Expiration": Expired_site.get("expiration"),
        }
    return CommandResults(
        readable_output=tableToMarkdown("Sentinel One - Expire Site", context_entries, removeNull=True),
        outputs_prefix="SentinelOne.Site",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=Expired_site,
    )


def fetch_threat_file(client: Client, args: dict) -> list[CommandResults]:
    """
    Fetches the threat file. Relevent to both API Versions
    """
    context_entries = []

    # Get Arguments
    threat_ids = argToList(args.get("threat_id"))
    password = args.get("password")

    downloaded_files = client.fetch_threat_file_request(password, threat_ids)

    if downloaded_files.get("affected") and int(downloaded_files.get("affected")) > 0:
        downloadable = True
        meta = f"Total of {downloaded_files.get('affected')} provided threats were downloaded successfully"
    else:
        downloadable = False
        meta = "No threats were downloaded"
    files = []
    for threat_id in threat_ids:
        zipped_file = "Session timeout, unable to download the Zip file."
        threat_file_download_endpoint = client.download_url_request(threat_id)
        if threat_file_download_endpoint != "-1":
            zip_file_data = client.download_threat_file_request(threat_file_download_endpoint)
            files.append(
                fileResult(
                    filename=f"{threat_id}.zip",
                    data=zip_file_data,
                    file_type=EntryType.ENTRY_INFO_FILE,
                )
            )
            zipped_file = fileResult(
                filename=f"{threat_id}.zip",
                data=zip_file_data,
                file_type=EntryType.ENTRY_INFO_FILE,
            )
        context_entries.append({"Downloadable": downloadable, "ID": threat_id, "ZippedFile": zipped_file})
    return [
        CommandResults(
            readable_output=tableToMarkdown(
                "Sentinel One - Fetch threat file",
                context_entries,
                metadata=meta,
                removeNull=False,
            ),
            outputs_prefix="SentinelOne.Threat",
            outputs_key_field="ID",
            outputs=context_entries,
            raw_response=downloaded_files,
        ),
        *files,
    ]


def threat_download_from_cloud(client: Client, args: dict) -> list[CommandResults | list]:
    """
    Downloads the threat file uploaded to the cloud (Binary
    """
    threat_id: str = str(args.get("threat_id"))
    response = client.threat_download_from_cloud_request(threat_id)
    downloadable = False
    files = []
    if "downloadUrl" in response:
        file_download_url = response["downloadUrl"]
        try:
            zip_file_data = client.download_threat_cloud_file(file_download_url)
            zipped_file = fileResult(
                filename=response["fileName"],
                data=zip_file_data,
                file_type=EntryType.ENTRY_INFO_FILE,
            )
            files.append(zipped_file)
            downloadable = True
        except Exception:
            zipped_file = "File not available for Download from BinaryVault"
    context_entry = {
        "Downloadable": downloadable,
        "ID": threat_id,
        "ZippedFile": zipped_file,
    }
    return [
        CommandResults(
            readable_output=tableToMarkdown("Sentinel One - Download From Cloud", context_entry, removeNull=False),
            outputs_prefix="SentinelOne.Threat",
            outputs_key_field="ID",
            outputs=context_entry,
            raw_response=zipped_file,
        ),
        *files,
    ]


def get_alerts(client: Client, args: dict) -> CommandResults:
    """
    Get the Alerts from server. Relevant to API Version 2.1
    """
    created_until = None
    created_from = None

    context_entries = []
    headers = [
        "AlertId",
        "EventType",
        "RuleName",
        "EndpointName",
        "SrcProcName",
        "SrcProcPath",
        "SrcProcCommandline",
        "SrcProcSHA1",
        "SrcProcStartTime",
        "SrcProcStorylineId",
        "SrcParentProcName",
        "AlertCreatedAt",
        "AgentId",
        "AgentUUID",
        "RuleName",
    ]

    if args.get("created_until"):
        created_until = dateparser.parse(str(args.get("created_until")), settings={"TIMEZONE": "UTC"})

    if args.get("created_from"):
        created_from = dateparser.parse(str(args.get("created_from")), settings={"TIMEZONE": "UTC"})

    query_params = assign_params(
        ruleName__contains=args.get("ruleName"),
        incidentStatus=args.get("incidentStatus"),
        analystVerdict=args.get("analystVerdict"),
        createdAt__lte=created_until,
        createdAt__gte=created_from,
        ids=argToList(args.get("alert_ids")),
        limit=int(args.get("limit", 1000)),
        siteIds=args.get("site_ids"),
        cursor=args.get("cursor"),
    )

    alerts, pagination = client.get_alerts_request(query_params)

    if pagination["nextCursor"] is not None:
        demisto.results("Use the below cursor value to get the next page alerts \n {}".format(pagination["nextCursor"]))

    if alerts:
        for alert in alerts:
            alert_info = alert.get("alertInfo")
            rule_info = alert.get("ruleInfo")
            source_process_info = alert.get("sourceProcessInfo")
            source_parent_process_info = alert.get("sourceParentProcessInfo")
            agent_realtime_info = alert.get("agentRealtimeInfo")
            agent_detection_info = alert.get("agentDetectionInfo")
            context_entries.append(
                {
                    "EventType": alert_info.get("eventType"),
                    "RuleName": rule_info.get("name"),
                    "SrcProcUser": source_process_info.get("user"),
                    "SrcProcName": source_process_info.get("name"),
                    "SrcProcPath": source_process_info.get("filePath"),
                    "SrcProcCommandline": source_process_info.get("commandline"),
                    "SrcProcSHA1": source_process_info.get("fileHashSha1"),
                    "SrcProcStartTime": source_process_info.get("pidStarttime"),
                    "SrcProcStorylineId": source_process_info.get("storyline"),
                    "SrcParentProcName": source_parent_process_info.get("name"),
                    "SrcParentProcPath": source_parent_process_info.get("filePath"),
                    "SrcParentProcCommandline": source_parent_process_info.get("commandline"),
                    "SrcParentProcStartTime": source_parent_process_info.get("pidStarttime"),
                    "SrcParentProcUser": source_parent_process_info.get("user"),
                    "SrcParentProcSHA1": source_parent_process_info.get("fileHashSha1"),
                    "SrcProcSignerIdentity": source_process_info.get("fileSignerIdentity"),
                    "SrcParentProcSignerIdentity": source_parent_process_info.get("fileSignerIdentity"),
                    "AlertCreatedAt": alert_info.get("createdAt"),
                    "AlertId": alert_info.get("alertId"),
                    "AnalystVerdict": alert_info.get("analystVerdict"),
                    "IncidentStatus": alert_info.get("incidentStatus"),
                    "EndpointName": agent_realtime_info.get("name"),
                    "AgentId": agent_realtime_info.get("id"),
                    "AgentUUID": agent_detection_info.get("uuid"),
                    "dvEventId": alert_info.get("dvEventId"),
                    "AgentOS": agent_realtime_info.get("os"),
                    "AgentVersion": agent_detection_info.get("version"),
                    "SiteId": agent_detection_info.get("siteId"),
                    "RuleId": rule_info.get("id"),
                }
            )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Getting Alert List",
            context_entries,
            removeNull=True,
            metadata="Provides summary information and details for all the alerts that matched your search criteria.",
            headers=headers,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.Alert",
        outputs_key_field="AlertId",
        outputs=context_entries,
        raw_response=alerts,
    )


def get_platform_rules(client: Client, args: dict) -> list[CommandResults]:
    """
    Get the Detection Library platform rules that carry a given tag (by default `emergingThreat`).
    "Emerging Threat" is a property of the rule and not of the alert, so use the returned rule names
    as the `rule_name` argument of sentinelone-get-uam-alerts-by-rule-name to retrieve the alerts they triggered.
    Relevant to API Version 2.1.
    """
    tag = args.get("tags") or DEFAULT_PLATFORM_RULE_TAG
    scope_level = args.get("scope_level", "")
    scope_id = args.get("scope_id")

    if scope_level not in PLATFORM_RULE_SCOPE_LEVELS:
        raise DemistoException(f"scope_level must be one of: {', '.join(PLATFORM_RULE_SCOPE_LEVELS)}.")
    if scope_level == "global" and scope_id:
        raise DemistoException("scope_id must be omitted when scope_level is 'global'.")
    if scope_level != "global" and not scope_id:
        raise DemistoException(f"scope_id is required when scope_level is '{scope_level}'.")

    query_params = assign_params(
        tags=tag,
        scopeLevel=scope_level,
        scopeId=scope_id,
        limit=arg_to_number(args.get("limit")) or DEFAULT_PLATFORM_RULES_LIMIT,
        cursor=args.get("cursor"),
    )

    rules, pagination = client.get_platform_rules_request(query_params)

    # Confirm the tag is really on each rule instead of trusting the server-side filter: a silently ignored
    # filter would return the whole catalogue and look like a success.
    tagged_rules = [rule for rule in rules if tag in (rule.get("tags") or [])]
    if rules and not tagged_rules:
        raise DemistoException(
            f"The API returned {len(rules)} rules but none carry the tag '{tag}'. "
            f"Check the tag spelling (valid values: {', '.join(PLATFORM_RULE_TAGS)})."
        )

    context_entries = [
        {
            "ID": rule.get("id"),
            "Name": rule.get("name"),
            "Severity": rule.get("severity"),
            "Status": rule.get("status"),
            "Tags": rule.get("tags"),
            "Sources": rule.get("sources"),
            "AttackSurfaces": rule.get("attackSurfaces"),
            "RuleInstanceIds": (rule.get("notDeletedRuleIds") or []) + (rule.get("deletedRuleIds") or []),
        }
        for rule in tagged_rules
    ]

    results = [
        CommandResults(
            readable_output=tableToMarkdown(
                f"Sentinel One - Platform Rules tagged '{tag}'",
                context_entries,
                headers=["ID", "Name", "Severity", "Status", "Tags", "Sources", "AttackSurfaces"],
                removeNull=True,
                headerTransform=pascalToSpace,
            ),
            outputs_prefix="SentinelOne.PlatformRule",
            outputs_key_field="ID",
            outputs=context_entries,
            raw_response=rules,
        )
    ]

    next_cursor = (pagination or {}).get("nextCursor")
    if next_cursor:
        results.append(
            CommandResults(
                readable_output=f"Use the below cursor value to get the next page of platform rules:\n{next_cursor}",
                outputs_prefix="SentinelOne.Cursor.PlatformRule",
                outputs=next_cursor,
            )
        )
    return results


def datetime_to_epoch_ms(value: datetime) -> int:
    """
    Epoch milliseconds of a datetime. A datetime without a timezone, which is what dateparser returns for
    relative dates such as "7 days", is read as UTC instead of as the machine's local time.
    """
    utc_value = value.replace(tzinfo=None) - (value.utcoffset() or timedelta(0))
    return int((utc_value - datetime(1970, 1, 1)).total_seconds() * 1000)


def build_uam_scope(scope_level: str | None, scope_id: str | None) -> dict | None:
    """
    Build the GraphQL scope selector for a scope level. The global scope returns None, which leaves the
    query on everything the API token can see.
    """
    scope_level = (scope_level or "global").lower()
    scope_ids = argToList(scope_id)

    if scope_level not in PLATFORM_RULE_SCOPE_LEVELS:
        raise DemistoException(f"scope_level must be one of: {', '.join(PLATFORM_RULE_SCOPE_LEVELS)}.")
    if scope_level == "global":
        if scope_ids:
            raise DemistoException("scope_id must be omitted when scope_level is 'global'.")
        return None
    if not scope_ids:
        raise DemistoException(f"scope_id is required when scope_level is '{scope_level}'.")
    return {"scopeType": scope_level.upper(), "scopeIds": scope_ids}


def fetch_uam_alerts_by_rule_names(
    client: Client,
    rule_names: list[str],
    created_from: int | None,
    created_until: int | None,
    scope: dict | None,
    limit: int,
    exact_match: bool,
) -> list:
    """
    Fetch the newest UAM alerts of all the rule names together, following the cursor until `limit` alerts
    were collected.
    """
    wanted_rule_names = set(rule_names)
    alerts: list = []
    cursor = None
    while len(alerts) < limit:
        page_size = min(limit - len(alerts), UAM_ALERTS_MAX_PAGE_SIZE)
        page, page_info = client.get_uam_alerts_by_name_graphql_req(
            rule_names, created_from, created_until, page_size, scope, cursor
        )
        for edge in page:
            alert = edge.get("node") or {}
            if not exact_match or alert.get("name") in wanted_rule_names:
                alerts.append(alert)
        cursor = page_info.get("endCursor") if page_info.get("hasNextPage") else None
        if not cursor or not page:
            break
    return alerts[:limit]


def get_uam_alerts_by_rule_name(client: Client, args: dict) -> CommandResults:
    """
    Get the UAM alerts triggered by the given rules, looked up by rule name through the UAM GraphQL API.
    Use it with the rule names returned by sentinelone-get-platform-rules to get the alerts of Emerging Threats rules.
    Relevant to API Version 2.1.
    """
    rule_names = [rule_name for rule_name in argToList(args.get("rule_name")) if rule_name.strip()]
    if not rule_names:
        raise DemistoException("rule_name is required: provide at least one rule name.")
    created_from = arg_to_datetime(args.get("created_from"), arg_name="created_from")
    created_until = arg_to_datetime(args.get("created_until"), arg_name="created_until")

    alerts = fetch_uam_alerts_by_rule_names(
        client,
        rule_names,
        datetime_to_epoch_ms(created_from) if created_from else None,
        datetime_to_epoch_ms(created_until) if created_until else None,
        build_uam_scope(args.get("scope_level"), args.get("scope_id")),
        arg_to_number(args.get("limit")) or DEFAULT_UAM_ALERTS_LIMIT,
        argToBoolean(args.get("exact_rule_name_match", False)),
    )

    context_entries = [
        {
            "ID": alert.get("id"),
            "Name": alert.get("name"),
            "Severity": alert.get("severity"),
            "Status": alert.get("status"),
            "AnalystVerdict": alert.get("analystVerdict"),
            "Classification": alert.get("classification"),
            "CreatedAt": alert.get("createdAt"),
            "UpdatedAt": alert.get("updatedAt"),
            "DetectionProduct": (alert.get("detectionSource") or {}).get("product"),
            "AnalyticsUid": (alert.get("analytics") or {}).get("uid"),
            "AssetName": (alert.get("asset") or {}).get("name"),
            "AgentUuid": (alert.get("asset") or {}).get("agentUuid"),
        }
        for alert in alerts
    ]

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - UAM Alerts By Rule Name",
            context_entries,
            headers=["ID", "Name", "Severity", "Status", "AnalystVerdict", "CreatedAt", "AssetName"],
            removeNull=True,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.UAMAlert",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=alerts,
    )


def resolve_threat_command(client: Client, args: dict) -> CommandResults:
    """
    Mark threats as resolved
    """
    context_entries = []

    threat_ids = argToList(args.get("threat_ids"))

    # Make request and get raw response
    resolved_threats = client.resolve_threat_request(threat_ids)

    # Parse response into context & content entries
    if resolved_threats.get("affected") and int(resolved_threats.get("affected")) > 0:
        resolved = True
        title = f"Total of {resolved_threats.get('affected')} provided threats were resolved successfully"
    else:
        resolved = False
        title = "No threats were resolved"

    for threat_id in threat_ids:
        context_entries.append(
            {
                "Resolved": resolved,
                "ID": threat_id,
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Resolving threats\n" + title,
            context_entries,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Threat",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=resolved_threats,
    )


def get_installed_applications(client: Client, args: dict) -> CommandResults:
    """
    Get installed applications from agent.
    """
    context_entries = []
    headers = ["Name", "Publisher", "Size", "Version", "InstalledOn"]
    query_params = assign_params(ids=argToList(args.get("agent_ids")))

    applications = client.get_installed_applications_request(query_params)
    if applications:
        for app in applications:
            context_entries.append(
                {
                    "Name": app.get("name"),
                    "Publisher": app.get("publisher"),
                    "Size": app.get("size"),
                    "Version": app.get("version"),
                    "InstalledOn": app.get("installedDate"),
                }
            )
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Getting Installed Applications",
            context_entries,
            removeNull=True,
            metadata="Provides summary information and details for all installed applications"
            " that matched your search criteria.",
            headers=headers,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.Application",
        outputs_key_field="Name",
        outputs=context_entries,
        raw_response=applications,
    )


def initiate_endpoint_scan(client: Client, args: dict) -> CommandResults:
    """
    Initiate the endpoint virus scan on provided agent IDs
    """
    context_entries = []

    agent_ids = argToList(args.get("agent_ids"))
    initiated = client.initiate_endpoint_scan_request(agent_ids)
    if initiated.get("affected") and int(initiated.get("affected")) > 0:
        updated = True
        meta = f"Total of {initiated.get('affected')} provided agents were successfully initiated the scan"
    else:
        updated = False
        meta = "No agents scan was initiated"
    for agent_id in agent_ids:
        context_entries.append({"Agent ID": agent_id, "Initiated": updated})
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Initiate endpoint scan on provided Agent ID",
            context_entries,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Agent",
        outputs_key_field="Agent ID",
        outputs=context_entries,
        raw_response=initiated,
    )


def abort_endpoint_scan(client: Client, args: dict) -> CommandResults:
    """
    Abort the endpoint virus scan on provided agent IDs
    """
    context_entries = []

    agent_ids = argToList(args.get("agent_ids"))
    aborted = client.abort_endpoint_scan_request(agent_ids)
    if aborted.get("affected") and int(aborted.get("affected")) > 0:
        updated = True
        meta = f"Total of {aborted.get('affected')} provided agents were successfully aborted the scan"
    else:
        updated = False
        meta = "No agents scan was aborted"
    for agent_id in agent_ids:
        context_entries.append({"Agent ID": agent_id, "Aborted": updated})
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Abort endpoint scan on provided Agent ID",
            context_entries,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Agent",
        outputs_key_field="Agent ID",
        outputs=context_entries,
        raw_response=aborted,
    )


def endpoint_fetch_logs(client: Client, args: dict) -> CommandResults:
    """
    Get the Agent and Endpoint logs from Agents for provided agent IDs
    """
    context = {}

    agent_ids = argToList(args.get("agent_ids"))
    agent_logs = argToBoolean(args.get("agents_logs"))
    customer_facing_logs = argToBoolean(args.get("customer_facing_logs"))
    platform_logs = argToBoolean(args.get("platform_logs"))

    response = client.endpoint_fetch_logs_request(agent_ids, agent_logs, customer_facing_logs, platform_logs)
    agents_affected = response.get("affected", 0)
    context = {"Affected": agents_affected}
    if agents_affected > 0:
        meta = "Fetch logs operation was successfully executed for the provided agent(s)."
    else:
        meta = "No entity was affected."
    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Get the Agent and Endpoint logs",
            context,
            metadata=meta,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Agent",
        outputs_key_field="Affected",
        outputs=context,
        raw_response=response,
    )


def get_white_list_command(client: Client, args: dict) -> CommandResults:
    """
    List all white items matching the input filter
    """
    context_entries = []

    # Get arguments
    item_ids = argToList(args.get("item_ids", []))
    os_types = argToList(args.get("os_types", []))
    exclusion_type = args.get("exclusion_type")
    limit = int(args.get("limit", 10))
    should_include_parent = argToBoolean(args.get("include_parent", False))
    should_include_children = argToBoolean(args.get("include_children", False))

    # Make request and get raw response
    exclusion_items = client.get_exclusions_request(
        item_ids,
        os_types,
        exclusion_type,
        limit,
        include_parents=should_include_parent,
        include_children=should_include_children,
    )

    # Parse response into context & content entries
    for exclusion_item in exclusion_items:
        context_entries.append(
            {
                "ID": exclusion_item.get("id"),
                "Type": exclusion_item.get("type"),
                "CreatedAt": exclusion_item.get("createdAt"),
                "Value": exclusion_item.get("value"),
                "Source": exclusion_item.get("source"),
                "UserID": exclusion_item.get("userId"),
                "UpdatedAt": exclusion_item.get("updatedAt"),
                "OsType": exclusion_item.get("osType"),
                "UserName": exclusion_item.get("userName"),
                "Mode": exclusion_item.get("mode"),
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Listing exclusion items",
            context_entries,
            removeNull=True,
            metadata="Provides summary information and details for all the exclusion items that matched your search criteria.",
        ),
        outputs_prefix="SentinelOne.Exclusions",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=exclusion_items,
    )


def get_unified_exclusions_command(client: Client, args: dict) -> CommandResults:
    """
    List all unified exclusions matching the input filter (v2.1 unified-exclusions endpoint).
    """
    context_entries = []

    ids = argToList(args.get("ids", []))
    account_ids = argToList(args.get("account_ids", []))
    site_ids = argToList(args.get("site_ids", []))
    os_types = argToList(args.get("os_types", []))
    mode_type = argToList(args.get("mode_type", []))
    value_contains = args.get("value_contains")
    exclusion_name_contains = args.get("exclusion_name_contains")
    include_children = argToBoolean(args.get("include_children", False))
    include_parents = argToBoolean(args.get("include_parents", False))
    tenant = argToBoolean(args.get("tenant")) if args.get("tenant") else None
    limit = arg_to_number(args.get("limit", 10))
    cursor = args.get("cursor")

    response = client.get_unified_exclusions_request(
        ids=ids or None,
        account_ids=account_ids or None,
        site_ids=site_ids or None,
        os_types=os_types or None,
        mode_type=mode_type or None,
        value_contains=value_contains,
        exclusion_name_contains=exclusion_name_contains,
        include_children=include_children,
        include_parents=include_parents,
        tenant=tenant,
        limit=limit or 10,
        cursor=cursor,
    )

    exclusion_items = response.get("data", [])

    for exclusion_item in exclusion_items:
        context_entries.append(
            {
                "ID": exclusion_item.get("id"),
                "Name": exclusion_item.get("exclusionName"),
                "Type": exclusion_item.get("type"),
                "ModeType": exclusion_item.get("modeType"),
                "Value": exclusion_item.get("value"),
                "OsType": exclusion_item.get("osType"),
                "Description": exclusion_item.get("description"),
                "Source": exclusion_item.get("source"),
                "CreatedAt": exclusion_item.get("createdAt"),
                "UpdatedAt": exclusion_item.get("updatedAt"),
                "UserName": exclusion_item.get("userName"),
                "ThreatType": exclusion_item.get("threatType"),
                "Engines": exclusion_item.get("engines"),
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Listing unified exclusion items",
            context_entries,
            removeNull=True,
            metadata="Provides summary information and details for all the unified exclusion items"
            " that matched your search criteria.",
        ),
        outputs_prefix="SentinelOne.UnifiedExclusions",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=response,
    )


def create_unified_exclusion_command(client: Client, args: dict) -> CommandResults:
    """
    Create a unified exclusion using type + value (e.g. path, hash, certificate).
    Uses the v2.1 unified-exclusions endpoint.
    """
    exclusion_name = args["exclusion_name"]
    os_type = args["os_type"]
    mode_type = args["mode_type"]
    exclusion_type = args["exclusion_type"]
    value = args.get("value")
    scope_level = args["scope_level"]
    scope_level_id = args.get("scope_level_id")
    reason = args["reason"]
    description = args.get("description")
    threat_type = args["threat_type"]
    engines = args.get("engines")
    path_exclusion_type = args.get("path_exclusion_type")
    sha256_value = args.get("sha256_value")
    child_process = argToBoolean(args.get("child_process")) if args.get("child_process") else None
    interaction_level = args.get("interaction_level")

    if scope_level != "tenant" and not scope_level_id:
        raise DemistoException("scope_level_id is required for non-tenant scope levels.")

    new_item = client.create_unified_exclusion_request(
        exclusion_name=exclusion_name,
        os_type=os_type,
        mode_type=mode_type,
        exclusion_type=exclusion_type,
        value=value,
        scope_level=scope_level,
        reason=reason,
        scope_level_id=scope_level_id,
        description=description,
        threat_type=threat_type,
        engines=engines,
        path_exclusion_type=path_exclusion_type,
        sha256_value=sha256_value,
        child_process=child_process,
        interaction_level=interaction_level,
    )

    context_entry: dict = {}
    title = "Sentinel One - Create Unified Exclusion"

    if new_item:
        title += "\nThe exclusion item was successfully created."
        context_entry = {
            "ID": new_item.get("id"),
            "Name": new_item.get("exclusionName"),
            "Type": new_item.get("type"),
            "Value": new_item.get("value"),
            "ModeType": new_item.get("modeType"),
            "OsType": new_item.get("osType"),
            "Description": new_item.get("description"),
            "ThreatType": new_item.get("threatType"),
            "Engines": new_item.get("engines"),
            "PathExclusionType": new_item.get("pathExclusionType"),
            "Sha256Value": new_item.get("sha256Value"),
            "Source": new_item.get("source"),
            "ScopeName": new_item.get("scopeName"),
            "ScopePath": new_item.get("scopePath"),
            "CreatedAt": new_item.get("createdAt"),
            "UpdatedAt": new_item.get("updatedAt"),
            "UserName": new_item.get("userName"),
        }

    return CommandResults(
        readable_output=tableToMarkdown(title, context_entry, removeNull=True, headerTransform=pascalToSpace),
        outputs_prefix="SentinelOne.UnifiedExclusions",
        outputs_key_field="ID",
        outputs=context_entry,
        raw_response=new_item,
    )


def delete_unified_exclusion_command(client: Client, args: dict) -> CommandResults:
    """
    Delete unified exclusion items by IDs and types (v2.1 unified-exclusions endpoint).
    """
    ids = argToList(args.get("ids", []))
    types = argToList(args.get("exclusion_types", []))

    if not ids:
        raise DemistoException("You must provide at least one exclusion ID to delete.")
    if len(ids) != len(types):
        raise DemistoException("The number of ids and exclusion_types must match.")

    exclusions = [{"id": exc_id, "type": exc_type} for exc_id, exc_type in zip(ids, types)]

    response = client.delete_unified_exclusion_request(exclusions=exclusions)

    affected = response.get("affected", 0)

    return CommandResults(
        readable_output=f"Sentinel One - Unified Exclusions Deleted\n{affected} exclusion item(s) successfully deleted.",
        outputs_prefix="SentinelOne.UnifiedExclusions.Deleted",
        outputs={"Affected": affected},
        raw_response=response,
    )


def build_firewall_rule_scope_filter(args: dict) -> dict:
    """Validate and build the scope filter for firewall rule commands."""
    tenant_arg = args.get("tenant")
    tenant = argToBoolean(tenant_arg) if tenant_arg else None
    account_ids = argToList(args.get("account_ids")) or None
    site_ids = argToList(args.get("site_ids")) or None
    group_ids = argToList(args.get("group_ids")) or None

    has_scope_ids = any([account_ids, site_ids, group_ids])
    if not tenant and not has_scope_ids:
        raise DemistoException(
            "You must provide a scope filter: set 'tenant' to true, or specify 'account_ids', 'site_ids', or 'group_ids'."
        )
    if tenant and has_scope_ids:
        raise DemistoException("Cannot set 'tenant' to true when 'account_ids', 'site_ids', or 'group_ids' are specified.")

    return assign_params(
        tenant=tenant,
        accountIds=account_ids,
        siteIds=site_ids,
        groupIds=group_ids,
    )


def build_remote_hosts(args: dict) -> list[dict] | None:
    """Validate and build the remoteHosts list for firewall rule creation."""
    remote_host_type = args.get("remote_host_type")
    remote_host_values = argToList(args.get("remote_host_values"))
    if not remote_host_type:
        if remote_host_values:
            raise DemistoException("remote_host_type is required when remote_host_values is specified.")
        return None

    if remote_host_type == "any":
        if remote_host_values:
            raise DemistoException("remote_host_values cannot be specified when remote_host_type is 'any'.")
        return None
    if not remote_host_values:
        raise DemistoException("remote_host_values is required when remote_host_type is not 'any'.")
    if remote_host_type == "range" and len(remote_host_values) != 2:
        raise DemistoException(
            "remote_host_values must contain exactly 2 values (start and end IP) when remote_host_type is 'range'."
        )
    if remote_host_type in ("fqdn", "cidr"):
        return [{"type": remote_host_type, "values": [val]} for val in remote_host_values]
    return [{"type": remote_host_type, "values": remote_host_values}]


def build_local_host(args: dict) -> dict | None:
    """Validate and build the localHost object for firewall rule creation."""
    local_host_type = args.get("local_host_type")
    local_host_values = argToList(args.get("local_host_values"))
    if not local_host_type:
        if local_host_values:
            raise DemistoException("local_host_type is required when local_host_values is specified.")
        return None

    if local_host_type == "any":
        if local_host_values:
            raise DemistoException("local_host_values cannot be specified when local_host_type is 'any'.")
        return None
    if not local_host_values:
        raise DemistoException("local_host_values is required when local_host_type is not 'any'.")
    if local_host_type == "range" and len(local_host_values) != 2:
        raise DemistoException(
            "local_host_values must contain exactly 2 values (start and end IP) when local_host_type is 'range'."
        )
    if local_host_type in ("fqdn", "cidr") and len(local_host_values) != 1:
        raise DemistoException(f"local_host_values must contain exactly 1 value when local_host_type is '{local_host_type}'.")
    return {"type": local_host_type, "values": local_host_values}


def build_firewall_rule_port(args: dict, prefix: str) -> dict | None:
    """Validate and build a port object (remotePort or localPort) for firewall rule creation."""
    type_arg = f"{prefix}_type"
    values_arg = f"{prefix}_values"
    port_type = args.get(type_arg)
    port_values_raw = argToList(args.get(values_arg))
    if not port_type:
        if port_values_raw:
            raise DemistoException(f"{type_arg} is required when {values_arg} is specified.")
        return None

    if port_type == "any":
        if port_values_raw:
            raise DemistoException(f"{values_arg} cannot be specified when {type_arg} is 'any'.")
        return None
    if not port_values_raw:
        raise DemistoException(f"{values_arg} is required when {type_arg} is not 'any'.")
    if port_type == "range" and len(port_values_raw) != 2:
        raise DemistoException(
            f"{values_arg} must contain exactly 2 port numbers (start and end port) when {type_arg} is 'range'."
        )
    port_values = [arg_to_number(p, arg_name=values_arg) for p in port_values_raw]
    return {"type": port_type, "values": port_values}


def build_firewall_rule_application(args: dict) -> dict | None:
    """Validate and build the application object for firewall rule creation."""
    application_type = args.get("application_type")
    application_values = argToList(args.get("application_values"))
    if not application_type:
        if application_values:
            raise DemistoException("application_type is required when application_values is specified.")
        return None

    if application_type == "any":
        if application_values:
            raise DemistoException("application_values cannot be specified when application_type is 'any'.")
        return None
    if not application_values:
        raise DemistoException("application_values is required when application_type is not 'any'.")
    return {"type": application_type, "values": application_values}


def build_firewall_rule_location(args: dict) -> dict | None:
    """Validate and build the location object for firewall rule creation."""
    location_type = args.get("location_type")
    location_ids = argToList(args.get("location_ids"))
    if not location_type:
        if location_ids:
            raise DemistoException("location_type is required when location_ids is specified.")
        return None

    if location_type != "specific" and location_ids:
        raise DemistoException("location_ids can only be specified when location_type is 'specific'.")
    if location_type == "specific" and not location_ids:
        raise DemistoException("location_ids is required when location_type is 'specific'.")
    location_values = [{"id": loc_id} for loc_id in location_ids] if location_ids else None
    return assign_params(type=location_type, values=location_values)


def create_firewall_rule_command(client: Client, args: dict) -> CommandResults:
    """
    Create a Firewall Control rule for a specified scope (v2.1 firewall-control endpoint).
    """
    filter_data = build_firewall_rule_scope_filter(args)

    rule_data = assign_params(
        name=args["name"],
        action=args["action"],
        status=args["status"],
        direction=args.get("direction"),
        osTypes=argToList(args.get("os_types")) or None,
        protocol=args.get("protocol"),
        description=args.get("description"),
        tagIds=argToList(args.get("tag_ids")) or None,
        remoteHosts=build_remote_hosts(args),
        localHost=build_local_host(args),
        remotePort=build_firewall_rule_port(args, "remote_port"),
        localPort=build_firewall_rule_port(args, "local_port"),
        application=build_firewall_rule_application(args),
        location=build_firewall_rule_location(args),
    )

    new_rule = client.create_firewall_rule_request(filter_data=filter_data, rule_data=rule_data)
    if not new_rule:
        return CommandResults(
            readable_output="Sentinel One - The firewall rule was not created. The API returned no data.",
            raw_response=new_rule,
        )

    context_entry = {
        "ID": new_rule.get("id"),
        "Name": new_rule.get("name"),
        "Action": new_rule.get("action"),
        "Status": new_rule.get("status"),
        "Direction": new_rule.get("direction"),
        "OsType": new_rule.get("osType"),
        "OsTypes": new_rule.get("osTypes"),
        "Protocol": new_rule.get("protocol"),
        "RemoteHost": new_rule.get("remoteHost"),
        "RemoteHosts": new_rule.get("remoteHosts"),
        "LocalHost": new_rule.get("localHost"),
        "RemotePort": new_rule.get("remotePort"),
        "LocalPort": new_rule.get("localPort"),
        "Application": new_rule.get("application"),
        "Location": new_rule.get("location"),
        "Scope": new_rule.get("scope"),
        "ScopeId": new_rule.get("scopeId"),
        "Order": new_rule.get("order"),
        "Editable": new_rule.get("editable"),
        "Creator": new_rule.get("creator"),
        "CreatorId": new_rule.get("creatorId"),
        "CreatedAt": new_rule.get("createdAt"),
        "UpdatedAt": new_rule.get("updatedAt"),
        "Description": new_rule.get("description"),
        "RuleCategory": new_rule.get("ruleCategory"),
        "TagIds": new_rule.get("tagIds"),
        "TagNames": new_rule.get("tagNames"),
        "Tags": new_rule.get("tags"),
        "ProductId": new_rule.get("productId"),
    }

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Create Firewall Rule.", context_entry, removeNull=True, headerTransform=pascalToSpace
        ),
        outputs_prefix="SentinelOne.FirewallRule.Created",
        outputs_key_field="ID",
        outputs=context_entry,
        raw_response=new_rule,
    )


def delete_firewall_rule_command(client: Client, args: dict) -> CommandResults:
    """
    Delete Firewall Control rules that match the filter (v2.1 firewall-control endpoint).
    """
    scope_filter = build_firewall_rule_scope_filter(args)
    rule_filter = assign_params(
        ids=argToList(args.get("ids")) or None,
        query=args.get("query"),
        scopes=argToList(args.get("scopes")) or None,
        applications=argToList(args.get("applications")) or None,
        name=args.get("name"),
        protocols=argToList(args.get("protocols")) or None,
        osTypes=argToList(args.get("os_types")) or None,
        directions=argToList(args.get("directions")) or None,
        actions=argToList(args.get("actions")) or None,
        statuses=argToList(args.get("statuses")) or None,
        createdAt__lt=args.get("created_at_lt"),
        createdAt__gt=args.get("created_at_gt"),
        createdAt__lte=args.get("created_at_lte"),
        createdAt__gte=args.get("created_at_gte"),
        createdAt__between=args.get("created_at_between"),
        locationIds=argToList(args.get("location_ids")) or None,
        tagIds=argToList(args.get("tag_ids")) or None,
        name__contains=argToList(args.get("name_contains")) or None,
        tagName__contains=argToList(args.get("tag_name_contains")) or None,
        application__contains=argToList(args.get("application_contains")) or None,
        protocol__contains=argToList(args.get("protocol_contains")) or None,
        service__contains=argToList(args.get("service_contains")) or None,
    )

    if not rule_filter:
        raise DemistoException("You must provide at least one rule filter parameter to delete firewall rules.")

    filter_data = {**scope_filter, **rule_filter}
    response = client.delete_firewall_rule_request(filter_data=filter_data)
    affected = response.get("affected", 0)

    if affected:
        readable_output = f"Sentinel One - Deleted {affected} firewall rule(s)."
    else:
        readable_output = "Sentinel One - No firewall rules matched the given filters. Nothing was deleted."

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SentinelOne.FirewallRule.Deleted",
        outputs={"Affected": affected},
        raw_response=response,
    )


def get_item_ids_from_whitelist(client: Client, item: str, exclusion_type: str, os_type: str = None) -> list[str | None]:
    """
    Return the IDs of the hash from the white. Helper function for remove_item_from_whitelist
    Limit is set to OS_COUNT here where is OS_COUNT is set to the number of Operating Systems a hash can be blocked.
    Currently there are only three platforms it is acceptable for a hash to be blocked 3 times.
    If more results are returned, an error will be thrown.
    A hash can occur more than once if it is blocked on more than one platform (Windwos, MacOS, Linux)
    """
    item_ids: list = []
    limit = OS_COUNT + 1
    white_list = client.get_exclusions_request(
        item_ids,
        os_type,
        exclusion_type,
        limit,
        item,
        include_children=True,
        include_parents=True,
    )
    demisto.debug(f"white_list: {white_list}")

    ret = []

    # Validation check first
    if len(white_list) > limit:
        raise DemistoException("Received more than 3 results when querying by hash. This condition should not occur")

    for entry in white_list:
        # Second validation. E.g. if user passed in a hash value shorter than SHA1 length
        if (value := entry.get("value")) and value.lower() == item.lower():
            ret.append(entry.get("id"))

    return ret


def remove_item_from_whitelist(client: Client, args: dict) -> CommandResults:
    """
    Remove a hash from the blocklist (SentinelOne Term: Blacklist)
    """
    item = args.get("item")
    if not item:
        raise DemistoException("You must specify a valid item to be removed")
    os_type = args.get("os_type", None)
    exclusion_type = args.get("exclusion_type", None)

    item_ids = get_item_ids_from_whitelist(client, item, exclusion_type, os_type)

    if not item_ids:
        status = {"item": item, "status": "Not on whitelist"}
        result = None
    else:
        result = []
        numRemoved = 0
        for item_id in item_ids:
            numRemoved += 1
            result.append(client.remove_exclusion_item_request(item_id=item_id))

        status = {
            "item": item,
            "status": f"Removed {numRemoved} entries from whitelist",
        }

    return CommandResults(
        readable_output=f"{item}: {status['status']}.",
        outputs_prefix="SentinelOne.RemoveItemFromWhitelist",
        outputs_key_field="Value",
        outputs=status,
        raw_response=result,
    )


def create_white_item_command(client: Client, args: dict):
    """
    Create white item.
    """
    context_entries = []
    title = ""

    group_ids = argToList(args.get("group_ids", []))
    site_ids = argToList(args.get("site_ids", []))
    exclusion_type = args.get("exclusion_type")
    exclusion_value = args.get("exclusion_value")
    os_type = args.get("os_type")
    description = args.get("description")
    exclusion_mode = args.get("exclusion_mode")
    path_exclusion_type = args.get("path_exclusion_type")

    if not site_ids:
        raise DemistoException("You must provide site_ids.")

    # Make request and get raw response
    new_item = client.create_exclusion_item_request(
        exclusion_type,
        exclusion_value,
        os_type,
        description,
        exclusion_mode,
        path_exclusion_type,
        group_ids,
        site_ids,
    )

    # Parse response into context & content entries
    if new_item:
        title = "Sentinel One - Adding an exclusion item \n" + "The provided item was successfully added to the exclusion list"
        context_entries.append(
            {
                "ID": new_item.get("id"),
                "Type": new_item.get("type"),
                "CreatedAt": new_item.get("createdAt"),
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(title, context_entries, removeNull=True, headerTransform=pascalToSpace),
        outputs_prefix="SentinelOne.Exclusion",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=new_item,
    )


def get_sites_command(client: Client, args: dict) -> CommandResults:
    """
    List all sites with filtering options
    """
    context_entries = []

    query_params = assign_params(
        updatedAt=args.get("updated_at"),
        query=args.get("query"),
        siteType=args.get("site_type"),
        features=args.get("features"),
        state=args.get("state"),
        suite=args.get("suite"),
        # HTTP 500 - server internal error when passing admin_only.
        adminOnly=argToBoolean(args.get("admin_only")) if args.get("admin_only") else None,
        accountId=args.get("account_id"),
        name=args.get("site_name"),
        createdAt=args.get("created_at"),
        limit=int(args.get("limit", 50)),
        siteIds=argToList(args.get("site_ids")),
    )

    # Make request and get raw response
    raw_response = client.get_sites_request(query_params)
    sites, all_sites = raw_response.get("sites"), raw_response.get("allSites")

    # Parse response into context & content entries
    for site in sites:
        context_entries.append(
            {
                "ID": site.get("id"),
                "Creator": site.get("creator"),
                "Name": site.get("name"),
                "Type": site.get("siteType"),
                "AccountName": site.get("accountName"),
                "State": site.get("state"),
                "HealthStatus": site.get("healthStatus"),
                "Suite": site.get("suite"),
                "CreatedAt": site.get("createdAt"),
                "Expiration": site.get("expiration"),
                "UnlimitedLicenses": site.get("unlimitedLicenses"),
                "TotalLicenses": all_sites.get("totalLicenses"),
                "ActiveLicenses": all_sites.get("activeLicenses"),
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Getting List of Sites",
            context_entries,
            removeNull=True,
            metadata="Provides summary information and details for all sites that matched your search criteria.",
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.Site",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=raw_response,
    )


def get_site_command(client: Client, args: dict) -> CommandResults:
    """
    Get a specific site by ID
    """
    # Init main vars
    context_entries = []

    # Get arguments
    site_id = args.get("site_id")

    # Make request and get raw response
    site = client.get_site_request(site_id)

    # Parse response into context & content entries
    if site:
        context_entries.append(
            {
                "ID": site.get("id"),
                "Creator": site.get("creator"),
                "Name": site.get("name"),
                "Type": site.get("siteType"),
                "AccountName": site.get("accountName"),
                "State": site.get("state"),
                "HealthStatus": site.get("healthStatus"),
                "Suite": site.get("suite"),
                "CreatedAt": site.get("createdAt"),
                "Expiration": site.get("expiration"),
                "UnlimitedLicenses": site.get("unlimitedLicenses"),
                "TotalLicenses": site.get("totalLicenses"),
                "ActiveLicenses": site.get("activeLicenses"),
                "AccountID": site.get("accountId"),
                "IsDefault": site.get("isDefault"),
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown(
            f"Sentinel One - Summary About Site: {site_id}",
            context_entries,
            removeNull=True,
            metadata="Provides summary information and details for specific site ID",
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.Site",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=site,
    )


def reactivate_site_command(client: Client, args: dict) -> CommandResults:
    """
    Reactivate specific site by ID
    """
    # Init main vars
    context = {}

    # Get arguments
    site_id = args.get("site_id")
    unlimited = args.get("unlimited")
    expiration = args.get("expiration")

    if unlimited is not None:
        unlimited = argToBoolean(unlimited)

    # if unlimited and expiration are not passed then error out
    if unlimited is None and expiration is None:
        raise DemistoException("You must provide unlimited argument or expiration argument as required.")

    # if unlimited is not passed but expiration is then set unlimited to False
    if unlimited is None:
        unlimited = False

    # if unlimited is False and no expiration then error out.
    if unlimited is False and expiration is None:
        raise DemistoException("You must provide expiration when unlimited is false")

    # Make request and get raw response
    site = client.reactivate_site_request(site_id, expiration, unlimited)

    # Parse response into context & content entries
    if site:
        context = {
            "ID": site.get("id"),
            "Reactivated": site.get("success"),
        }

    return CommandResults(
        readable_output=tableToMarkdown(f"Sentinel One - Reactivated Site: {site_id}", context, removeNull=True),
        outputs_prefix="SentinelOne.Site",
        outputs_key_field="ID",
        outputs=context,
        raw_response=site,
    )


def get_threat_summary_command(client: Client, args: dict) -> CommandResults:
    """
    Get dashboard threat summary
    """
    # Init main vars
    context_entries = {}

    site_ids = argToList(args.get("site_ids"))
    group_ids = argToList(args.get("group_ids"))

    # Make request and get raw response
    threat_summary = client.get_threat_summary_request(site_ids, group_ids)

    # Parse response into context & content entries
    if threat_summary:
        context_entries = {
            "InProgress": threat_summary.get("inProgress"),
            "MaliciousNotResolved": threat_summary.get("maliciousNotResolved"),
            "NotMitigated": threat_summary.get("notMitigated"),
            "NotMitigatedNotResolved": threat_summary.get("notMitigatedNotResolved"),
            "NotResolved": threat_summary.get("notResolved"),
            "Resolved": threat_summary.get("resolved"),
            "SuspiciousNotMitigatedNotResolved": threat_summary.get("suspiciousNotMitigatedNotResolved"),
            "SuspiciousNotResolved": threat_summary.get("suspiciousNotResolved"),
            "Total": threat_summary.get("total"),
        }

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Dashboard Threat Summary",
            context_entries,
            removeNull=True,
            headerTransform=pascalToSpace,
        ),
        outputs_prefix="SentinelOne.Threat",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=threat_summary,
    )


def get_threat_analysis_command(client: Client, args: dict) -> CommandResults:
    """
    Get threat analysis
    """
    context_entries = {}

    threat_id = args.get("threat_id")

    # Make request and get raw response
    threat_analysis_response = client.get_threat_analysis_request(threat_id)

    # Parse response into context & content entries
    if threat_analysis_response:
        agent_detection_info = threat_analysis_response.get("agentDetectionInfo", {})
        agent_realtime_info = threat_analysis_response.get("agentRealtimeInfo", {})
        threat_info = threat_analysis_response.get("threatInfo", {})

        # Build multi-section markdown (each dict → single row table)
        readable_output = ""
        if agent_detection_info:
            readable_output += tableToMarkdown(
                "SentinelOne - Agent Detection Info",
                [agent_detection_info],
                removeNull=True,
            )

        if agent_realtime_info:
            readable_output += tableToMarkdown(
                "SentinelOne - Agent Realtime Info",
                [agent_realtime_info],
                removeNull=True,
            )

        if threat_info:
            readable_output += tableToMarkdown("SentinelOne - Threat Info", [threat_info], removeNull=True)

        context_entries = {
            "AgentDetectionInfo": agent_detection_info,
            "AgentRealtimeInfo": agent_realtime_info,
            "ThreatInfo": threat_info,
        }

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SentinelOne.Threat",
        outputs_key_field="ThreatInfo.threatId",
        outputs=context_entries,
        raw_response=threat_analysis_response,
    )


def export_full_threat_timeline(client: Client, args: dict) -> list[CommandResults | dict]:
    """Retrieve the full timeline information for the threat

    Args:
        client (Client): SentinelOne API client.
        args (Dict[str, Any]): Command arguments from XSOAR.

    Returns:
        list[CommandResults | list]: The Command Results including the file with the retrieved timeline entries
    """

    threat_id: str = args.get("threat_id", "")
    max_entries: int = arg_to_number(args.get("limit")) or 5000
    timeline = client.threat_export_raw_threat_timeline(threat_id, max_entries)
    file_result = fileResult(
        filename=f"{threat_id}_timeline.json",
        data=json.dumps(timeline),
        file_type=EntryType.ENTRY_INFO_FILE,
    )
    context_entry = {"ThreatId": threat_id, "Filename": f"{threat_id}_timeline.json"}
    return [
        CommandResults(
            readable_output=tableToMarkdown("Sentinel One - Threat Timeline", context_entry, removeNull=False),
            outputs_prefix="SentinelOne.Export.Timeline",
            outputs_key_field="ThreatId",
            outputs=context_entry,
            raw_response=timeline,
        ),
        file_result,
    ]


def export_threat_events(client: Client, args: dict[str, Any]) -> list[CommandResults | dict]:
    """Retrieves the events related to the Threat and returns them as a file

    Args:
        client (Client): SentinelOne API client.
        args (Dict[str, Any]): Command arguments from XSOAR.

    Returns:
        list[CommandResults | list]: The Command Results including the file with the retrieved events
    """

    threat_id: str = args.get("threat_id", "")
    threat_events = client.threat_export_events(threat_id)
    file_result = fileResult(
        filename=f"threats_{threat_id}.json",
        data=json.dumps(threat_events),
        file_type=EntryType.ENTRY_INFO_FILE,
    )
    context_entry = {"ThreatId": threat_id, "Filename": f"threats_{threat_id}.json"}
    return [
        CommandResults(
            readable_output=tableToMarkdown("Sentinel One - Threat Events", context_entry, removeNull=False),
            outputs_prefix="SentinelOne.Export.Events",
            outputs_key_field="ThreatId",
            outputs=context_entry,
            raw_response=threat_events,
        ),
        file_result,
    ]


# Agents Commands


def list_agents_command(client: Client, args: dict) -> CommandResults:
    """
    List all agents matching the input filter
    """
    # Get arguments
    query_params = {}
    if args.get("params"):
        param_list = argToList(args.get("params", ""))
        for field_value in param_list:
            f = field_value.split("=")[0]
            v = field_value.split("=")[1]
            query_params.update({f: v})
    query_params.update(
        assign_params(
            active_threats=args.get("min_active_threats"),
            computerName__like=args.get("computer_name"),
            scan_status=args.get("scan_status"),
            osTypes=args.get("os_type"),
            created_at=args.get("created_at"),
            limit=int(args.get("limit", 10)),
        )
    )

    # Make request and get raw response
    agents = client.list_agents_request(query_params)
    column_to_display = argToList(args.get("columns"))

    # Parse response into context & content entries
    context_entries = list(get_agents_outputs(agents, column_to_display)) if agents else None

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - List of Agents",
            context_entries,
            headerTransform=pascalToSpace,
            removeNull=True,
            metadata="Provides summary information and details for all the agents that matched your search criteria",
        ),
        outputs_prefix="SentinelOne.Agents",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=agents,
    )


def get_agent_command(client: Client, args: dict) -> CommandResults:
    """
    Get single agent via ID
    """
    # Get arguments
    agent_ids = argToList(args.get("agent_id"))

    # Make request and get raw response
    agents = client.get_agent_request(agent_ids)

    # Parse response into context & content entries
    context_entries = list(get_agents_outputs(agents)) if agents else None

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Get Agent Details",
            context_entries,
            headerTransform=pascalToSpace,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Agent",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=agents,
    )


def get_agent_mac_command(client: Client, args: dict) -> CommandResults:
    """
    Get single agent mac details via ID
    """
    # Set req list
    mac_list = []

    # Get arguments
    agent_ids = argToList(args.get("agent_id"))

    # Make request and get raw response
    agents = client.get_agent_request(agent_ids)

    if agents:
        for agent in agents:
            hostname = agent.get("computerName")
            for interface in agent.get("networkInterfaces"):
                int_dict = {}
                int_dict["hostname"] = hostname
                int_dict["int_name"] = interface.get("name")
                int_dict["agent_id"] = agent.get("id")
                int_dict["ip"] = interface.get("inet")
                int_dict["mac"] = interface.get("physical")

                mac_list.append(int_dict)

    return CommandResults(
        outputs_prefix="SentinelOne.MAC",
        outputs=mac_list,
        readable_output=tableToMarkdown("SentinelOne MAC Address Results", mac_list),
        raw_response=agents,
    )


def connect_agent_to_network(client: Client, args: dict) -> Union[CommandResults, str]:
    """
    Sends a "connect to network" command to all agents matching the input filter.
    """
    agent_ids = argToList(args.get("agent_id"))

    # Make request and get raw response
    raw_response = client.connect_to_network_request(agent_ids)
    agents_affected = raw_response.get("affected", 0)

    # Parse response into context & content entries
    agents = client.list_agents_request({"ids": ",".join(agent_ids)})
    contents = [{"NetworkStatus": agent.get("networkStatus"), "ID": agent.get("id")} for agent in agents]
    contents.append({"AgentsAffected": agents_affected})

    return CommandResults(
        readable_output=f"{agents_affected} agent(s) successfully connected to the network.",
        outputs_prefix="SentinelOne.Agent",
        outputs_key_field="ID",
        outputs=contents,
        raw_response=raw_response,
    )


def disconnect_agent_from_network(client: Client, args: dict) -> Union[CommandResults, str]:
    """
    Sends a "disconnect from network" command to all agents matching the input filter.
    """
    agent_ids = argToList(args.get("agent_id"))

    # Make request and get raw response
    raw_response = client.disconnect_from_network_request(agent_ids)
    agents_affected = raw_response.get("affected", 0)

    agents = client.list_agents_request({"ids": ",".join(agent_ids)})
    contents = [{"NetworkStatus": agent.get("networkStatus"), "ID": agent.get("id")} for agent in agents]

    return CommandResults(
        readable_output=f"{agents_affected} agent(s) successfully disconnected from the network.",
        outputs_prefix="SentinelOne.Agent",
        outputs_key_field="ID",
        outputs=contents,
        raw_response=raw_response,
    )


def broadcast_message(client: Client, args: dict) -> CommandResults:
    """
    Broadcasts a message to all agents matching the input filter.
    """
    context = {}
    message = args.get("message")
    filters = assign_params(
        isActive=argToBoolean(args.get("active_agent", "false")),
        groupIds=argToList(args.get("group_id")),
        ids=argToList(args.get("agent_id")),
        domains=argToList(args.get("domain")),
    )

    response = client.broadcast_message_request(message, filters)

    agents_affected = response.get("affected", 0)
    context = {"Affected": agents_affected}
    if agents_affected > 0:
        meta = "The message was successfully delivered to the agent(s)"
    else:
        meta = "No messages were sent. Verify that the inputs are correct."
    return CommandResults(
        readable_output=tableToMarkdown("Sentinel One - Broadcast Message", context, metadata=meta, removeNull=True),
        outputs_prefix="SentinelOne.BroadcastMessage",
        outputs_key_field="Affected",
        outputs=context,
        raw_response=response,
    )


def shutdown_agents(client: Client, args: dict) -> str:
    """
    Sends a shutdown command to all agents matching the input filter
    """
    query = args.get("query", "")

    agent_id = argToList(args.get("agent_id"))
    group_id = argToList(args.get("group_id"))
    if not (agent_id or group_id):
        raise DemistoException("Expecting at least one of the following arguments to filter by: agent_id, group_id.")

    response = client.shutdown_agents_request(query, agent_id, group_id)
    affected_agents = response.get("affected", 0)
    if affected_agents > 0:
        return f"Shutting down {affected_agents} agent(s)."

    return "No agents were shutdown."


def uninstall_agent(client: Client, args: dict) -> CommandResults:
    """
    Sends an uninstall command to all agents matching the input filter.
    """
    context = {}
    query = args.get("query", "")

    agent_id = argToList(args.get("agent_id"))
    group_id = argToList(args.get("group_id"))
    if not (agent_id or group_id):
        raise DemistoException("Expecting at least one of the following arguments to filter by: agent_id, group_id.")

    response = client.uninstall_agent_request(query, agent_id, group_id)
    affected_agents = response.get("affected", 0)
    context = {"Affected": affected_agents}
    meta = f"Uninstall was sent to {affected_agents} agent(s)." if affected_agents > 0 else "No agents were affected."

    return CommandResults(
        readable_output=tableToMarkdown("Sentinel One - Uninstall Agent", context, metadata=meta, removeNull=True),
        outputs_prefix="SentinelOne.uninstall",
        outputs_key_field="Affected",
        outputs=context,
        raw_response=response,
    )


# Event Commands


def create_query(client: Client, args: dict) -> CommandResults:
    query = args.get("query")
    from_date = args.get("from_date")
    to_date = args.get("to_date")

    query_id = client.create_query_request(query, from_date, to_date)

    context_entries = {
        "Query": query,
        "FromDate": from_date,
        "ToDate": to_date,
        "QueryID": query_id,
    }
    return CommandResults(
        readable_output=f"The query ID is {query_id}",
        outputs_prefix="SentinelOne.Query",
        outputs_key_field="QueryID",
        outputs=context_entries,
        raw_response=query_id,
    )


def get_dv_query_status(client: Client, args: dict) -> CommandResults:
    query_id = args.get("query_id")
    status = client.create_status_request(query_id)

    status["QueryID"] = query_id

    return CommandResults(
        readable_output=tableToMarkdown("SentinelOne Query Status", [status]),
        outputs_prefix="SentinelOne.Query.Status",
        outputs_key_field="QueryID",
        outputs=status,
        raw_response=status,
    )


def get_events(client: Client, args: dict) -> Union[CommandResults, str]:
    """
    Get all Deep Visibility events from query
    """
    contents = []
    event_standards = []
    query_id = args.get("query_id")
    limit = int(args.get("limit", 50))
    cursor = args.get("cursor", None)
    column_to_display = argToList(args.get("columns"))

    events, pagination = client.get_events_request(query_id, limit, cursor)
    context = {}
    if pagination and pagination.get("nextCursor") is not None:
        demisto.results("Use the below cursor value to get the next page events \n {}".format(pagination["nextCursor"]))
        context.update({"SentinelOne.Cursor.Event": pagination["nextCursor"]})
    for event in events:
        contents.append(
            {
                "EventType": event.get("eventType"),
                "Endpoint": event.get("agentName"),
                "SiteName": event.get("siteName"),
                "User": event.get("user"),
                "Time": event.get("processStartTime"),
                "AgentOS": event.get("agentOs"),
                "ProcessID": event.get("pid"),
                "ProcessUID": event.get("srcProcUid") if IS_VERSION_2_1 else event.get("processUniqueKey"),
                "ProcessName": event.get("processName"),
                "FilePath": event.get("fileFullName"),
                "IPAddress": event.get("agentIp"),
                "MD5": event.get("md5"),
                "SHA256": event.get("sha256"),
                "SourceIP": event.get("srcIp"),
                "SourcePort": event.get("srcPort"),
                "DestinationIP": event.get("dstIp"),
                "DestinationPort": event.get("dstPort"),
                "SourceProcessUser": event.get("srcProcUser"),
                "SourceProcessCommandLine": event.get("srcProcCmdLine"),
                "DNSRequest": event.get("dnsRequest"),
                "FileFullName": event.get("fileFullName"),
                "EventTime": event.get("eventTime"),
                "EventID": event.get("id"),
            }
        )

        for c in set(column_to_display).intersection(event.keys()):
            contents[-1][c] = event[c]

        event_standards.append(
            {
                "Type": event.get("eventType"),
                "Name": event.get("processName"),
                "ID": event.get("pid"),
            }
        )

    # using the CommandResults.to_context in order to get the correct outputs key
    context.update(
        CommandResults(
            outputs_prefix="SentinelOne.Event",
            outputs_key_field=["ProcessID", "EventID"],
            outputs=contents,
        )
        .to_context()
        .get("EntryContext", {})
    )

    context.update({"Event(val.ID && val.ID === obj.ID)": event_standards})

    return CommandResults(
        readable_output=tableToMarkdown("SentinelOne Events", contents, removeNull=True),
        outputs=context,
        raw_response=events,
    )


def get_processes(client: Client, args: dict) -> CommandResults:
    """
    Get Deep Visibility events from query by event type - process
    """
    contents = []

    query_id = args.get("query_id")
    limit = int(args.get("limit", 50))

    processes = client.get_processes_request(query_id, limit)
    for process in processes:
        contents.append(
            {
                "EventType": process.get("eventType"),
                "Endpoint": process.get("agentName"),
                "SiteName": process.get("siteName"),
                "User": process.get("user"),
                "Time": process.get("processStartTime"),
                "ParentProcessID": process.get("parentPid"),
                "ParentProcessUID": process.get("parentProcessUniqueKey"),
                "ParentProcessName": process.get("parentProcessName"),
                "ProcessID": process.get("pid"),
                "ProcessUID": process.get("srcProcUid") if IS_VERSION_2_1 else process.get("processUniqueKey"),
                "ProcessName": process.get("processName"),
                "ProcessDisplayName": process.get("processDisplayName"),
                "SHA1": process.get("processImageSha1Hash"),
                "CMD": process.get('"processCmd'),
                "SubsystemType": process.get("processSubSystem"),
                "IntegrityLevel": process.get("processIntegrityLevel"),
                "ParentProcessStartTime": process.get("parentProcessStartTime"),
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown("SentinelOne Processes", contents, removeNull=True),
        outputs_prefix="SentinelOne.Event",
        outputs_key_field="ProcessID",
        outputs=contents,
        raw_response=processes,
    )


# Blocklist commands


def add_hash_to_blocklist(client: Client, args: dict) -> CommandResults:
    """
    Add a hash (SHA1 and/or SHA256) to the blocklist (SentinelOne Term: Blacklist)
    """
    sha1 = args.get("sha1")
    sha256 = args.get("sha256Value")

    if not sha1 and not sha256:
        raise DemistoException("You must specify at least one valid SHA1 or SHA256 hash")

    # Build hash string for readable_output
    if sha1 and sha256:
        hash_str = f"sha1={sha1}, sha256={sha256}"
    elif sha1:
        hash_str = f"sha1={sha1}"
    elif sha256:
        hash_str = f"sha256={sha256}"
    else:
        hash_str = "no hash provided"

    # Combine block_site_ids from integration params with site_ids from command args
    block_site_ids = client.block_site_ids or []
    site_ids_arg = argToList(args.get("site_ids")) if args.get("site_ids") else []
    combined_site_ids = list(set(block_site_ids + site_ids_arg))
    site_ids_str = ",".join(combined_site_ids) if combined_site_ids else None

    group_ids = args.get("group_ids")
    account_ids = args.get("account_ids")

    try:
        # Scoped request if any scope provided
        if site_ids_str or group_ids or account_ids:
            scope_map = {
                "site_ids": ("site", site_ids_str),
                "group_ids": ("group", group_ids),
                "account_ids": ("account", account_ids),
            }
            scope_parts = [f"{label}: {value}" for key, (label, value) in scope_map.items() if value]
            scope_str = ", ".join(scope_parts) if scope_parts else "unknown"
            demisto.debug(f"Adding {hash_str} to blocklist with scopes: {scope_str}")

            result = client.add_hash_to_blocklists_request(
                value=sha1,
                sha256Value=sha256,
                description=args.get("description"),
                os_type=args.get("os_type"),
                site_ids=site_ids_str,
                group_ids=group_ids,
                account_ids=account_ids,
                source=args.get("source"),
            )

            status = {
                "hash": sha1 or sha256,
                "status": f"Added to {scope_str} blocklist",
            }
            if sha1:
                status["sha1"] = sha1
            if sha256:
                status["sha256"] = sha256

            # Add scope info dynamically
            if site_ids_str:
                status["site_ids"] = site_ids_str
            if group_ids:
                status["group_ids"] = group_ids
            if account_ids:
                status["account_ids"] = account_ids

        else:
            # Global blocklist
            demisto.debug(f"Adding {hash_str} to global blocklist")
            result = client.add_hash_to_blocklist_request(
                value=sha1,
                sha256Value=sha256,
                description=args.get("description"),
                os_type=args.get("os_type"),
                source=args.get("source"),
            )

            status = {"hash": sha1 or sha256, "status": "Added to global blocklist"}
            if sha1:
                status["sha1"] = sha1
            if sha256:
                status["sha256"] = sha256

    except DemistoException as e:
        # When adding a hash to the blocklist that is already on the blocklist,
        # SentinelOne returns an error code, resuliting in the request raising an exception
        #
        # This section examines the error code returned. If the error is due to the hash
        # already being on the list, it is ignored and the returned status is updated
        js = e.res.json()
        errors = js.get("errors")
        if errors and len(errors) == 1:
            error = errors[0]
            code = error.get("code")
            title = error.get("title")
            detail = error.get("detail", "")

            if code == 4000030 and title == "Already Exists Error":
                status = {"hash": sha1 or sha256, "status": "Already on blocklist"}
                if sha1:
                    status["sha1"] = sha1
                if sha256:
                    status["sha256"] = sha256
                result = js
            elif code == 4000010 and title == "Validation Error":
                status = {
                    "hash": sha1 or sha256,
                    "status": f"Error: Invalid siteId - {detail}",
                }
                if sha1:
                    status["sha1"] = sha1
                if sha256:
                    status["sha256"] = sha256
                result = js
            else:
                raise e
        else:
            raise e

    readable_output = f"{hash_str}: {status['status']}."

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SentinelOne.AddHashToBlocklist",
        outputs_key_field="Value",
        # `status` instead of `result` because we modify status based on the error/exception comments above
        outputs=status,
        raw_response=result,
    )


def get_hash_ids_from_blocklist(
    client: Client,
    hash_value: str,
    os_type: str = None,
    site_ids: str = None,
    group_ids: str = None,
    account_ids: str = None,
) -> list[str | None]:
    """
    Return the IDs of the hash from the blocklist. Helper function for remove_hash_from_blocklist

    A hash (SHA1 or SHA256) can occur more than once if it is blocked on more than one platform (Windows, MacOS, Linux)
    """
    ret: list = []

    # Combine block_site_ids from integration params with site_ids from function argument
    block_site_ids = client.block_site_ids or []
    site_ids_arg = argToList(site_ids) if site_ids else []
    combined_site_ids = list(set(block_site_ids + site_ids_arg))
    site_ids_str = ",".join(combined_site_ids) if combined_site_ids else None

    if site_ids_str or group_ids or account_ids:
        PAGE_SIZE = 20
        site_ids = site_ids_str
        group_ids = group_ids
        account_ids = account_ids
        block_list = client.get_blocklist_request(
            tenant=False,
            skip=0,
            limit=PAGE_SIZE,
            os_type=os_type,
            site_ids=site_ids,
            group_ids=group_ids,
            account_ids=account_ids,
            # Sort by updatedAt to ensure the most recent entries are returned first
            # This is important because the blocklist can have multiple entries for the same hash
            sort_by="updatedAt",
            sort_order="asc",
            value_contains=hash_value,
        )
    else:
        PAGE_SIZE = 4
        block_list = client.get_blocklist_request(
            tenant=True,
            skip=0,
            limit=PAGE_SIZE,
            os_type=os_type,
            sort_by="updatedAt",
            sort_order="asc",
            value_contains=hash_value,
        )

        # Validation check first
        if len(block_list) > 3:
            raise DemistoException("Received more than 3 results when querying by hash. This condition should not occur")

    for block_entry in block_list:
        # Second validation. E.g. if user passed in a hash value shorter than SHA1/SHA256 length
        candidates = [
            block_entry.get("value"),
            block_entry.get("sha256Value"),
        ]
        for candidate in candidates:
            if candidate and candidate.lower() == hash_value.lower():
                ret.append(block_entry.get("id"))

    return ret


def remove_hash_from_blocklist(client: Client, args: dict) -> CommandResults:
    """
    Remove a hash from the blocklist (SentinelOne Term: Blacklist)
    """
    sha1 = args.get("sha1")
    sha256 = args.get("sha256Value")
    os_type = args.get("os_type", None)

    site_ids = args.get("site_ids")
    group_ids = args.get("group_ids")
    account_ids = args.get("account_ids")

    hash_ids = []
    # Separate lists: one for context (raw hashes), one for War Room readability
    hash_values = []
    readable_labels = []

    try:
        if sha1:
            hash_values.append(sha1)
            ids = get_hash_ids_from_blocklist(client, sha1, os_type, site_ids, group_ids, account_ids)
            hash_ids.extend(ids)
            readable_labels.append(f"sha1={sha1}")

        if sha256:
            hash_values.append(sha256)
            ids = get_hash_ids_from_blocklist(client, sha256, os_type, site_ids, group_ids, account_ids)
            hash_ids.extend(ids)
            readable_labels.append(f"sha256={sha256}")

        if not hash_ids:
            status = {"hash": ", ".join(hash_values), "status": "Not on blocklist"}
            result = None
        else:
            result = []
            numRemoved = 0
            for hash_id in set(hash_ids):
                numRemoved += 1
                result.append(client.remove_hash_from_blocklist_request(hash_id=hash_id))

            status = {
                "hash": ", ".join(hash_values),
                "status": f"Removed {numRemoved} entries from blocklist",
            }

    except DemistoException as e:
        # Handle validation error for invalid siteId (4000010 error code)
        js = e.res.json()
        errors = js.get("errors")
        if (
            errors
            and len(errors) == 1
            and (error := errors[0]).get("code") == 4000010
            and error.get("title") == "Validation Error"
        ):
            status = {
                "hash": ", ".join(hash_values),
                "status": f"Error: Invalid siteId - {error.get('detail')}",
            }
            result = js
        else:
            # Reraise the exception if it's not the expected validation error
            raise e

    return CommandResults(
        readable_output=f"{', '.join(readable_labels)}: {status['status']}.",
        outputs_prefix="SentinelOne.RemoveHashFromBlocklist",
        outputs_key_field="Value",
        outputs=status,
        raw_response=result,
    )


def get_blocklist(client: Client, args: dict) -> CommandResults:
    """
    Retrieve the blocklist (SentinelOne Term: Blacklist)
    """
    tenant_str = args.get("global", "false")
    tenant = tenant_str.lower() == "true"

    sort_by = "updatedAt"
    sort_order = "desc"

    offset = arg_to_number(int(args.get("offset", "0")))
    limit = arg_to_number(int(args.get("limit", "100")))
    group_ids = args.get("group_ids", None)
    site_ids = args.get("site_ids", None)
    account_ids = args.get("account_ids", None)
    # Accept legacy 'hash' argument, fallback to sha1 or sha256
    legacy_hash = args.get("hash")
    sha1 = args.get("sha1")
    sha256 = args.get("sha256Value")
    value_contains = legacy_hash or sha1 or sha256

    contents = []

    block_list = client.get_blocklist_request(
        tenant=tenant,
        group_ids=group_ids,
        site_ids=site_ids,
        account_ids=account_ids,
        skip=offset,
        limit=limit,
        sort_by=sort_by,
        sort_order=sort_order,
        value_contains=value_contains,
    )

    def get_hash_from_block_entry(block: dict) -> str | None:
        return block.get("value") or block.get("sha256Value")

    for block in block_list:
        contents.append(
            {
                "CreatedAt": block.get("createdAt"),
                "Description": block.get("description"),
                "ID": block.get("id"),
                "OSType": block.get("osType"),
                "ScopeName": block.get("scopeName"),
                "ScopePath": block.get("scopePath"),
                "Source": block.get("source"),
                "Type": block.get("type"),
                "UpdatedAt": block.get("updatedAt"),
                "UserId": block.get("userId"),
                "Value": get_hash_from_block_entry(block),
            }
        )

    return CommandResults(
        readable_output=tableToMarkdown("SentinelOne Blocklist", contents, removeNull=True),
        outputs_prefix="SentinelOne.Blocklist",
        outputs_key_field="Value",
        outputs=contents,
        raw_response=block_list,
    )


# File Fetch Commands


def fetch_file(client: Client, args: dict) -> str:
    """
    Initiate a file fetch request on an agent
    """
    agent_id = args.get("agent_id")
    file_path = args.get("file_path")
    password = args.get("password")

    client.fetch_file_request(agent_id, file_path, password)
    return f"Intiated fetch-file action for {file_path} on Agent {agent_id}"


def extract_sentinelone_zip_file(zip_file_data: bytes, password: str) -> tuple[str, bytes]:
    """
    Helper funciton for `download_fetched_file`
    """
    file_archive = io.BytesIO(zip_file_data)
    zip_file = zipfile.ZipFile(file_archive)

    # Each .zip file returned by SentinelOne has a manifest.json file. Then it
    # Re-creates the folder paths inside the zip, and stores the collected file
    # (e.g. C/path/to/file.txt inside the zip)
    #
    # We assume only one file was collected, since that's how our integration commands are
    # implemented

    file_names = [info.filename for info in zip_file.infolist() if not info.is_dir() and info.filename != "manifest.json"]
    if len(file_names) < 1:
        raise DemistoException("No file found in upload from agent. Perhaps the path submitted is wrong?")

    file_name = file_names[0]
    file_data = zip_file.read(file_name, password.encode("utf-8"))
    return file_name, file_data


def download_fetched_file(client: Client, args: dict) -> list[CommandResults]:
    """
    Download a file that has been requested by `fetch-file`
    """
    agent_id = args.get("agent_id")
    activity_id = args.get("activity_id")
    password = args.get("password")
    assert isinstance(password, str)

    zip_file_data = client.download_fetched_file_request(agent_id, activity_id)
    path, file_data = extract_sentinelone_zip_file(zip_file_data, password)
    return [
        CommandResults(
            readable_output=f"Successfully downloaded file `{path}`",
            outputs_prefix="SentinelOne.Download",
            outputs_key_field="Path",
            outputs={"Path": path},
        ),
        fileResult(f"{path.replace('/', '_')}", file_data),
    ]


def get_accounts(client: Client, args: dict) -> CommandResults:
    """
    Get accounts info (ID, etc).
    """
    account_id = args.get("account_id", None)

    context_entries = []
    # Make request and get raw response
    accounts = client.get_accounts_request(account_id)

    if accounts:
        for account in accounts:
            context_entries.append(
                {
                    "AccountType": account.get("accountType"),
                    "ActiveAgents": account.get("activeAgents"),
                    "NumberOfSites": account.get("numberOfSites"),
                    "State": account.get("state"),
                    "CreatedAt": account.get("createdAt"),
                    "Expiration": account.get("expiration"),
                    "ID": account.get("id"),
                    "Name": account.get("name"),
                }
            )

    return CommandResults(
        readable_output=tableToMarkdown(
            "Sentinel One - Get Accounts Details",
            context_entries,
            headerTransform=pascalToSpace,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.Accounts",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=accounts,
    )


def run_remote_script_command(client: Client, args: dict) -> CommandResults:
    """
    Run a remote script that was uploaded to the SentinelOne Script Library
    """

    headers = ["pendingExecutionId", "pending", "affected", "parentTaskId"]
    # Get arguments
    account_ids = argToList(args.get("account_ids"))
    script_id = args.get("script_id", "")
    output_destination = args.get("output_destination", "")
    task_description = args.get("task_description", "")
    output_directory = args.get("output_directory", "")
    agent_ids = argToList(args.get("agent_ids"))
    singularity_xdr_keyword = args.get("singularity_xdr_Keyword", "")
    singularity_xdr_url = args.get("singularity_xdr_Url", "")
    api_key = args.get("api_key", "")
    input_params = args.get("input_params", "")
    password = args.get("password", "")
    script_runtime_timeout_seconds = int(args.get("script_runtime_timeout_seconds", 3600))
    requires_approval = argToBoolean(args.get("requires_approval", False))

    run_remote_script = client.run_remote_script_request(
        account_ids,
        script_id,
        output_destination,
        task_description,
        output_directory,
        agent_ids,
        singularity_xdr_keyword,
        singularity_xdr_url,
        api_key,
        input_params,
        password,
        script_runtime_timeout_seconds,
        requires_approval,
    )

    return CommandResults(
        readable_output=tableToMarkdown(
            "SentinelOne - Run Remote Script",
            run_remote_script,
            headers=headers,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.RunRemoteScript",
        outputs=run_remote_script,
        raw_response=run_remote_script,
    )


def get_remote_script_status(client: Client, args: dict) -> CommandResults:
    """
    Get the status of a remote script's tasks.
    """
    headers = [
        "id",
        "createdAt",
        "description",
        "statusDescription",
        "parentTaskId",
        "accountId",
        "accountName",
        "agentId",
        "agentIsActive",
        "agentOsType",
        "initiatedBy",
        "initiatedById",
    ]
    remote_script_statuses = client.get_remote_script_status_request(**args)

    return CommandResults(
        readable_output=tableToMarkdown(
            "SentinelOne - Get Remote Scripts Tasks Status",
            remote_script_statuses,
            headers=headers,
            removeNull=True,
        ),
        outputs_prefix="SentinelOne.GetRemoteScript",
        outputs=remote_script_statuses,
        raw_response=remote_script_statuses,
    )


def get_remote_script_results(client: Client, args: dict) -> list[CommandResults]:
    """
    Get the remote script results
    """
    context_entries = []
    headers = ["taskId", "fileName"]
    # Get arguments
    computer_names = argToList(args.get("computer_names"))
    task_ids = argToList(args.get("task_ids"))
    results = client.get_remote_script_results_request(computer_names, task_ids)
    file_results = []
    for result in results:
        if result.get("downloadUrl", ""):
            response = requests.get(url=result.get("downloadUrl"))
            zip_file_data = response.content
            file_results.append(
                fileResult(
                    filename=result.get("fileName", ""),
                    data=zip_file_data,
                    file_type=EntryType.ENTRY_INFO_FILE,
                )
            )
            context_entries.append(
                {
                    "taskId": result.get("taskId"),
                    "fileName": result.get("fileName"),
                    "downloadUrl": result.get("downloadUrl"),
                }
            )
    return [
        CommandResults(
            readable_output=tableToMarkdown(
                "SentinelOne - Get Remote Scripts Results",
                results,
                headers=headers,
                removeNull=True,
            ),
            outputs_prefix="SentinelOne.RemoteScriptResults",
            outputs_key_field="taskId",
            outputs=context_entries,
            raw_response=results,
        ),
        *file_results,
    ]


def run_polling_command(client: Client, cmd: str, args: Dict[str, Any]):
    """
    This command is combination of the **Run Remote Script**, **Remote Script Status Check**,
    and **Remote Script Results** commands.
    The polling command continuously polls the data until the status of the executed remote script is marked as complete,
    and then it returns the results of that remote script.
    Args:
        cmd (str): The command name.
        client (Client): SentinelOne API client.
        args (Dict[str, Any]): Command arguments from XSOAR.

    Returns:
        CommandResults: outputs, readable outputs and raw response for XSOAR.
    """
    ScheduledCommand.raise_error_if_not_supported()
    interval = int(args.get("interval", 60))
    timeout = int(args.get("timeout", 600))
    if "parent_task_id" not in args:
        command_results = run_remote_script_command(client, args)
        output = command_results.raw_response
        if isinstance(output, dict):
            parent_task_id = output.get("parentTaskId")
            args["parent_task_id"] = parent_task_id
        scheduled_command = ScheduledCommand(
            command=cmd,
            next_run_in_seconds=interval,
            args=args,
            timeout_in_seconds=timeout,
        )
        command_results.scheduled_command = scheduled_command
        return command_results

    parent_task_id = args.get("parent_task_id")
    status_args = {"parent_task_id": parent_task_id}
    status_check_command_results = get_remote_script_status(client, status_args)
    status_outputs = status_check_command_results.raw_response
    script_completed = False
    task_ids = []
    if status_outputs and isinstance(status_outputs, list):
        for output in status_outputs:
            # Check if the script status is completed, and continue the loop
            if isinstance(output, dict) and output.get("status") == "completed":
                task_ids.append(output.get("id"))
                script_completed = True
            # Check if the script status is not completed, if not completed will break loop.
            # And mark the script_completed flag to False, so that the command rescheduled.
            if isinstance(output, dict) and output.get("status") != "completed":
                script_completed = False
                break
    if script_completed:
        results_args = {"task_ids": task_ids}
        final_command_results = get_remote_script_results(client, results_args)
        return final_command_results
    else:
        scheduled_command = ScheduledCommand(
            command=cmd,
            next_run_in_seconds=interval,
            args=args,
            timeout_in_seconds=timeout,
        )
        return CommandResults(scheduled_command=scheduled_command)


def remote_script_automate_results(client: Client, args: dict):
    return run_polling_command(client=client, cmd="sentinelone-remote-script-automate-results", args=args)


def get_columns_from_result(columns: list):
    return [column["name"] for column in columns if column.get("name")]


def get_power_query_output(cmd: str, interval: int, timeout: int, args: dict, query_response: dict):
    """
    This method checks if the status of the Power Query results is finished. If it is finished,
    it will return the results; otherwise, it will call the schedule command.
    """
    if query_response.get("status") == "FINISHED" and query_response.get("progress") == 100:
        headers = get_columns_from_result(query_response.get("columns", []))
        context_entries = [dict(zip(headers, row)) for row in query_response.get("data", [])]
        readable_text = f"SentinelOne - Get Power Query Results for ID {query_response.get('queryId', '')}"
        recommendations = query_response.get("recommendations", [])
        if recommendations and len(recommendations) >= 1:
            recommendation = recommendations[0]
            readable_text += f"\nRecommendation: {str(recommendation)}"
        return CommandResults(
            readable_output=tableToMarkdown(
                readable_text,
                context_entries,
                removeNull=True,
                metadata="\nSummary information and details about the power query",
                headerTransform=pascalToSpace,
            ),
            outputs_prefix="SentinelOne.PowerQuery",
            outputs=context_entries,
            raw_response=query_response,
        )
    else:
        scheduled_command = ScheduledCommand(
            command=cmd,
            next_run_in_seconds=interval,
            args=args,
            timeout_in_seconds=timeout,
        )
        return CommandResults(scheduled_command=scheduled_command)


def poll_power_query_results(client: Client, cmd: str, args: dict) -> CommandResults:
    """
    This command polls the Power Query results when the status is 'finished'. If the status is not 'finished',
    it will continue to schedule the command next time it will ping Power Query
    and return the results once the status is 'finished'.
    Otherwise, it will schedule the command according to the specified interval.
    Args:
        cmd (str): The command name.
        client (Client): SentinelOne API client.
        args (Dict[str, Any]): Command arguments from XSOAR.

    Returns:
        CommandResults: outputs, readable outputs and raw response for XSOAR.
    """
    ScheduledCommand.raise_error_if_not_supported()
    interval = int(args.get("interval", 10))
    timeout = int(args.get("timeout", 300))

    # Get arguments
    account_ids = argToList(args.get("account_ids"))
    site_ids = account_ids = argToList(args.get("site_ids"))
    limit = args.get("limit")
    query = args.get("query", "")
    from_date = args.get("from_date", "")
    to_date = args.get("to_date", "")
    if "query_id" not in args:
        power_query_response = client.get_power_query_request(account_ids, site_ids, query, from_date, to_date, limit)
        if isinstance(power_query_response, dict):
            args["query_id"] = power_query_response.get("queryId", "")
            return get_power_query_output(cmd, interval, timeout, args, power_query_response)
    query_id = args.get("query_id", "")
    ping_power_query_response = client.get_ping_power_query_request(query_id)
    return get_power_query_output(cmd, interval, timeout, args, ping_power_query_response)


def get_power_query_results(client: Client, args: dict):
    return poll_power_query_results(client=client, cmd="sentinelone-get-power-query-results", args=args)


def list_installed_singu_mark_apps_command(client: Client, args: dict) -> CommandResults:
    """
    List all installed applications matching the input filter
    """
    installed_applications = []
    # Get arguments
    query_params = assign_params(
        accountIds=argToList(args.get("account_ids")),
        applicationCatalogId=args.get("application_catalog_id"),
        creator__contains=args.get("creator_contains"),
        id=argToList(args.get("ids")),
        limit=1000,
        name__contains=args.get("name_contains"),
        siteIds=argToList(args.get("site_ids")),
    )

    # Make request and get raw response
    installed_applications_page, pagination = client.list_installed_applications_request(query_params)
    installed_applications.extend(installed_applications_page)

    while pagination and pagination.get("nextCursor"):
        demisto.debug("Got the next page for installed applications \n {}".format(pagination["nextCursor"]))
        query_params["cursor"] = pagination["nextCursor"]
        # The SentinelOne API does not accept other pagination parameters if the cursor is provided in the query.
        # Including additional pagination parameters alongside the cursor will result in a 400 error.
        # So removing the limit from the query params
        if query_params.get("limit"):
            del query_params["limit"]
        installed_applications_page, pagination = client.list_installed_applications_request(query_params)
        installed_applications.extend(installed_applications_page)

    all_scopes = []
    if installed_applications:
        for each_app in installed_applications:
            for scope in each_app.get("scopes", []):
                scope["applicationCatalogId"] = each_app["applicationCatalogId"]
                scope["applicationCatalogName"] = each_app["name"]
                all_scopes.append(scope)
        meta = "Provides summary information and details for all the installed applications that matched specified filter values"
    else:
        meta = "The search filters provided are returning no results. Please review and adjust them accordingly."

    context_entries = []
    for each_scope in all_scopes:
        entry = {
            "ID": each_scope.get("id"),
            "Account": each_scope.get("account"),
            "AccountId": each_scope.get("accountId"),
            "ApplicationCatalogId": each_scope.get("applicationCatalogId"),
            "ApplicationCatalogName": each_scope.get("applicationCatalogName"),
            "AlertMessage": each_scope.get("alertMessage"),
            "CreatedAt": each_scope.get("createdAt"),
            "Creator": each_scope.get("creator"),
            "CreatorId": each_scope.get("creatorId"),
            "DesiredStatus": each_scope.get("desiredStatus"),
            "HasAlert": each_scope.get("hasAlert"),
            "LastEntityCreatedAt": each_scope.get("lastEntityCreatedAt"),
            "Modifier": each_scope.get("modifier"),
            "ModifierId": each_scope.get("modifierId"),
            "ScopeId": each_scope.get("scopeId"),
            "ScopeLevel": each_scope.get("scopeLevel"),
            "Status": each_scope.get("status"),
            "UpdatedAt": each_scope.get("updatedAt"),
            "ApplicationInstanceName": each_scope.get("applicationInstanceName"),
        }
        context_entries.append(entry)

    return CommandResults(
        readable_output=tableToMarkdown(
            "SentinelOne - List of Installed Applications",
            context_entries,
            headerTransform=pascalToSpace,
            removeNull=True,
            metadata=meta,
        ),
        outputs_prefix="SentinelOne.InstalledApps",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=installed_applications,
    )


def get_service_users_command(client: Client, args: dict) -> CommandResults:
    """
    Get all service users matching the input filter
    """
    service_users = []
    # Get arguments
    query_params = assign_params(
        accountIds=argToList(args.get("account_ids")),
        roleIds=argToList(args.get("role_ids")),
        ids=args.get("ids"),
        limit=1000,
        siteIds=argToList(args.get("site_ids")),
    )
    # Make request and get raw response
    service_users_page, pagination = client.get_service_users_request(query_params)
    service_users.extend(service_users_page)
    while pagination and pagination.get("nextCursor"):
        demisto.debug("Got the next page for service users \n {}".format(pagination["nextCursor"]))
        query_params["cursor"] = pagination["nextCursor"]
        # The SentinelOne API does not accept other pagination parameters if the cursor is provided in the query.
        # Including additional pagination parameters alongside the cursor will result in a 400 error.
        # So removing the limit from the query params
        if query_params.get("limit"):
            del query_params["limit"]
        service_users_page, pagination = client.get_service_users_request(query_params)
        service_users.extend(service_users_page)

    context_entries = []
    if service_users:
        for each_service_user in service_users:
            entry = {
                "ID": each_service_user.get("id"),
                "ApiTokenCreatedAt": each_service_user.get("apiToken", {}).get("createdAt"),
                "ApiTokenExpiresAt": each_service_user.get("apiToken", {}).get("expiresAt"),
                "CreatedAt": each_service_user.get("createdAt"),
                "CreatedById": each_service_user.get("createdBy", {}).get("id"),
                "CreatedByName": each_service_user.get("createdBy", {}).get("name"),
                "Description": each_service_user.get("description"),
                "LastActivation": each_service_user.get("lastActivation"),
                "Name": each_service_user.get("name"),
                "Scope": each_service_user.get("scope"),
                "UpdatedAt": each_service_user.get("updatedAt"),
                "UpdatedById": each_service_user.get("updatedBy", {}).get("id"),
                "UpdatedByName": each_service_user.get("updatedBy", {}).get("name"),
            }
            if each_service_user.get("scopeRoles") and len(each_service_user.get("scopeRoles")) > 0:
                scope_role_items = each_service_user["scopeRoles"][0]
                if scope_role_items:
                    entry["ScopeRolesRoleId"] = scope_role_items.get("roleId")
                    entry["ScopeRolesRoleName"] = scope_role_items.get("roleName")
                    entry["ScopeRolesAccountName"] = scope_role_items.get("accountName")
                    entry["ScopeRolesId"] = scope_role_items.get("id")
            context_entries.append(entry)
        meta = "Provides summary information and details for all the service users that matched specified filter values"
    else:
        meta = "The search filters provided are returning no results. Please review and adjust them accordingly."

    return CommandResults(
        readable_output=tableToMarkdown(
            "SentinelOne - Get Service Users",
            context_entries,
            headerTransform=pascalToSpace,
            removeNull=True,
            metadata=meta,
        ),
        outputs_prefix="SentinelOne.ServiceUsers",
        outputs_key_field="ID",
        outputs=context_entries,
        raw_response=service_users,
    )


def get_mapping_fields_command():
    """
    Returns the list of fields to map in outgoing mirroring, for incidents.
    Supports both THREAT and UAM_ALERT incidents under SentinelOne Incident type.
    """
    mapping_response = GetMappingFieldsResponse()

    incident_type_scheme = SchemeTypeMapping(type_name="SentinelOne Incident")
    for argument, description in SENTINELONE_INCIDENT_OUTGOING_ARGS.items():
        incident_type_scheme.add_field(name=argument, description=description)
    mapping_response.add_scheme_type(incident_type_scheme)

    return mapping_response


def _is_uam_alert(mirrored_object: dict) -> bool:
    """Returns True if the mirrored object represents a UAM_ALERT (has 'node' key), False for THREAT."""
    return "node" in mirrored_object


def set_xsoar_incident_entries(
    mirrored_object: dict,
    entries: list,
    remote_incident_id: str,
    close_xsoar_incident: bool,
):
    incident_type = "UAM_ALERT" if _is_uam_alert(mirrored_object) else "THREAT"
    demisto.debug(
        f"set_xsoar_incident_entries: id={remote_incident_id}, type={incident_type}, close_enabled={close_xsoar_incident}"
    )

    if not _is_uam_alert(mirrored_object):
        # THREAT logic
        threat_status = mirrored_object.get("threatInfo", {}).get("incidentStatus")
        demisto.debug(f"THREAT incident status: {threat_status}")
        if threat_status == "resolved" and close_xsoar_incident:
            demisto.debug(f"THREAT incident is resolved, closing XSOAR incident: {remote_incident_id}")
            entries.append(
                {
                    "Type": EntryType.NOTE,
                    "Contents": {
                        "dbotIncidentClose": True,
                        "closeReason": "Incident was closed on SentinelOne",
                    },
                    "ContentsFormat": EntryFormat.JSON,
                }
            )
            return entries
        elif threat_status in (set(INCIDENT_STATUS) - {"resolved"}) and close_xsoar_incident:
            demisto.debug(f"THREAT incident is reopened (status={threat_status}), reopening XSOAR incident: {remote_incident_id}")
            entries.append(
                {
                    "Type": EntryType.NOTE,
                    "Contents": {"dbotIncidentReopen": True},
                    "ContentsFormat": EntryFormat.JSON,
                }
            )
            return entries
        else:
            demisto.debug(
                f"THREAT incident no close/reopen action needed (status={threat_status}, close_enabled={close_xsoar_incident})"
            )
            return []

    else:
        # UAM_ALERT logic — status is already normalized to display labels by get_remote_incident_data
        node = mirrored_object.get("node", {})
        status = node.get("status")
        demisto.debug(f"UAM_ALERT node status: {status}")
        if status == "Resolved" and close_xsoar_incident:
            demisto.debug(f"UAM_ALERT is resolved, closing XSOAR incident: {remote_incident_id}")
            entries.append(
                {
                    "Type": EntryType.NOTE,
                    "Contents": {
                        "dbotIncidentClose": True,
                        "closeReason": "UAM Alert was closed on SentinelOne",
                    },
                    "ContentsFormat": EntryFormat.JSON,
                }
            )
            return entries
        elif status in ("New", "In progress") and close_xsoar_incident:
            demisto.debug(f"UAM_ALERT is active (status={status}), reopening XSOAR incident: {remote_incident_id}")
            entries.append(
                {
                    "Type": EntryType.NOTE,
                    "Contents": {"dbotIncidentReopen": True},
                    "ContentsFormat": EntryFormat.JSON,
                }
            )
            return entries
        else:
            demisto.debug(f"UAM_ALERT no close/reopen action needed (status={status}, close_enabled={close_xsoar_incident})")
            return []


def _process_uam_actions(actions_data: list, incident_id: str, operation: str) -> None:
    """Process UAM GraphQL mutation action results and log outcomes."""
    for uam_action in actions_data:
        if not isinstance(uam_action, dict):
            continue
        success_items = uam_action.get("success", [])
        if success_items:
            demisto.debug(f"UAM_ALERT {operation} updated successfully for [{incident_id}], " f"affected IDs: {success_items}")
        else:
            failures = uam_action.get("failure", [])
            if failures:
                failure_msg = (
                    failures[0].get("errorMessage", "Unknown error") if isinstance(failures[0], dict) else str(failures[0])
                )
                demisto.debug(f"UAM_ALERT {operation} update failed for [{incident_id}]: {failure_msg}")
            else:
                demisto.debug(f"UAM_ALERT {operation} update for [{incident_id}]: no success or failure items returned")


def _uam_mutation_succeeded(response: dict | None) -> bool:
    """Whether a UAM alertTriggerActions mutation response reports at least one successful action."""
    actions_triggered = (response or {}).get("alertTriggerActions") or {}
    actions = actions_triggered.get("actions") if isinstance(actions_triggered, dict) else None
    return any(isinstance(action, dict) and action.get("success") for action in actions or [])


def _add_uam_mirroring_note(client: Client, incident_id: str, note: str) -> None:
    """Add the note that documents a mirrored change to the UAM alert. A failure is logged and never breaks the mirroring."""
    try:
        response = client.add_uam_alert_note_request(incident_id, note)
        if _uam_mutation_succeeded(response):
            demisto.debug(f"UAM_ALERT note added for [{incident_id}]")
        else:
            demisto.debug(f"UAM_ALERT note was not added for [{incident_id}], response: {response}")
    except Exception as e:
        demisto.debug(f"UAM_ALERT note exception for [{incident_id}]: {str(e)}")


def update_remote_incident(
    client: Client,
    incident_id: str,
    incident_type: str,
    sentinelone_analyst_verdict: str = None,
    sentinelone_threat_status: str = None,
    sentinelone_uam_status: str = None,
    sentinelone_uam_analyst_verdict: str = None,
    closing_notes: str = "",
):
    """
    Update remote incident in SentinelOne based on incident type

    Args:
        client: SentinelOne API client
        incident_id: The remote incident ID (threat ID or UAM alert ID)
        incident_type: Type of incident ("THREAT" or "UAM_ALERT")
        sentinelone_analyst_verdict: Analyst verdict for THREAT incidents
        sentinelone_threat_status: Threat status for THREAT incidents
        sentinelone_uam_status: UAM alert status for UAM_ALERT incidents
        sentinelone_uam_analyst_verdict: UAM analyst verdict for UAM_ALERT incidents
        closing_notes: Notes for closing the incident
    """
    if incident_type == "THREAT":
        # Handle THREAT incident updates
        if sentinelone_analyst_verdict:
            action = ANALYST_VERDICT.get(sentinelone_analyst_verdict, None)
            if action:
                response = client.update_threat_analyst_verdict_request(threat_ids=argToList(incident_id), action=action)
                if response.get("affected") and int(response.get("affected")) > 0:
                    demisto.debug(
                        f"Successfully updated the threat analyst verdict of incident with remote ID [{incident_id}] to {action}"
                    )
                    note = f"XSOAR - Updated the threat analyst verdict to {sentinelone_analyst_verdict}"
                    client.write_threat_note_request(threat_ids=argToList(incident_id), note=note)
                else:
                    demisto.debug(f"Unable to update the analyst verdict of incident with remote ID [{incident_id}]")

        if sentinelone_threat_status:
            action = THREAT_STATUS.get(sentinelone_threat_status, None)
            if action == "resolved":
                response = client.update_threat_status_request(threat_ids=argToList(incident_id), status=action)
                if response.get("affected") and int(response.get("affected")) > 0:
                    demisto.debug(
                        f"Successfully updated the threat status of incident with remote ID "
                        f"[{incident_id}] and marked as resolved"
                    )
                    note = "XSOAR - Marked as resolved \n" + closing_notes
                    client.write_threat_note_request(threat_ids=argToList(incident_id), note=note)
                else:
                    demisto.debug(f"Unable to Mark as resolved an incident with remote ID [{incident_id}]")
            if action != "resolved" and action is not None:
                response = client.update_threat_status_request(threat_ids=argToList(incident_id), status=action)
                if response.get("affected") and int(response.get("affected")) > 0:
                    demisto.debug(
                        f"Successfully updated the threat status of incident with remote ID [{incident_id}] to {action}"
                    )
                    note = f"XSOAR - Updated the threat status to {sentinelone_threat_status}"
                    client.write_threat_note_request(threat_ids=argToList(incident_id), note=note)
                else:
                    demisto.debug(f"Unable to update the threat status of incident with remote ID [{incident_id}]")

    elif incident_type == "UAM_ALERT":
        demisto.debug(
            f"update_remote_incident: UAM_ALERT id={incident_id}, "
            f"uam_status={sentinelone_uam_status}, uam_verdict={sentinelone_uam_analyst_verdict}"
        )
        if sentinelone_uam_status:
            status_action = UAM_ALERT_STATUS.get(sentinelone_uam_status, None)
            demisto.debug(f"UAM_ALERT status mapping: '{sentinelone_uam_status}' -> '{status_action}'")
            if status_action:
                try:
                    response = client.update_uam_alert_status_request(incident_id, status_action)
                    demisto.debug(f"UAM_ALERT status update raw response for [{incident_id}]: {response}")
                    actions_triggered = (response or {}).get("alertTriggerActions") or {}
                    raw_actions = actions_triggered.get("actions", []) if isinstance(actions_triggered, dict) else []
                    demisto.debug(f"UAM_ALERT status update actions for [{incident_id}]: {raw_actions}")
                    if raw_actions:
                        _process_uam_actions(raw_actions, incident_id, "status")
                    else:
                        demisto.debug(f"UAM_ALERT status update for [{incident_id}]: empty actions list in response")
                    if _uam_mutation_succeeded(response):
                        if status_action == UAM_ALERT_STATUS["Resolved"]:
                            note = "XSOAR - Marked as resolved \n" + closing_notes
                        else:
                            note = f"XSOAR - Updated the UAM alert status to {sentinelone_uam_status}"
                        _add_uam_mirroring_note(client, incident_id, note)
                except Exception as e:
                    demisto.debug(f"UAM_ALERT status update exception for [{incident_id}]: {str(e)}")
            else:
                demisto.debug(f"UAM_ALERT status '{sentinelone_uam_status}' not found in UAM_ALERT_STATUS mapping, skipping")

        if sentinelone_uam_analyst_verdict:
            verdict_action = UAM_ANALYST_VERDICT.get(sentinelone_uam_analyst_verdict, None)
            demisto.debug(f"UAM_ALERT verdict mapping: '{sentinelone_uam_analyst_verdict}' -> '{verdict_action}'")
            if verdict_action:
                try:
                    response = client.update_uam_alert_analyst_verdict_request(incident_id, verdict_action)
                    demisto.debug(f"UAM_ALERT verdict update raw response for [{incident_id}]: {response}")
                    actions_triggered = (response or {}).get("alertTriggerActions") or {}
                    raw_actions = actions_triggered.get("actions", []) if isinstance(actions_triggered, dict) else []
                    demisto.debug(f"UAM_ALERT verdict update actions for [{incident_id}]: {raw_actions}")
                    if raw_actions:
                        _process_uam_actions(raw_actions, incident_id, "verdict")
                    else:
                        demisto.debug(f"UAM_ALERT verdict update for [{incident_id}]: empty actions list in response")
                    if _uam_mutation_succeeded(response):
                        note = f"XSOAR - Updated the UAM alert analyst verdict to {sentinelone_uam_analyst_verdict}"
                        _add_uam_mirroring_note(client, incident_id, note)
                except Exception as e:
                    demisto.debug(f"UAM_ALERT verdict update exception for [{incident_id}]: {str(e)}")
            else:
                demisto.debug(
                    f"UAM_ALERT verdict '{sentinelone_uam_analyst_verdict}' not found in UAM_ANALYST_VERDICT mapping, skipping"
                )

        if not sentinelone_uam_status and not sentinelone_uam_analyst_verdict:
            demisto.debug(f"UAM_ALERT no updates to apply for incident [{incident_id}]: both status and verdict are empty")


def update_remote_system_command(client: Client, args: dict) -> str:
    """update-remote-system command: pushes local changes to the remote system

    :type client: ``Client``
    :param client: XSOAR client to use

    :type args: ``Dict[str, Any]``
    :param args:
        all command arguments, usually passed from ``demisto.args()``.
        ``args['data']`` the data to send to the remote system
        ``args['entries']`` the entries to send to the remote system
        ``args['incidentChanged']`` boolean telling us if the local incident indeed changed or not
        ``args['remoteId']`` the remote incident id
        args: A dictionary containing the data regarding a modified incident, including: data, entries, incident_changed,
         remote_incident_id, inc_status, delta

    :return:
        ``str`` containing the remote incident id - really important if the incident is newly created remotely

    :rtype: ``str``
    """
    parsed_args = UpdateRemoteSystemArgs(args)
    delta = parsed_args.delta
    remote_incident_id = parsed_args.remote_incident_id
    demisto.debug(
        f"update_remote_system_command: remote_id={remote_incident_id}, "
        f"incident_changed={parsed_args.incident_changed}, delta={delta}"
    )
    try:
        if parsed_args.incident_changed:
            is_uam = bool(
                delta.get("sentineloneuamalertstatus")
                or delta.get("sentineloneuamalertanalystverdictmapped")
                or (parsed_args.data or {}).get("sentineloneuamalertid")
            )
            demisto.debug(f"update_remote_system_command: is_uam={is_uam} for remote_id={remote_incident_id}")
            if is_uam:
                # For UAM alerts, use sentineloneuamalertid from incident data as the authoritative ID.
                # remote_incident_id (dbotMirrorId) can get corrupted; the custom field is reliable.
                uam_alert_id = (parsed_args.data or {}).get("sentineloneuamalertid") or remote_incident_id
                demisto.debug(
                    f"update_remote_system_command: UAM alert ID resolved to [{uam_alert_id}] "
                    f"(remote_id was [{remote_incident_id}])"
                )
                sentinelone_uam_status = delta.get("sentineloneuamalertstatus", None)
                sentinelone_uam_analyst_verdict = delta.get("sentineloneuamalertanalystverdictmapped", None)
                closing_notes = delta.get("closeNotes", "")
                update_remote_incident(
                    client,
                    uam_alert_id,
                    "UAM_ALERT",
                    sentinelone_uam_status=sentinelone_uam_status,
                    sentinelone_uam_analyst_verdict=sentinelone_uam_analyst_verdict,
                    closing_notes=closing_notes,
                )
            else:
                # Handle THREAT incident updates
                sentinelone_analyst_verdict = delta.get("sentinelonethreatanalystverdict", None)
                sentinelone_threat_status = delta.get("sentinelonethreatstatus", None)
                closing_notes = delta.get("closeNotes", "")
                update_remote_incident(
                    client,
                    remote_incident_id,
                    "THREAT",
                    sentinelone_analyst_verdict=sentinelone_analyst_verdict,
                    sentinelone_threat_status=sentinelone_threat_status,
                    closing_notes=closing_notes,
                )
    except Exception as e:
        demisto.error(f"Error in SentinelOne outgoing mirror for incident {remote_incident_id}. Error message: {str(e)}")

    return remote_incident_id


def get_remote_incident_data(client: Client, remote_incident_id: str):
    """
    Called every time get-remote-data command runs.
    Gets the relevant incident entity from the remote system (SentinelOne).
    Supports both THREAT and UAM_ALERT incident types.

    SentinelOne uses distinct ID formats by design:
      - THREAT IDs: numeric strings  (e.g. '2421825719122765698')
      - UAM Alert IDs: UUID strings  (e.g. '019c8f6e-c443-7a6f-beeb-ed3bb438a986')

    We use str.isnumeric() to route directly to the correct API, avoiding a
    guaranteed 400 error from passing a UUID to the threats endpoint.
    """
    demisto.debug(f"get_remote_incident_data: fetching id={remote_incident_id}")

    if remote_incident_id.replace("-", "").isalnum() and not remote_incident_id.isnumeric():
        # UUID format — go directly to UAM_ALERT, skip threats API entirely
        demisto.debug(f"get_remote_incident_data: routing {remote_incident_id} as UAM_ALERT (UUID format)")
        uam_alert = client.get_uam_alert_by_id(remote_incident_id)
        if uam_alert and uam_alert.get("node"):
            node = uam_alert["node"]
            # Normalize API enum values to XSOAR display labels so the incoming mapper
            # writes values that match the singleSelect field's allowed options.
            raw_status = node.get("status", "")
            raw_verdict = node.get("analystVerdict", "")
            node["status"] = UAM_ALERT_STATUS_INCOMING.get(raw_status, raw_status)
            node["analystVerdict"] = UAM_ANALYST_VERDICT_INCOMING.get(raw_verdict, raw_verdict)
            demisto.debug(
                f"get_remote_incident_data: UAM alert {remote_incident_id} "
                f"status={raw_status!r}->{node['status']!r}, "
                f"analystVerdict={raw_verdict!r}->{node['analystVerdict']!r}"
            )
            uam_alert["incident_type"] = "SentinelOne Incident"
            return uam_alert
        demisto.debug(f"UAM alert not found for {remote_incident_id}")
        return {}

    # Numeric format — fetch as THREAT
    demisto.debug(f"get_remote_incident_data: routing {remote_incident_id} as THREAT (numeric format)")
    try:
        mirrored_data_list = client.get_s1_threats_information(remote_incident_id)
        if mirrored_data_list and len(mirrored_data_list) > 0:
            mirrored_data = mirrored_data_list[0]
            mirrored_data["incident_type"] = "SentinelOne Incident"
            demisto.debug(f"Successfully fetched THREAT incident {remote_incident_id}")
            return mirrored_data
        demisto.debug(f"THREAT fetch returned empty for {remote_incident_id}")
    except Exception as e:
        demisto.debug(f"THREAT fetch failed for {remote_incident_id}: {str(e)}")

    demisto.debug(f"Could not find incident for {remote_incident_id}")
    return {}


def get_remote_data_command(client: Client, args: dict, params: dict):
    """
    get-remote-data command: Returns an updated remote incident.
    Args:
        args:
            id: incident id to retrieve.
            lastUpdate: when was the last time we retrieved data.

    Returns:
        GetRemoteDataResponse object, which contain the incident data to update.
    """
    remote_args = GetRemoteDataArgs(args)
    remote_incident_id = remote_args.remote_incident_id

    mirrored_data = {}
    entries: list = []
    try:
        demisto.debug(
            f"Performing get-remote-data command with incident id: {remote_incident_id} "
            f"and last_update: {remote_args.last_update}"
        )

        # Fetch incident data (tries THREAT first, then UAM_ALERT)
        mirrored_data = get_remote_incident_data(client, remote_incident_id)

        if mirrored_data:
            incident_type = "UAM_ALERT" if _is_uam_alert(mirrored_data) else "THREAT"
            demisto.debug(f"Successfully fetched remote incident data: {incident_type} ({remote_incident_id})")

            # Process entries for incident close/reopen based on status changes
            close_xsoar_incident = demisto.params().get("close_xsoar_incident", False)
            entries = set_xsoar_incident_entries(mirrored_data, entries, remote_incident_id, close_xsoar_incident)
        else:
            demisto.debug(f"No incident found for incident {remote_incident_id}.")

        return GetRemoteDataResponse(mirrored_object=mirrored_data, entries=entries)

    except Exception as e:
        demisto.debug(f"Error fetching remote incident: {remote_incident_id}\nError message: {str(e)}")

        if not mirrored_data:
            mirrored_data = {"id": remote_incident_id}
        mirrored_data["in_mirror_error"] = str(e)

        return GetRemoteDataResponse(mirrored_object=mirrored_data, entries=entries)


def get_modified_remote_data_command(client: Client, args: dict, params: dict):
    """
    Gets the modified remote incidents (both THREAT and UAM_ALERT).
    Args:
        args:
            last_update: the last time we retrieved modified incidents.
        params: the integration parameters, used to read the configured UAM view types.

    Returns:
        GetModifiedRemoteDataResponse object, which contains a list of the retrieved incidents IDs.
    """

    remote_args = GetModifiedRemoteDataArgs(args)

    last_update_utc = dateparser.parse(remote_args.last_update, settings={"TIMEZONE": "UTC"})  # convert to utc format
    assert last_update_utc is not None, f"could not parse{remote_args.last_update}"

    demisto.debug(f"Remote arguments last_update in UTC is {last_update_utc}")
    modified_ids_to_mirror = []
    last_update_utc_str = last_update_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    updated_at_timestamp = int(last_update_utc.timestamp() * 1000)

    # Fetch modified THREAT incidents using updatedAt
    raw_threats = client.get_threats_request(updated_from=last_update_utc_str, limit=1000, include_resolved_param=False)
    for threat in raw_threats:
        modified_ids_to_mirror.append(threat.get("id"))
        demisto.debug(f"THREAT modified: {threat.get('id')} (updatedAt: {threat.get('updatedAt', 'N/A')})")

    # Fetch modified UAM_ALERT incidents if configured, one request per view type (the API takes a single viewType)
    for view_type in resolve_uam_view_types(params.get("fetch_uam_alert_type", "")):
        uam_alerts, _ = client.get_uam_alerts_graphql_req(updated_at_timestamp, view_type, 1000, filter_by_updated_at=True)
        for alert in uam_alerts:
            alert_id = alert.get("node", {}).get("id")
            alert_updated_at = alert.get("node", {}).get("updatedAt", "N/A")
            if alert_id:
                modified_ids_to_mirror.append(alert_id)
                demisto.debug(f"UAM_ALERT modified: {alert_id} (updatedAt: {alert_updated_at})")

    demisto.debug(f"All ids to mirror in are: {modified_ids_to_mirror}")

    return GetModifiedRemoteDataResponse(modified_ids_to_mirror)


def get_mirroring_fields(params):
    """
    Get tickets mirroring.
    """

    return {
        "mirror_direction": MIRROR_DIRECTION.get(params.get("mirror_direction")),
        "mirror_instance": demisto.integrationInstance(),
        "incident_type": "SentinelOne Incident",
    }


def fetch_threats(client: Client, args):
    incidents_threats = []
    current_fetch = args.get("current_fetch")
    incident_statuses = args.get("fetch_threat_incident_statuses")

    threats = client.get_threats_request(
        limit=args.get("fetch_limit"),
        created_after=args.get("last_fetch_date_string"),
        site_ids=args.get("fetch_site_ids"),
        incident_statuses=",".join(incident_statuses).lower() if incident_statuses else None,
        include_resolved_param=False,
    )
    for threat in threats:
        rank = threat.get("rank")
        threat.update(get_mirroring_fields(args))
        try:
            rank = int(rank)
        except TypeError:
            rank = 0
        # If no fetch threat rank is provided, bring everything, else only fetch above the threshold
        if IS_VERSION_2_1 or rank >= args.get("fetch_threat_rank"):
            incident = to_incident("Threat", threat)
            date_occurred_dt = parse(incident["occurred"])
            incident_date = int(date_occurred_dt.timestamp() * 1000)
            if incident_date > int(args.get("last_fetch")):
                incidents_threats.append(incident)

            if incident_date > current_fetch:
                current_fetch = incident_date

    return incidents_threats, current_fetch


def fetch_alerts(client: Client, args):
    incidents_alerts = []
    current_fetch = args.get("current_fetch")

    query_params = assign_params(
        incidentStatus=",".join(args.get("fetch_incidentStatus")),
        createdAt__gte=args.get("last_fetch_date_string"),
        limit=args.get("fetch_limit"),
        siteIds=args.get("fetch_site_ids"),
    )

    alerts, pagination = client.get_alerts_request(query_params)
    for alert in alerts:
        severity = alert.get("ruleInfo").get("severity")

        if str(severity) in args.get("fetch_severity"):
            incident = to_incident("Alert", alert)
            date_occurred_dt = parse(incident["occurred"])
            incident_date = int(date_occurred_dt.timestamp() * 1000)
            if incident_date > args.get("last_fetch"):
                incidents_alerts.append(incident)

            if incident_date > current_fetch:
                current_fetch = incident_date

    return incidents_alerts, current_fetch


def resolve_uam_view_types(fetch_uam_alert_type: list[str] | str | None) -> list[str]:
    """Normalize the configured UAM view types into a list, rejecting "ALL" combined with other view types."""
    view_types = list(dict.fromkeys(view_type for view_type in argToList(fetch_uam_alert_type) if view_type))
    if "ALL" in view_types and len(view_types) > 1:
        raise DemistoException(
            "Invalid 'Fetch incidents from UAM Alert type' configuration: 'ALL' cannot be combined with other "
            f"view types. Got: {view_types}. Select either 'ALL' alone, or one or more specific view types."
        )
    return view_types


def normalize_uam_watermarks(stored_uam_time, view_types: list[str], first_fetch_time: str) -> dict[str, int]:
    """
    Build the per-view-type UAM fetch position map from the stored last run value.
    A change of view types continues from where the last fetch stopped:
    - Switching away from "ALL": every saved position is moved up to the "ALL" position, the selected view types
      without a position start from it, and the "ALL" position is removed so it is not reused later.
    - Switching to "ALL": it starts from the oldest saved position, so no view type is skipped.
    """
    watermarks = dict(stored_uam_time) if isinstance(stored_uam_time, dict) else {}
    # Before view types were tracked separately, last run held one timestamp shared by every view type.
    legacy_timestamp = int(stored_uam_time) if stored_uam_time and not isinstance(stored_uam_time, dict) else None
    first_fetch_timestamp = None

    all_position = watermarks.pop("ALL", None) if "ALL" not in view_types else None
    if all_position is not None:
        watermarks = {view_type: max(position, all_position) for view_type, position in watermarks.items()}
        for view_type in view_types:
            watermarks.setdefault(view_type, all_position)

    for view_type in view_types:
        if view_type in watermarks:
            continue
        if legacy_timestamp is not None:
            watermarks[view_type] = legacy_timestamp
        elif view_type == "ALL" and watermarks:
            watermarks[view_type] = min(watermarks.values())
        else:
            if first_fetch_timestamp is None:
                first_fetch = dateparser.parse(first_fetch_time, settings={"TIMEZONE": "UTC"})
                if not first_fetch:
                    raise DemistoException("Please provide an initial First fetch timestamp")
                first_fetch_timestamp = int(first_fetch.timestamp() * 1000)
            watermarks[view_type] = first_fetch_timestamp
    return watermarks


def fetch_uam_alerts_for_view_type(client: Client, args: dict, view_type: str, uam_last_fetch: int) -> tuple[list, int]:
    """Fetch one view type's new UAM alerts and return them with that view type's next fetch position."""
    uam_query_to: int = args["uam_query_to"]
    fetch_limit = args.get("fetch_limit")
    fetch_limit_int = arg_to_number(fetch_limit) or 1000
    selected_severities = {severity.upper() for severity in args.get("fetch_uam_severity") or []}

    if uam_query_to <= uam_last_fetch:
        # first_fetch_time is more recent than now - UAM_FETCH_DELAY_MS, so the window is still empty.
        demisto.debug(f"UAM fetch skipped for {view_type}: uam_query_to ({uam_query_to}) <= uam_last_fetch ({uam_last_fetch})")
        return [], uam_last_fetch

    uam_alerts, _ = client.get_uam_alerts_graphql_req(
        uam_last_fetch,
        view_type,
        fetch_limit,
        filter_by_updated_at=False,
        end_timestamp=uam_query_to,
        severities=sorted(selected_severities),
    )

    incidents = []
    last_incident_date = uam_last_fetch
    for alert in uam_alerts:
        node = alert.get("node", {})
        incident_date = int(parse(node.get("createdAt")).timestamp() * 1000)
        # Alerts dropped by the severity filter still move the position, so they are never re-fetched.
        last_incident_date = max(last_incident_date, incident_date)
        if selected_severities and (node.get("severity") or "").upper() not in selected_severities:
            continue
        if incident_date > uam_last_fetch:
            alert.update(get_mirroring_fields(args))
            incidents.append(to_incident("UAM Alert", alert))

    # A full page means alerts may remain in the window, so continue from the last alert next time.
    # A partial page means the window is exhausted, so slide it forward to uam_query_to.
    if len(uam_alerts) >= fetch_limit_int and last_incident_date > uam_last_fetch:
        return incidents, last_incident_date
    return incidents, uam_query_to


def fetch_uam_alerts(client: Client, args: dict) -> tuple[list, dict]:
    """Fetch new UAM alerts for each selected view type, advancing each view type's own fetch position."""
    incidents = []
    watermarks = dict(args.get("uam_watermarks") or {})
    for view_type in args.get("fetch_uam_alert_type") or []:
        view_type_incidents, watermarks[view_type] = fetch_uam_alerts_for_view_type(
            client, args, view_type, watermarks.get(view_type, 0)
        )
        incidents += view_type_incidents
    return incidents, watermarks


def get_alert_with_raw_indicators_command(client: Client, args: dict) -> CommandResults:
    alert_id = args["alert_id"]
    result = client.get_alert_with_raw_indicators_graphql_req(alert_id)

    alert = result.get("alert") or {}
    raw_indicators = result.get("rawIndicators") or []
    event_search_params = result.get("eventSearchParams") or {}

    indicators = [
        {
            "ID": ind.get("id"),
            "Type": ind.get("type"),
            "Severity": ind.get("severity"),
            "Primary": ind.get("primary"),
            "EventTime": ind.get("eventTime"),
            "Attacks": ind.get("attacks"),
        }
        for ind in (alert.get("indicators") or [])
        if ind and ind.get("id")
    ]

    context_entry = {
        "ID": alert.get("id"),
        "Name": alert.get("name"),
        "Severity": alert.get("severity"),
        "Classification": alert.get("classification"),
        "Description": alert.get("description"),
        "Status": alert.get("status"),
        "AnalystVerdict": alert.get("analystVerdict"),
        "ConfidenceLevel": alert.get("confidenceLevel"),
        "PrimaryIndicatorType": alert.get("primaryIndicatorType"),
        "Result": alert.get("result"),
        "StorylineId": alert.get("storylineId"),
        "AttackSurfaces": alert.get("attackSurfaces"),
        "CreatedAt": alert.get("createdAt"),
        "DetectedAt": alert.get("detectedAt"),
        "FirstSeenAt": alert.get("firstSeenAt"),
        "LastSeenAt": alert.get("lastSeenAt"),
        "UpdatedAt": alert.get("updatedAt"),
        "ExternalId": alert.get("externalId"),
        "Indicators": indicators,
        "RawIndicators": raw_indicators,
        "RawData": alert.get("rawData"),
        "EventSearchParams": event_search_params,
        "Asset": alert.get("asset"),
        "DetectionSource": alert.get("detectionSource"),
        "Process": alert.get("process"),
        "Observables": alert.get("observables"),
        "DetectionTime": alert.get("detectionTime"),
    }

    readable = tableToMarkdown(
        "SentinelOne - Alert With Raw Indicators",
        {
            "ID": alert.get("id"),
            "Name": alert.get("name"),
            "Severity": alert.get("severity"),
            "Classification": alert.get("classification"),
            "Status": alert.get("status"),
            "AnalystVerdict": alert.get("analystVerdict"),
            "ConfidenceLevel": alert.get("confidenceLevel"),
            "Result": alert.get("result"),
            "CreatedAt": alert.get("createdAt"),
            "DetectedAt": alert.get("detectedAt"),
        },
        headers=[
            "ID",
            "Name",
            "Severity",
            "Classification",
            "Status",
            "AnalystVerdict",
            "ConfidenceLevel",
            "Result",
            "CreatedAt",
            "DetectedAt",
        ],
        removeNull=True,
    )
    if alert.get("asset"):
        asset = alert.get("asset", {})
        readable += tableToMarkdown(
            "Asset",
            [
                {
                    "Name": asset.get("name"),
                    "OS Type": asset.get("osType"),
                    "OS Version": asset.get("osVersion"),
                    "Last User": asset.get("lastLoggedInUser"),
                    "Status": asset.get("status"),
                }
            ],
            headers=["Name", "OS Type", "OS Version", "Last User", "Status"],
            removeNull=True,
        )
    if alert.get("detectionSource"):
        readable += tableToMarkdown(
            "Detection Source",
            [alert.get("detectionSource")],
            headers=["product", "vendor"],
            removeNull=True,
        )
    if alert.get("process"):
        process = alert.get("process", {})
        file_info = process.get("file", {}) or {}
        readable += tableToMarkdown(
            "Process",
            [
                {
                    "Username": process.get("username"),
                    "File Name": file_info.get("name"),
                    "File Path": file_info.get("path"),
                    "SHA256": file_info.get("sha256"),
                }
            ],
            headers=["Username", "File Name", "File Path", "SHA256"],
            removeNull=True,
        )
    if alert.get("observables"):
        readable += tableToMarkdown(
            "Observables",
            alert.get("observables"),
            headers=["name", "type", "value"],
            removeNull=True,
        )
    if (alert.get("detectionTime") or {}).get("scope"):
        scope = (alert.get("detectionTime") or {}).get("scope", {})
        readable += tableToMarkdown(
            "Detection Scope",
            [{"Account": scope.get("accountName"), "Site": scope.get("siteName"), "Group": scope.get("groupName")}],
            headers=["Account", "Site", "Group"],
            removeNull=True,
        )
    if indicators:
        readable += tableToMarkdown(
            "Indicators",
            indicators,
            headers=["ID", "Type", "Severity", "Primary"],
            removeNull=True,
        )
    raw_data = alert.get("rawData") or {}
    related_events = (raw_data.get("finding_info") or {}).get("related_events") or []
    if related_events:
        readable += tableToMarkdown(
            "Related Events",
            [
                {
                    "Type": e.get("type"),
                    "Time": e.get("time"),
                    "Severity": e.get("severity"),
                    "UID": e.get("uid"),
                }
                for e in related_events
            ],
            headers=["Type", "Time", "Severity", "UID"],
            removeNull=True,
        )
    if raw_indicators:
        raw_indicator_rows = [
            {
                "Event ID": ind.get("event.id"),
                "Event Time": ind.get("event.time"),
                "Indicator Name": ind.get("indicator.name"),
                "Category": ind.get("indicator.category"),
                "Metadata": ind.get("indicator.metadata"),
                "Process": ind.get("src.process.name"),
                "Command Line": ind.get("src.process.cmdline"),
                "Endpoint": ind.get("endpoint.name"),
            }
            for ind in raw_indicators
        ]
        readable += tableToMarkdown(
            f"Raw Indicators ({len(raw_indicators)} event(s))",
            raw_indicator_rows,
            headers=["Event ID", "Event Time", "Indicator Name", "Category", "Metadata", "Process", "Command Line", "Endpoint"],
            removeNull=True,
        )

    return CommandResults(
        readable_output=readable,
        outputs_prefix="SentinelOne.AlertWithRawIndicators",
        outputs_key_field="ID",
        outputs=context_entry,
        raw_response=result,
    )


def fetch_handler(client: Client, args):
    last_run = demisto.getLastRun()
    last_fetch = last_run.get("time")
    stored_uam_time = last_run.get("uam_time")

    fetch_type = args.get("fetch_type")
    fetch_uam = resolve_uam_view_types(args.get("fetch_uam_alert_type"))

    # Only initialize time-based timestamps for active fetch types.
    # This avoids freezing a stale timestamp for a fetch type that isn't enabled yet.
    # if the user enables it later, it will start fresh from first_fetch_time at that point.
    if fetch_type in ("Both", "Alerts", "Threats"):
        if not last_fetch:
            last_fetch = dateparser.parse(args.get("first_fetch_time"), settings={"TIMEZONE": "UTC"})
            if not last_fetch:
                raise DemistoException("Please provide an initial First fetch timestamp")
            last_fetch = int(last_fetch.timestamp() * 1000)
    else:
        # fetch_type not active — preserve existing timestamp or default to 0
        last_fetch = last_fetch or 0

    if fetch_uam:
        uam_watermarks = normalize_uam_watermarks(stored_uam_time, fetch_uam, args.get("first_fetch_time"))
    else:
        # UAM not active: keep the stored positions untouched so re-enabling it resumes from them.
        uam_watermarks = stored_uam_time or {}

    current_fetch = last_fetch
    last_fetch_date_string = timestamp_to_datestring(last_fetch, "%Y-%m-%dT%H:%M:%S.%fZ")

    # Shift UAM query window into the past so alerts have time to be indexed by S1 before we query.
    uam_query_to = int(time.time() * 1000) - UAM_FETCH_DELAY_MS

    args["last_fetch"] = last_fetch
    args["fetch_uam_alert_type"] = fetch_uam
    args["uam_watermarks"] = uam_watermarks
    args["uam_query_to"] = uam_query_to
    args["last_fetch_date_string"] = last_fetch_date_string
    args["current_fetch"] = current_fetch

    incidents = []
    if fetch_type == "Both":
        alert_incidents, alert_current_fetch = fetch_alerts(client, args)
        threat_incidents, threat_current_fetch = fetch_threats(client, args)

        current_fetch = alert_current_fetch if alert_current_fetch > threat_current_fetch else threat_current_fetch

        incidents = alert_incidents + threat_incidents

    elif fetch_type == "Alerts":
        incidents, current_fetch = fetch_alerts(client, args)
    elif fetch_type == "Threats":
        incidents, current_fetch = fetch_threats(client, args)

    # Fetch UAM alerts independently
    if fetch_uam:
        uam_incidents, uam_watermarks = fetch_uam_alerts(client, args)
        incidents += uam_incidents
    # Debug log if no incidents
    if not incidents:
        demisto.debug(f"[Fetch] {fetch_type=}, {fetch_uam=} -> " f"{incidents=} {current_fetch=} {uam_watermarks=}")

    demisto.setLastRun({"time": current_fetch, "uam_time": uam_watermarks})
    demisto.incidents(incidents)


def to_incident(type, data):
    if type == "Threat":
        # id is already at top level of threat data — XSOAR sets dbotMirrorId correctly
        incident_info = data.get("threatInfo", {}) if IS_VERSION_2_1 else data
        return {
            "rawJSON": json.dumps(data),
            "name": f"Sentinel One {type}: {incident_info.get('classification', 'Not classified')}",
            "occurred": incident_info.get("createdAt"),
        }

    elif type == "Alert":
        return {
            "rawJSON": json.dumps(data),
            "name": f"Sentinel One {type}: {data.get('ruleInfo').get('name')}",
            "occurred": data.get("alertInfo").get("createdAt"),
        }

    elif type == "UAM Alert":
        node = data.get("node", {})
        raw_severity = node.get("severity", "")
        # Promote node.id to top level so XSOAR sets dbotMirrorId correctly.
        # The GraphQL edge dict has no top-level 'id'; without this dbotMirrorId gets corrupted.
        data["id"] = node.get("id", "")
        return {
            "rawJSON": json.dumps(data),
            "name": f"Sentinel One {type}: {node.get('name')}",
            "occurred": node.get("createdAt"),
            "severity": UAM_SEVERITY_MAPPING.get(raw_severity, 0),  # type: ignore[assignment]
            "CustomFields": build_uam_custom_fields(node),  # type: ignore[assignment]
        }

    return {"rawJSON": json.dumps(data)}


def build_uam_custom_fields(node):
    account_info = node.get("realTime", {}).get("scope", {}).get("account", {})
    group_info = node.get("realTime", {}).get("scope", {}).get("group", {})
    site_info = node.get("realTime", {}).get("scope", {}).get("site", {})
    cloud_info = node.get("detectionTime", {}).get("cloud") or {}
    kubernetes_info = node.get("detectionTime", {}).get("kubernetes") or {}
    asset_info = node.get("asset", {}) or {}

    return {
        "sentineloneaccountid": account_info.get("id", ""),
        "sentineloneaccountname": account_info.get("name", ""),
        "sentinelonegroupid": group_info.get("id", ""),
        "sentinelonegroupname": group_info.get("name", ""),
        "sentinelonesiteid": site_info.get("id", ""),
        "sentinelonesitename": site_info.get("name", ""),
        "sentineloneclassificationsource": node.get("classification", ""),
        "sentinelonecloudprovider": cloud_info.get("cloudProvider", ""),
        "sentinelonecloudprovideraccount": cloud_info.get("accountId", ""),
        "sentinelonecloudproviderimage": cloud_info.get("image", ""),
        "sentinelonecloudproviderinstanceid": cloud_info.get("instanceId", ""),
        "sentinelonecloudproviderinstancesize": cloud_info.get("instanceSize", ""),
        "sentinelonecloudproviderlocation": cloud_info.get("location", ""),
        "sentinelonecloudprovidernetwork": cloud_info.get("network", ""),
        "sentinelonecloudprovidertags": cloud_info.get("tags", []),
        "sentinelonekubernetescluster": kubernetes_info.get("clusterName", ""),
        "sentinelonekubernetescontrollerkind": kubernetes_info.get("controllerType", ""),
        "sentinelonekubernetescontrollerlabels": kubernetes_info.get("controllerLabels", []),
        "sentinelonekubernetescontrollername": kubernetes_info.get("controllerName", ""),
        "sentinelonekubernetesnamespacelabels": kubernetes_info.get("namespaceLabels", []),
        "sentinelonekubernetesnamespace": kubernetes_info.get("namespaceName", ""),
        "sentinelonekubernetesnodelabels": kubernetes_info.get("nodeLabels", []),
        "sentinelonekubernetesnode": kubernetes_info.get("nodeName", ""),
        "sentinelonekubernetespodlabels": kubernetes_info.get("podLabels", []),
        "sentinelonekubernetespod": kubernetes_info.get("podName", ""),
        "deviceosversion": asset_info.get("osVersion", ""),
        "deviceosname": asset_info.get("osType", ""),
        "agentversion": asset_info.get("agentVersion", ""),
        "deviceid": asset_info.get("agentUuid", ""),
    }


def main():
    """PARSE INTEGRATION PARAMETERS"""

    global IS_VERSION_2_1

    params = demisto.params()
    token = params.get("credentials", {}).get("password") or params.get("token")
    if not token:
        raise ValueError("The API Token parameter is required.")
    api_version = params.get("api_version", "2.1")
    server = params.get("url", "").rstrip("/")
    base_url = urljoin(server, f"/web/api/v{api_version}/")
    use_ssl = not params.get("insecure", False)
    proxy = params.get("proxy", False)

    IS_VERSION_2_1 = api_version == "2.1"

    fetch_type = params.get("fetch_type", "Threats")
    first_fetch_time = params.get("fetch_time", "3 days")
    fetch_severity = params.get("fetch_severity", [])
    fetch_uam_alert_type = argToList(params.get("fetch_uam_alert_type", ""))
    fetch_uam_severity = argToList(params.get("fetch_uam_severity"))
    fetch_incidentStatus = params.get("fetch_incidentStatus", ["UNRESOLVED"])
    fetch_threat_incident_statuses = params.get("fetch_threat_incident_statuses", ["UNRESOLVED"])
    fetch_threat_rank = int(params.get("fetch_threat_rank", 0))
    fetch_limit = int(params.get("fetch_limit", 10))
    fetch_site_ids = params.get("fetch_site_ids", None)
    block_site_ids = argToList(params.get("block_site_ids")) or []
    mirror_direction = params.get("mirror_direction", None)

    headers = {
        "Authorization": "ApiToken " + token if token else "ApiToken",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    commands: Dict[str, Dict[str, Callable]] = {
        "common": {
            "sentinelone-get-activities": get_activities_command,
            "sentinelone-get-threats": get_threats_command,
            "sentinelone-mitigate-threat": mitigate_threat_command,
            "sentinelone-get-hash": get_hash_command,
            "sentinelone-get-white-list": get_white_list_command,
            "sentinelone-create-white-list-item": create_white_item_command,
            "sentinelone-get-sites": get_sites_command,
            "sentinelone-get-site": get_site_command,
            "sentinelone-reactivate-site": reactivate_site_command,
            "sentinelone-list-agents": list_agents_command,
            "sentinelone-get-agent": get_agent_command,
            "sentinelone-get-agent-mac": get_agent_mac_command,
            "sentinelone-get-groups": get_groups_command,
            "sentinelone-move-agent": move_agent_to_group_command,
            "sentinelone-delete-group": delete_group,
            "sentinelone-connect-agent": connect_agent_to_network,
            "sentinelone-disconnect-agent": disconnect_agent_from_network,
            "sentinelone-broadcast-message": broadcast_message,
            "sentinelone-get-events": get_events,
            "sentinelone-create-query": create_query,
            "sentinelone-get-dv-query-status": get_dv_query_status,
            "sentinelone-get-processes": get_processes,
            "sentinelone-shutdown-agent": shutdown_agents,
            "sentinelone-uninstall-agent": uninstall_agent,
            "sentinelone-expire-site": expire_site,
            "sentinelone-fetch-threat-file": fetch_threat_file,
            "sentinelone-get-installed-applications": get_installed_applications,
            "sentinelone-initiate-endpoint-scan": initiate_endpoint_scan,
            "sentinelone-abort-endpoint-scan": abort_endpoint_scan,
            "sentinelone-endpoint-fetch-logs": endpoint_fetch_logs,
            "update-remote-system": update_remote_system_command,
            "sentinelone-run-powerquery": run_powerquery,
        },
        "2.0": {
            "sentinelone-mark-as-threat": mark_as_threat_command,
            "sentinelone-resolve-threat": resolve_threat_command,
            "sentinelone-agent-processes": get_agent_processes,
        },
        "2.1": {
            "sentinelone-threat-summary": get_threat_summary_command,
            "sentinelone-threat-analysis": get_threat_analysis_command,
            "sentinelone-update-threats-verdict": update_threat_analyst_verdict,
            "sentinelone-update-alerts-verdict": update_alert_analyst_verdict,
            "sentinelone-create-star-rule": create_star_rule,
            "sentinelone-get-star-rules": get_star_rule,
            "sentinelone-update-star-rule": update_star_rule,
            "sentinelone-enable-star-rules": enable_star_rules,
            "sentinelone-disable-star-rules": disable_star_rules,
            "sentinelone-delete-star-rule": delete_star_rule,
            "sentinelone-add-hash-to-blocklist": add_hash_to_blocklist,
            "sentinelone-remove-hash-from-blocklist": remove_hash_from_blocklist,
            "sentinelone-get-blocklist": get_blocklist,
            "sentinelone-fetch-file": fetch_file,
            "sentinelone-download-fetched-file": download_fetched_file,
            "sentinelone-write-threat-note": write_threat_note,
            "sentinelone-get-threat-notes": get_threat_notes,
            "sentinelone-create-ioc": create_ioc,
            "sentinelone-create-bulk-ioc": create_bulk_ioc,
            "sentinelone-delete-ioc": delete_ioc,
            "sentinelone-get-iocs": get_iocs,
            "sentinelone-create-power-query": create_power_query,
            "sentinelone-ping-power-query": ping_power_query,
            "sentinelone-update-threats-status": update_threat_status,
            "sentinelone-update-alerts-status": update_alert_status,
            "sentinelone-get-alerts": get_alerts,
            "sentinelone-get-platform-rules": get_platform_rules,
            "sentinelone-remove-item-from-whitelist": remove_item_from_whitelist,
            "sentinelone-run-remote-script": run_remote_script_command,
            "sentinelone-get-accounts": get_accounts,
            "sentinelone-get-remote-script-task-status": get_remote_script_status,
            "sentinelone-get-remote-script-task-results": get_remote_script_results,
            "sentinelone-remote-script-automate-results": remote_script_automate_results,
            "sentinelone-get-power-query-results": get_power_query_results,
            "sentinelone-list-installed-singularity-marketplace-applications": list_installed_singu_mark_apps_command,
            "sentinelone-get-service-users": get_service_users_command,
            "sentinelone-threat-download-from-cloud": threat_download_from_cloud,
            "sentinelone-update-uam-alert-status": update_uam_alert_status,
            "sentinelone-add-uam-alert-note": add_uam_alert_note,
            "sentinelone-update-uam-alert-verdict": update_uam_alert_analyst_verdict,
            "sentinelone-get-uam-alerts-by-rule-name": get_uam_alerts_by_rule_name,
            "sentinelone-export-full-threat-timeline": export_full_threat_timeline,
            "sentinelone-export-threat-events": export_threat_events,
            "sentinelone-get-unified-exclusions": get_unified_exclusions_command,
            "sentinelone-create-unified-exclusion": create_unified_exclusion_command,
            "sentinelone-delete-unified-exclusions": delete_unified_exclusion_command,
            "sentinelone-create-firewall-rule": create_firewall_rule_command,
            "sentinelone-delete-firewall-rule": delete_firewall_rule_command,
            "sentinelone-get-alert-with-raw-indicators": get_alert_with_raw_indicators_command,
        },
        "commands_with_params": {
            "get-remote-data": get_remote_data_command,
            "get-modified-remote-data": get_modified_remote_data_command,
        },
        "commands_without_params": {
            "get-mapping-fields": get_mapping_fields_command,
        },
    }

    """ COMMANDS MANAGER / SWITCH PANEL """
    demisto.info(f"Command being called is {demisto.command()}")
    command = demisto.command()

    try:
        client = Client(
            base_url=base_url,
            verify=use_ssl,
            headers=headers,
            proxy=proxy,
            block_site_ids=block_site_ids,
        )

        if command == "test-module":
            return_results(test_module(client, params.get("isFetch"), first_fetch_time, fetch_uam_alert_type))
        elif command == "fetch-incidents":
            if fetch_type or fetch_uam_alert_type:
                fetch_dict = {
                    "fetch_type": fetch_type,
                    "fetch_limit": fetch_limit,
                    "first_fetch_time": first_fetch_time,
                    "fetch_threat_rank": fetch_threat_rank,
                    "fetch_site_ids": fetch_site_ids,
                    "fetch_incidentStatus": fetch_incidentStatus,
                    "fetch_threat_incident_statuses": fetch_threat_incident_statuses,
                    "fetch_severity": fetch_severity,
                    "fetch_uam_alert_type": fetch_uam_alert_type,
                    "fetch_uam_severity": fetch_uam_severity,
                    "mirror_direction": mirror_direction,
                }

                return_results(fetch_handler(client, fetch_dict))
            else:
                return_results("Please define what type to fetch. Alerts, Threats or UAM Alerts.")

        else:
            if command in commands["common"]:
                return_results(commands["common"][command](client, demisto.args()))
            elif command in commands[api_version]:
                return_results(commands[api_version][command](client, demisto.args()))
            elif command in commands["commands_with_params"]:
                return_results(commands["commands_with_params"][command](client, demisto.args(), params))
            elif command in commands["commands_without_params"]:
                return_results(commands["commands_without_params"][command]())
            else:
                raise NotImplementedError(f"The {command} command is not supported for API version {api_version}")

    except Exception as e:
        demisto.error(traceback.format_exc())  # print the traceback
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}")


if __name__ in ["__main__", "builtin", "builtins"]:
    main()
