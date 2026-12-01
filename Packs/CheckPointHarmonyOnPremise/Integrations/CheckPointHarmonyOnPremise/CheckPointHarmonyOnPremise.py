import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
import json
import re
import time
import traceback
import uuid
from datetime import datetime, timedelta, timezone

""" CONSTANTS """
FRONT_VERSION = "2602.2.0"
DEFAULT_FRONT_BUNDLE = "20648489"
DEFAULT_BRANCH = "master"
TOKEN_REFRESH_MARGIN_MS = 30000

LOGIN_PATH = "/webmgmt/api/v2/session/v1/login"
GRAPHQL_PATH = "/webmgmt/graphql/"

# iocType value di filter GraphQL Harmony
IOC_TYPES = {
    "MD5": "MD5",
    "SHA1": "SHA1",
    "IP": "IP",
    "URL": "URL",
    "DOMAIN": "Domain",  # case-sensitive di sisi Harmony
}

# Query CHECK (hasil capture getIocsPageable)
CHECK_OPERATION = "getIocsPageable"
CHECK_QUERY = (
    "query getIocsPageable($filter: String, $page: Int, $size: Int, $sort: [SortInput]) {\n"
    "  getIocsPageable(filter: $filter, page: $page, size: $size, sort: $sort) {\n"
    "    content {\n      id\n      type\n      value\n      modifiedOn\n      comment\n      __typename\n    }\n"
    "    total\n    __typename\n  }\n}"
)

# Mutation SAVE (hasil capture saveIocChangesJob)
SAVE_OPERATION = "saveIocChangesJob"
SAVE_QUERY = "mutation saveIocChangesJob($changes: IocChangesInput) {\n  saveIocChangesJob(changes: $changes)\n}"

# Verifikasi setelah save (job di server berjalan async)
VERIFY_RETRIES = 3
VERIFY_DELAY_SECONDS = 2


""" ERRORS """


class HarmonyHTTPError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def raw_error_handler(res):
    raise HarmonyHTTPError(res.status_code, f"HTTP {res.status_code} {res.reason}: {res.text}")


""" CLIENT CLASS """


class Client(BaseClient):
    def __init__(self, host: str, username: str, password: str, front_bundle: str, branch_name: str, verify: bool, proxy: bool):
        super().__init__(base_url=f"https://{host}", verify=verify, proxy=proxy)
        self.host = host
        self.username = username
        self.password = password
        self.front_bundle = front_bundle
        self.branch_name = branch_name

    def build_headers(self, request_id: str, session_id: str, token: str = "") -> dict:
        headers = {
            "Accept": "*/*",
            "Content-Type": "application/json",
            "Origin": f"https://{self.host}",
            "Referer": f"https://{self.host}/endpoint/",
            "x-app-name": "epsPlatform",
            "x-mgmt-front-version": FRONT_VERSION,
            "x-mgmt-request-id": request_id,
            "x-mgmt-session-id": session_id,
        }
        if token:
            headers["token"] = token
        return headers

    def login(self) -> dict:
        # Session ID dibuat di sisi client (UUID), server hanya mengembalikan token.
        session_id = str(uuid.uuid4())
        request_id = str(uuid.uuid4())

        headers = self.build_headers(request_id, session_id)
        headers["x-mgmt-operation"] = "login"
        headers["x-mgmt-portal-job"] = "true"

        data = self._http_request(
            method="POST",
            url_suffix=LOGIN_PATH,
            params={"operationName": "login", "requestId": f"{request_id}-1"},
            headers=headers,
            json_data={
                "type": "PREMISE",
                "branchName": self.branch_name,
                "frontBundle": self.front_bundle,
                "user": self.username,
                "password": self.password,
            },
            error_handler=raw_error_handler,
            retries=3,
            status_list_to_retry=[502, 503, 504],
            backoff_factor=1,
        )

        details = data["loginDetails"]
        server_info = details.get("serverVersionInfo") or {}

        return {
            "host": self.host,
            "token": details["token"],
            "session_id": session_id,
            "expires_ms": int(details["expirationUtcEpoch"]),
            "server_version": server_info.get("majorVersion", ""),
            "is_read_only": details.get("isReadOnly"),
        }

    def graphql(self, auth: dict, operation: str, query: str, variables: dict) -> dict:
        request_id = str(uuid.uuid4())

        return self._http_request(
            method="POST",
            url_suffix=GRAPHQL_PATH,
            params={"operationName": operation, "requestId": f"{request_id}-1"},
            headers=self.build_headers(request_id, auth["session_id"], auth["token"]),
            json_data={"operationName": operation, "variables": variables, "query": query},
            error_handler=raw_error_handler,
            retries=3,
            status_list_to_retry=[502, 503, 504],
            backoff_factor=1,
        )


""" HELPER FUNCTIONS """


def get_auth(client: Client, force: bool = False) -> dict:
    """Pakai token cache di integration context, login ulang kalau hampir/sudah expired."""
    ctx = demisto.getIntegrationContext() or {}
    now_ms = int(time.time() * 1000)

    if (
        not force
        and ctx.get("token")
        and ctx.get("host") == client.host
        and int(ctx.get("expires_ms", 0)) - now_ms > TOKEN_REFRESH_MARGIN_MS
    ):
        return ctx

    auth = client.login()
    demisto.setIntegrationContext(auth)
    return auth


def graphql_call(client: Client, operation: str, query: str, variables: dict) -> dict:
    for attempt in (1, 2):
        auth = get_auth(client, force=(attempt == 2))

        try:
            data = client.graphql(auth, operation, query, variables)
        except HarmonyHTTPError as e:
            # Token ditolak -> login ulang sekali, lalu coba lagi
            if e.status_code in (401, 403) and attempt == 1:
                continue
            raise

        if data.get("errors"):
            raise Exception(json.dumps(data["errors"]))

        return data

    return {}


def normalize(ioc_type: str, value: str) -> str:
    value = value.strip()
    if ioc_type in ("MD5", "SHA1", "DOMAIN"):
        value = value.lower()
    return value


def expiry_info(expires_ms: int) -> dict:
    """Waktu expired dalam UTC, WIB (UTC+7) dan sisa waktu dari sekarang."""
    wib = timezone(timedelta(hours=7))
    remaining = max(0, (expires_ms - int(time.time() * 1000)) // 1000)
    expires_dt = datetime.fromtimestamp(expires_ms / 1000, tz=timezone.utc)

    return {
        "ExpiresAt": expires_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "ExpiresAtWIB": expires_dt.astimezone(wib).strftime("%Y-%m-%d %H:%M:%S WIB"),
        "ExpiresIn": f"{remaining // 60}m {remaining % 60}s",
        "ExpiresInSeconds": remaining,
    }


def now_iso() -> str:
    dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def save_iocs(client: Client, ioc_type: str, values: list, comment: str) -> str:
    """Create banyak IOC (satu tipe) dalam satu saveIocChangesJob. Return job id."""
    changes = {
        "create": [
            {
                "id": str(uuid.uuid4()),
                "type": IOC_TYPES[ioc_type],
                "value": value,
                "comment": comment,
                "modifiedOn": now_iso(),
            }
            for value in values
        ],
        "update": [],
        "delete": {"isDeleteAll": False, "filter": ""},
    }

    data = graphql_call(client, SAVE_OPERATION, SAVE_QUERY, {"changes": changes})
    return data["data"]["saveIocChangesJob"]


def search_iocs(client: Client, ioc_type: str, value: str) -> list:
    data = graphql_call(
        client,
        CHECK_OPERATION,
        CHECK_QUERY,
        {"filter": f"iocValue~{value} && iocType:{IOC_TYPES[ioc_type]}"},
    )
    return (data.get("data", {}).get("getIocsPageable") or {}).get("content") or []


def exact_matches(items: list, value: str) -> list:
    # Operator "~" itu contains, jadi hasil dicek exact match.
    return [i for i in items if str(i.get("value", "")).strip().lower() == value.lower()]


""" COMMAND FUNCTIONS """


def login_command(client: Client, args: dict) -> CommandResults:
    auth = get_auth(client, force=argToBoolean(args.get("force_new", "false")))

    outputs = {
        "Host": auth["host"],
        "SessionID": auth["session_id"],
        "Token": auth["token"],
        **expiry_info(auth["expires_ms"]),
        "ExpiresAtEpochMs": auth["expires_ms"],
        "ServerVersion": auth.get("server_version", ""),
        "IsReadOnly": auth.get("is_read_only"),
    }

    # Epoch cuma ada di context, tidak ditampilkan di tabel
    readable = {k: v for k, v in outputs.items() if k not in ("ExpiresAtEpochMs", "ExpiresInSeconds")}

    return CommandResults(
        readable_output=tableToMarkdown("Harmony Endpoint Session", readable),
        outputs_prefix="CheckpointHarmony.Auth",
        outputs_key_field="Host",
        outputs=outputs,
    )


def ioc_search_command(client: Client, args: dict) -> CommandResults:
    ioc_type = args["ioc_type"].strip().upper()
    value = normalize(ioc_type, args["ioc_value"])
    exact = argToBoolean(args.get("exact_match", "true"))

    items = search_iocs(client, ioc_type, value)
    if exact:
        items = exact_matches(items, value)

    outputs = [
        {
            "Id": i.get("id"),
            "Type": i.get("type"),
            "Value": i.get("value"),
            "ModifiedOn": i.get("modifiedOn"),
            "Comment": i.get("comment"),
        }
        for i in items
    ]

    return CommandResults(
        readable_output=tableToMarkdown("Harmony IOC Search", outputs, removeNull=True),
        outputs_prefix="CheckpointHarmony.IOC",
        outputs_key_field="Id",
        outputs=outputs,
        raw_response=items,
    )


def ioc_add_command(client: Client, args: dict) -> CommandResults:
    ioc_type = args["ioc_type"].strip().upper()
    values = list(dict.fromkeys(normalize(ioc_type, v) for v in argToList(args["ioc_value"])))
    comment = args.get("comment") or "Pushed from Cortex XSOAR"
    skip_check = argToBoolean(args.get("skip_check", "false"))
    verify = argToBoolean(args.get("verify", "true"))

    rows = []
    new_values = []

    for value in values:
        if not skip_check and exact_matches(search_iocs(client, ioc_type, value), value):
            rows.append({"Type": IOC_TYPES[ioc_type], "Value": value, "Status": "EXIST", "JobId": ""})
        else:
            new_values.append(value)

    if new_values:
        job_id = save_iocs(client, ioc_type, new_values, comment)
        pending = set(new_values)

        if verify:
            for _ in range(VERIFY_RETRIES):
                time.sleep(VERIFY_DELAY_SECONDS)
                pending = {v for v in pending if not exact_matches(search_iocs(client, ioc_type, v), v)}
                if not pending:
                    break

        for value in new_values:
            status = "ADDED" if verify and value not in pending else "SUBMITTED"
            rows.append({"Type": IOC_TYPES[ioc_type], "Value": value, "Status": status, "JobId": job_id})

    return CommandResults(
        readable_output=tableToMarkdown("Harmony IOC Add", rows),
        outputs_prefix="CheckpointHarmony.IOCResult",
        outputs_key_field="Value",
        outputs=rows,
    )


""" MAIN FUNCTION """


def main() -> None:
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    try:
        credentials = params.get("credentials") or {}
        host = re.sub(r"^https?://", "", params["host"].strip()).rstrip("/")

        client = Client(
            host=host,
            username=credentials.get("identifier"),
            password=credentials.get("password"),
            front_bundle=params.get("front_bundle") or DEFAULT_FRONT_BUNDLE,
            branch_name=params.get("branch_name") or DEFAULT_BRANCH,
            verify=not params.get("insecure", False),
            proxy=params.get("proxy", False),
        )

        demisto.debug(f"Command being called is {command}")

        if command == "test-module":
            get_auth(client, force=True)
            return_results("ok")

        elif command == "checkpoint-harmony-login":
            return_results(login_command(client, args))

        elif command == "checkpoint-harmony-ioc-search":
            return_results(ioc_search_command(client, args))

        elif command == "checkpoint-harmony-ioc-add":
            return_results(ioc_add_command(client, args))

        else:
            raise NotImplementedError(command)

    except Exception:
        return_error(traceback.format_exc())


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
