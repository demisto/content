import hmac
import os
import secrets
import ssl
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from tempfile import NamedTemporaryFile

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from CommonServerUserPython import *  # noqa

TOKEN_BYTES = 32


def secure_equals(provided: str | None, expected: str | None) -> bool:
    """
    Constant-time comparison of a secret received from a client with the expected secret.
    Empty or missing values on either side never match.

    Args:
        provided (str | None): The value sent by the client.
        expected (str | None): The value issued or configured on this side.
    Returns:
        bool: True only if both values are non-empty and equal.
    """
    if not provided or not expected:
        return False
    return hmac.compare_digest(str(provided).encode("utf-8"), str(expected).encode("utf-8"))


class PingCastleHTTPServer(BaseHTTPRequestHandler):
    # Empty until PingCastle logs in successfully. An empty token never authorizes a report.
    token = ""
    report = ""

    def _set_response(self, code, content_type):
        self.send_response(code)
        self.send_header("Content-type", content_type)
        self.end_headers()

    def do_GET(self):
        """
        Handle GET requests. This server does not accept GET requests.
        """
        self._set_response(400, "text/html")
        self.wfile.write(b"no GET requests")

    def do_POST(self):
        """
        Handle POST requests - Login and SendReport
        """
        try:
            content_length = int(self.headers.get("Content-Length"))  # type: ignore[arg-type]
            post_data = self.rfile.read(content_length)
            try:
                request_json = json.loads(post_data)
                if self.path == "/api/Agent/Login":
                    self._handle_login(request_json)

                elif self.path == "/api/Agent/SendReport":
                    self._handle_send_report(request_json)

                else:
                    self._set_response(404, "text/html")
                    self.wfile.write(b"no such url")

            except json.JSONDecodeError:
                self._set_response(400, "text/html")
                self.wfile.write(b"invalid format")
        except Exception:
            demisto.error(traceback.format_exc())

    def _handle_send_report(self, request_json: dict):
        """
        Handle receiving a report from PingCastle making sure the token used is the token issued by this server.
        Args:
            request_json (dict): The JSON sent in the request.
        """
        provided_token = self.headers.get("Authorization")
        if not provided_token:
            self._set_response(400, "text/html")
            self.wfile.write(b"missing token")
            return

        if not secure_equals(provided_token, PingCastleHTTPServer.token):
            self._set_response(401, "text/html")
            self.wfile.write(b"Invalid Token")
            return

        if request_json.get("xmlReport") is None:
            self._set_response(400, "text/html")
            self.wfile.write(b"missing xmlReport")
            return

        self._set_report_context(request_json)
        self._create_incident(request_json)
        self._set_response(200, "text/html")

    def _create_incident(self, request_json: dict):
        """
        Create an Incident from a report sent by PingCastle.
        Args:
            request_json (dict): The JSON sent in the request.
        """
        incident = {
            "name": "PingCastle-report",
            "occurred": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "rawJSON": json.dumps(request_json),
        }
        demisto.createIncidents([incident])

    def _set_report_context(self, request_json: dict):
        """
        Store the report in the integration context so that it may be retrieved by the get-report command.
        Args:
            request_json (dict): The JSON sent in the request.
        """
        context: dict = get_integration_context()
        context["report"] = request_json.get("xmlReport")
        set_integration_context(context)

    def _handle_login(self, request_json):
        """
        Handle receiving a login request from PingCastle making sure the API Key is the one set in this integration.
        Args:
            request_json (dict): The JSON sent in the request.
        """
        provided_api_key = request_json.get("apikey")
        if not provided_api_key:
            self._set_response(400, "text/html")
            self.wfile.write(b"missing api key")
            return

        if not secure_equals(provided_api_key, demisto.params().get("apikey")):
            self._set_response(401, "text/html")
            self.wfile.write(b"Invalid API key")
            return

        PingCastleHTTPServer.token = secrets.token_hex(TOKEN_BYTES)
        self._set_response(200, "text/html")
        self.wfile.write(PingCastleHTTPServer.token.encode("utf-8"))


def write_temp_file(content: str) -> str:
    """
    Write content to a named temporary file and return its path. The caller is responsible for deleting it.
    """
    with NamedTemporaryFile(mode="w", delete=False) as temp_file:
        temp_file.write(content)
        return temp_file.name


def build_ssl_context(certificate: str, private_key: str) -> ssl.SSLContext:
    """
    Build a server-side TLS context (TLS 1.2 or later) from PEM certificate and private key strings.

    Args:
        certificate (str): The PEM encoded certificate.
        private_key (str): The PEM encoded private key.
    Returns:
        ssl.SSLContext: The server TLS context.
    """
    certificate_path = write_temp_file(certificate)
    private_key_path = write_temp_file(private_key)
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=certificate_path, keyfile=private_key_path)
        return context
    finally:
        os.remove(certificate_path)
        os.remove(private_key_path)


def get_tls_params(params: dict) -> tuple[str, str]:
    """
    Return the certificate and private key parameters, as empty strings when not configured.
    """
    return params.get("certificate") or "", params.get("private_key") or ""


def listen_for_reports(params):
    """
    long-running-execution command: listen forever for reports sent by PingCastle
    Args:
        params (dict): A dictionary of the arguments to the integration
    """
    certificate, private_key = get_tls_params(params)
    port = int(params.get("longRunningPort"))

    while True:
        listener = None
        try:
            listener = HTTPServer(("", port), PingCastleHTTPServer)
            if certificate and private_key:
                ssl_context = build_ssl_context(certificate, private_key)
                listener.socket = ssl_context.wrap_socket(listener.socket, server_side=True)

            listener.serve_forever()
        except Exception:
            demisto.error(traceback.format_exc())
            if listener:
                listener.server_close()
            time.sleep(1)


def get_report_command(args: dict):
    """
    pingcastle-get-report command: Returns the last report sent by PingCastle
    Args:
        args (dict): A dict object containing the arguments for this command
    """
    delete_report = args.get("delete_report") == "Yes"
    context = get_integration_context()
    report = context.get("report")
    if report is None:
        return "No report available"

    if delete_report:
        context.pop("report")
        set_integration_context(context)

    return CommandResults(outputs_prefix="PingCastle.Report", outputs={"report": report}, raw_response=report)


def test_module(params: dict) -> str:
    """
    Returning 'ok' indicates that the integration works like it is supposed to.
    When a certificate and private key are configured, this test verifies they can be loaded into a TLS context.

    Args:
        params (dict): The integration parameters
    Returns:
        'ok' if test passed, anything else will fail the test.
    """
    certificate, private_key = get_tls_params(params)
    if not certificate and not private_key:
        return "ok"

    if not (certificate and private_key):
        return "Both a certificate and a private key are required for HTTPS."

    try:
        build_ssl_context(certificate, private_key)
        return "ok"

    except ssl.SSLError as e:
        if e.reason == "KEY_VALUES_MISMATCH":
            return "Private and Public keys do not match"
        return f"Failed to load the certificate and private key: {e!r}"

    except Exception as e:
        return f"Test failed with the following error: {e!r}"


def main() -> None:
    """main function, parses params and runs command functions"""

    params = demisto.params()
    command = demisto.command()
    args = demisto.args()

    demisto.debug(f"Command being called is {demisto.command()}")
    try:
        if command == "test-module":
            return_results(test_module(params))

        elif command == "long-running-execution":
            listen_for_reports(params)

        elif command == "pingcastle-get-report":
            return_results(get_report_command(args))

    # Log exceptions and return errors
    except Exception as e:
        demisto.error(traceback.format_exc())  # print the traceback
        return_error(f"Failed to execute {demisto.command()} command.\nError:\n{e!s}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
