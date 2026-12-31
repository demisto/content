from CommonServerPython import *  # noqa: F401

from GitHubApiModule import *  # noqa: E402


def main() -> None:  # pragma: no cover
    run_github_audit_log_collector()


from CommonServerUserPython import *  # noqa: E402  # pylint: disable=wrong-import-position

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
