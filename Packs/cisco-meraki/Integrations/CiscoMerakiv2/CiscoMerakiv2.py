import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from CiscoMerakiApiModule import *


def main() -> None:
    run_cisco_meraki_v2_integration()


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
