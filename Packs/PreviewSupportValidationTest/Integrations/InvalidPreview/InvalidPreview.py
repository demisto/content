import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401


def main():
    command = demisto.command()
    if command == "test-module":
        return_results("ok")
    elif command == "invalid-preview-hello":
        return_results("hello")
    else:
        raise NotImplementedError(f"Command {command} is not implemented")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
