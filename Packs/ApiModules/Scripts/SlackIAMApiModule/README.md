Common Slack IAM logic, shared by the `Slack_IAM` integration and the `SlackIAMStandardConnector` integration.

To use it, import the `SlackIAMApiModule` and call its entry point.

```python
from SlackIAMApiModule import *  # noqa: E402


def main():
    run_slack_iam_integration()


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
```
