Common Slack Event Collector logic, shared by the `SlackEventCollector` integration and the `SlackEventCollectorStandardConnector` integration.

To use it, import the `SlackEventCollectorApiModule` and call its entry point.

```python
from SlackEventCollectorApiModule import *  # noqa: E402


def main():
    run_slack_event_collector_integration()


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
```
