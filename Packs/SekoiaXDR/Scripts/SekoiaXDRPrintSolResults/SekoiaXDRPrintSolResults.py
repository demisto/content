import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401


def get_sol_results(alert_short_id: str) -> str:
    """Return the SOL results of an alert as a markdown table, or a message if there are none."""
    try:
        results: dict = execute_command("sekoia-xdr-get-alert-sol-results", {"id": alert_short_id})  # type: ignore
    except Exception as e:
        return_error(f"Failed to get the SOL results: {str(e)}")

    items = results.get("items")
    if items:
        return tableToMarkdown(f"SOL results ({len(items)} of {results.get('total')} rows):", items)
    if results.get("all_results_deleted"):
        return "### The SOL results of this alert have expired."
    return "### {{color:green}}(There are no SOL results related to this alert.)"


def main():
    alert_short_id = demisto.incident().get("CustomFields", {}).get("alertid")
    return_results(CommandResults(readable_output=get_sol_results(alert_short_id)))


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
