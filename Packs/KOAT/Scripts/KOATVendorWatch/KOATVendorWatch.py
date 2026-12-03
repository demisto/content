import math

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

BRAND = "KOATMCP"
DEFAULT_TERMS = "(CVE OR zero-day OR exploit OR vulnerability OR patch)"
LEVEL_ORDER = {"Spike": 0, "Elevated": 1, "Normal": 2, "None": 3, "Error": 4}


def context_value(entries, prefix):
    """First dict stored under a context key starting with `prefix` in command entries."""
    for entry in entries or []:
        for key, value in (entry.get("EntryContext") or {}).items():
            if key.split("(")[0] == prefix:
                return value[0] if isinstance(value, list) and value else value
    return None


def error_text(entries):
    for entry in entries or []:
        if entry.get("Type") == 4:  # entry type error
            return str(entry.get("Contents", "error"))[:200]
    return ""


def watch_vendor(execute, vendor, terms, lookback_days, baseline_days, spike_threshold):
    quoted = vendor.replace("\\", "\\\\").replace('"', '\\"')  # keep a quote in a name from ending the phrase
    query = f'"{quoted}" AND {terms}'
    entries = execute(
        "koat-chatter-check",
        {
            "query": query,
            "lookback_days": lookback_days,
            "baseline_days": baseline_days,
            "spike_threshold": spike_threshold,
            "using-brand": BRAND,
        },
    )
    chatter = context_value(entries, "KOAT.Chatter")
    if not chatter:
        return {"Vendor": vendor, "Query": query, "Level": "Error", "RatioText": error_text(entries) or "no result"}
    return {
        "Vendor": vendor,
        "Query": query,
        "Level": chatter.get("Level", "Error"),
        "RecentCount": chatter.get("RecentCount", 0),
        "BaselineCount": chatter.get("BaselineCount", 0),
        "RatioText": chatter.get("RatioText", ""),
    }


def summarize(execute, result, lookback_days):
    entries = execute("koat-context-summary", {"query": result["Query"], "lookback_days": lookback_days, "using-brand": BRAND})
    summary = context_value(entries, "KOAT.Summary")
    return (summary or {}).get("Text") or error_text(entries) or "No summary returned."


def build_report(results, summaries, lookback_days, baseline_days):
    rows = [
        {
            "Vendor": r["Vendor"],
            "Level": r["Level"],
            "Recent": r.get("RecentCount", ""),
            "Baseline": r.get("BaselineCount", ""),
            "Change": r.get("RatioText", ""),
        }
        for r in results
    ]
    text = tableToMarkdown(
        f"KOAT vendor watch (last {lookback_days} day(s) vs {baseline_days} day baseline)",
        rows,
        headers=["Vendor", "Level", "Recent", "Baseline", "Change"],
    )
    for vendor, summary in summaries.items():
        text += f"\n\n## {vendor}: what is being said\n\n{summary}"
    return text


def vendor_watch(execute, vendors, terms, lookback_days, baseline_days, spike_threshold, max_summaries):
    results = [watch_vendor(execute, v, terms, lookback_days, baseline_days, spike_threshold) for v in vendors]
    results.sort(key=lambda r: (LEVEL_ORDER.get(r["Level"], 9), -int(r.get("RecentCount") or 0)))
    spiking = [r for r in results if r["Level"] == "Spike"]
    failed = [r["Vendor"] for r in results if r["Level"] == "Error"]
    summaries = {r["Vendor"]: summarize(execute, r, lookback_days) for r in spiking[:max_summaries]}
    return {
        "Checked": len(results),
        "SpikeCount": len(spiking),
        "Spiking": [r["Vendor"] for r in spiking],
        "ErrorCount": len(failed),
        "Failed": failed,
        "Results": results,
        "Report": build_report(results, summaries, lookback_days, baseline_days),
    }


def number_arg(args, name, default, low, high=None, whole=True):
    """A numeric argument within [low, high]; the default when it is empty. Raises a readable error otherwise."""
    raw = args.get(name)
    if raw in (None, ""):
        return default
    try:
        value = float(str(raw).strip())
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or (whole and value != int(value)) or value < low or (high is not None and value > high):
        kind = "a whole number" if whole else "a number"
        limits = f"between {low} and {high}" if high is not None else f"at least {low}"
        raise DemistoException(f"{name} must be {kind} {limits}, got {raw!r}.")
    return int(value) if whole else value


def run():
    args = demisto.args()
    vendors = [v.strip() for v in argToList(args.get("vendors")) if v and v.strip()]
    if not vendors:
        raise DemistoException("vendors is required.")
    outputs = vendor_watch(
        demisto.executeCommand,
        vendors,
        args.get("terms") or DEFAULT_TERMS,
        number_arg(args, "lookback_days", 1, 1, 31),
        number_arg(args, "baseline_days", 14, 1, 31),
        number_arg(args, "spike_threshold", 3.0, 1.01, whole=False),
        number_arg(args, "max_summaries", 2, 0),
    )
    return_results(
        CommandResults(outputs_prefix="KOAT.Watch", outputs=outputs, readable_output=outputs["Report"], raw_response=outputs)
    )


def main():
    try:
        run()
    except Exception as err:
        return_error(f"Failed to execute KOATVendorWatch. Error: {err}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
