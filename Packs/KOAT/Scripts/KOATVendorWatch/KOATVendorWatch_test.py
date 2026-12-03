import demistomock as demisto
import pytest
from CommonServerPython import DemistoException

import KOATVendorWatch as W

DATA = {
    "Citrix": {"Level": "Spike", "RecentCount": 200, "BaselineCount": 5, "RatioText": "20.0x baseline"},
    "Fortinet": {"Level": "Normal", "RecentCount": 12, "BaselineCount": 150, "RatioText": "1.0x baseline"},
    "Ivanti": {"Level": "Spike", "RecentCount": 40, "BaselineCount": 0, "RatioText": "new topic, no baseline"},
    "Microsoft": {"Level": "Elevated", "RecentCount": 90, "BaselineCount": 600, "RatioText": "2.1x baseline"},
}


def fake_execute(command, args):
    if command == "koat-chatter-check":
        vendor = args["query"].split('"')[1]
        if vendor == "Broken":
            return [{"Type": 4, "Contents": "server down"}]
        # real entries key the context with a key-field expression
        return [{"Type": 1, "EntryContext": {"KOAT.Chatter(val.Query && val.Query == obj.Query)": DATA[vendor]}}]
    return [
        {
            "Type": 1,
            "EntryContext": {"KOAT.Summary(val.Query && val.Query == obj.Query)": {"Text": "summary of " + args["query"]}},
        }
    ]


def run(vendors, max_summaries=2):
    return W.vendor_watch(fake_execute, vendors, W.DEFAULT_TERMS, 1, 14, 3, max_summaries)


def test_sorted_most_urgent_first_and_counts():
    out = run(["Fortinet", "Microsoft", "Citrix", "Ivanti"])
    assert [r["Vendor"] for r in out["Results"]] == ["Citrix", "Ivanti", "Microsoft", "Fortinet"]
    assert out["SpikeCount"] == 2
    assert out["Spiking"] == ["Citrix", "Ivanti"]
    assert out["Checked"] == 4


def test_summaries_only_for_spiking_and_limited():
    out = run(["Fortinet", "Citrix", "Ivanti"], max_summaries=1)
    assert "## Citrix: what is being said" in out["Report"]
    assert "Ivanti: what is being said" not in out["Report"]
    assert "Fortinet: what is being said" not in out["Report"]


def test_no_spike_means_no_summaries():
    out = run(["Fortinet", "Microsoft"])
    assert out["SpikeCount"] == 0
    assert "what is being said" not in out["Report"]


def test_error_vendor_is_reported_not_fatal():
    DATA["Broken"] = {}
    out = run(["Broken", "Citrix"])
    broken = next(r for r in out["Results"] if r["Vendor"] == "Broken")
    assert broken["Level"] == "Error"
    assert "server down" in broken["RatioText"]
    assert out["Spiking"] == ["Citrix"]


def test_context_value_handles_keys_and_lists():
    assert W.context_value([{"EntryContext": {"KOAT.Chatter(val.x)": [{"a": 1}]}}], "KOAT.Chatter") == {"a": 1}
    assert W.context_value([{"EntryContext": {"Other": {"a": 1}}}], "KOAT.Chatter") is None


def test_quote_in_vendor_name_cannot_end_the_phrase():
    seen = []

    def execute(command, args):
        seen.append(args["query"])
        return [{"Type": 4, "Contents": "x"}]

    W.watch_vendor(execute, 'Ac"me', W.DEFAULT_TERMS, 1, 14, 3)
    assert seen[0].startswith('"Ac\\"me" AND ')


def test_failed_vendors_are_counted_and_named():
    DATA["Broken"] = {}
    out = run(["Broken", "Fortinet"])
    assert (out["ErrorCount"], out["Failed"], out["Checked"], out["SpikeCount"]) == (1, ["Broken"], 2, 0)
    assert run(["Fortinet"])["ErrorCount"] == 0


def test_number_arg():
    assert W.number_arg({}, "lookback_days", 1, 1, 31) == 1
    assert W.number_arg({"lookback_days": "31"}, "lookback_days", 1, 1, 31) == 31
    assert W.number_arg({"max_summaries": "0"}, "max_summaries", 2, 0) == 0  # 0 means no summaries, not the default
    assert W.number_arg({"spike_threshold": "2.5"}, "spike_threshold", 3.0, 1.01, whole=False) == 2.5
    for name, bad, low, high in (
        ("lookback_days", "0", 1, 31),
        ("lookback_days", "32", 1, 31),
        ("lookback_days", "1.5", 1, 31),
        ("lookback_days", "abc", 1, 31),
        ("max_summaries", "-1", 0, None),
    ):
        with pytest.raises(DemistoException, match=name):
            W.number_arg({name: bad}, name, 1, low, high)
    with pytest.raises(DemistoException, match="spike_threshold"):
        W.number_arg({"spike_threshold": "1"}, "spike_threshold", 3.0, 1.01, whole=False)


def test_main_runs_the_watch_with_the_arguments(monkeypatch):
    seen = []
    args = {"vendors": "Citrix, Fortinet", "lookback_days": "2", "max_summaries": "0"}
    monkeypatch.setattr(demisto, "args", lambda: args)
    monkeypatch.setattr(demisto, "executeCommand", fake_execute)
    monkeypatch.setattr(W, "return_results", seen.append)
    W.main()
    out = seen[0].outputs
    assert (out["Checked"], out["SpikeCount"]) == (2, 1)
    assert "what is being said" not in out["Report"]  # max_summaries=0
    assert seen[0].outputs_prefix == "KOAT.Watch"


def test_main_requires_vendors(monkeypatch):
    monkeypatch.setattr(demisto, "args", lambda: {"vendors": " , "})
    with pytest.raises(DemistoException, match="vendors is required"):
        W.run()


def test_main_turns_an_error_into_return_error(monkeypatch):
    errors = []
    monkeypatch.setattr(demisto, "args", lambda: {"vendors": " , "})
    monkeypatch.setattr(W, "return_error", errors.append)
    W.main()
    assert "vendors is required" in errors[0]
