The script checks a list of vendors in KOAT for vulnerability and exploitation conversation, compares each with its baseline, and adds a cited summary for the vendors that are spiking. Built for a scheduled daily watch.

## Script Data

---

| **Name** | **Description** |
| --- | --- |
| Script Type | python |
| Docker Image | demisto/python3:3.12.14.13495286 |
| Cortex Version | 8.13.0 |

## Inputs

---

| **Argument Name** | **Description** | **Default** | **Required** |
| --- | --- | --- | --- |
| vendors | A comma-separated list of vendors to watch, for example Citrix,Fortinet,Microsoft. |  | Yes |
| lookback_days | Recent window in days (1-31). | 1 | No |
| baseline_days | Baseline window in days before the recent window (1-31). | 14 | No |
| spike_threshold | Recent/baseline daily-rate ratio (above 1) at or above which a vendor is a Spike. | 3 | No |
| max_summaries | How many spiking vendors get a cited summary (each takes about 30 seconds). | 2 | No |
| terms | Lucene query terms ANDed with each vendor, used as is (not escaped). Defaults to vulnerability and exploitation terms. Do not fill this from untrusted data. |  | No |

## Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| KOAT.Watch.Checked | Vendors checked, including any that failed. | number |
| KOAT.Watch.SpikeCount | Vendors whose conversation is a Spike. | number |
| KOAT.Watch.Spiking | Names of the spiking vendors. | unknown |
| KOAT.Watch.ErrorCount | Vendors that could not be checked (the KOAT call failed). | number |
| KOAT.Watch.Failed | Names of the vendors that could not be checked. | unknown |
| KOAT.Watch.Results | Per-vendor level and counts, most urgent first. | unknown |
| KOAT.Watch.Report | Markdown report with a table and cited summaries for spiking vendors. The summaries are untrusted text from the web. | string |
