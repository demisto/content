Creates the indicators of a Group-IB Attack Surface Management incident.

The integration instance fills **GIB ASM Indicator Data** on every fetched record with the indicators of the types selected in **Create indicators**: a CVE indicator for each CVE ID of a vulnerability issue or a software asset, and a Domain indicator for a look-alike domain. The automation creates each of them with `createNewIndicator` and links it to the incident (`relatedIncidents`), with **Group-IB Attack Surface Management** as its source and the tags `Group-IB ASM` and `Group-IB ASM: COMPANY_NAME`.

- A CVE indicator takes no verdict. Its description names the software the CVE was found in and the number of known exploits when ASM has one. It names no company, host, port or software version, since one CVE indicator stands for every place the CVE is found; each linked incident names them. **CVE Description** and **CVSS** are left to a CVE source enabled on the tenant: the **Group-IB ASM - Issue Triage** playbook, which runs on a new incident only when the postprocessing playbook's `RunTriagePlaybook` input is `true`, runs **CVE Enrichment - Generic v2** on the CVE IDs of a vulnerability issue, and that playbook fills **CVE Description** and the published date through IBM X-Force Exchange. No pack playbook enriches the CVE indicators of a software asset.
- A look-alike domain also takes the tag `Group-IB ASM look-alike domain` and the verdict that **Look-alike domain verdict** names: none by default, or Suspicious or Malicious. Its description lists what ASM observed of the domain and says that the domain is someone else's registration: without a verdict, one to monitor and correlate on rather than block; with a verdict, that the verdict comes from **Look-alike domain verdict**, not from a finding about the domain. Its **Domain Name**, **Registrar Name** and creation and expiration dates come from the record, and its registrant name only when **Mask registrant data** leaves look-alike domains unmasked. It takes no last-seen date from the record's last-seen time: every ASM scan restamps every look-alike domain it covers, so that time says when ASM last scanned, not when the domain was last seen.
- When **Relate indicators to affected assets** is enabled, each CVE indicator is related (`related-to`) to the host it was found on, and each look-alike domain impersonates (`impersonates`) the company domain it resembles. The automation searches for that host or domain and creates it as an indicator without a verdict when none exists yet, then returns the relationships in a War Room entry of its own, with **Group-IB Attack Surface Management** as their source and the indicator's first and last seen dates; the server saves them from that entry. A host or domain that cannot be created is named in the indicator's `error`, and its relationship is not sent.

The indicators are created whether or not the incident type extracts indicators from the incident's fields. Where both run, they describe the same CVE IDs and domains, and the automation adds the attributes.

Each run replaces `GIBASM.Indicator` in the incident's context with its own outcomes, and a run that finds no indicator data leaves it empty, so a playbook task that reads it after the automation sees that run's outcomes only.

The `Group-IB ASM - Incident Postprocessing` playbook, which every Group-IB ASM incident type runs when an incident is created, runs the automation first when the incident holds **GIB ASM Indicator Data**; the look-alike branch of `Group-IB ASM - New Asset Confirmation` runs it again before it reads the result.

## Script Data

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | indicators |
| Cortex XSOAR Version | 6.10.0 |

## Inputs

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| indicator_data | The JSON list of indicators to create instead of the incident's GIB ASM Indicator Data, in the form that field holds. An entry's `tags` may be a list or a string, one value or comma-separated. A single JSON object instead of a list is refused with `indicator_data must be a JSON list of indicator objects, not a single object` as the reason. | Optional |

## Outputs

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| GIBASM.Indicator.value | String | The indicator value. |
| GIBASM.Indicator.type | String | The indicator type \(CVE or Domain\). |
| GIBASM.Indicator.created | Boolean | Whether the indicator was created and linked to the incident. |
| GIBASM.Indicator.relationships | Number | The number of relationships of the indicator the automation sent for the server to save. |
| GIBASM.Indicator.error | String | The reason why the indicator was not created, why the host or domain of one of its relationships was not created and the relationship not sent, or that the entry's `relationships` were not a list (the indicator is still created, no relationship is sent); empty when the indicator and all its relationships were created and sent. |

## Script Examples

### Example command

```!GIBASMCreateIndicators```

An incident of a look-alike domain, on an instance with **Relate indicators to affected assets** enabled.

### Context Example

```json
{
    "GIBASM": {
        "Indicator": [
            {
                "created": true,
                "error": "",
                "relationships": 1,
                "type": "Domain",
                "value": "example-anon1.example"
            }
        ]
    }
}
```

### Human Readable Output

>Created 1 of 1 indicators and linked them to this incident, and sent 1 relationship(s) for the server to save.
>
>### Group-IB ASM indicators
>
>|value|type|created|relationships|
>|---|---|---|---|
>| example-anon1.example | Domain | true | 1 |

The relationships follow in an entry of their own:

>Sent 1 relationship(s) between this incident's indicators and the hosts and domains they concern, for the server to save.
