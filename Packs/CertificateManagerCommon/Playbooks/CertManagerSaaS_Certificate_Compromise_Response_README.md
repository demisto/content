# CertManagerSaaS Certificate Compromise Response

Responds to a compromised certificate: resolves it from an indicator, enriches it, asks an approver to confirm, revokes it and, optionally, requests a replacement - all recorded on the same case. It also runs on a "CertManagerSaaS Revocation Failed" issue, where it retries a key-compromise revocation that the CA did not complete.

Revocation is gated behind an explicit approver decision because it is irreversible and immediately breaks every service still presenting the certificate; the machine installations and TLS endpoints written onto the case before the question is asked are the blast radius the approver is accepting.

A certificate that cannot be resolved is never treated as proof of absence: a malformed fingerprint comes back from the API as an ordinary empty result, indistinguishable from a deleted certificate.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

* CertManagerSaaS Certificate Request

### Integrations

* CyberArk Certificate Manager SaaS
* Next-Gen Trust Security

### Scripts

* DeleteContext
* GetErrorsFromEntry
* IsIntegrationAvailable
* Print
* SetAndHandleEmpty

### Commands

* certificate
* cmsaas-certificate-get
* cmsaas-certificate-revoke
* cmsaas-certificate-search
* ngts-certificate-get
* ngts-certificate-revoke
* ngts-certificate-search
* setIncident

## Playbook Inputs

| Name | Description | Default Value | Required |
| --- | --- | --- | --- |
| CertificateFingerprint | The SHA-1 fingerprint of the compromised certificate. Defaults to the fingerprint mapped onto a fetched issue. The natural key, and the only digest revocation accepts - prefer it over the common name. | `${incident.certmanagersaasfingerprint}` | Optional |
| CertificateCommonName | The common name to search on when no fingerprint is available. | `${incident.certmanagersaascommonname}` | Optional |
| RevocationReason | The revocation reason, passed to the command's "reason" argument. Certificate Manager SaaS accepts UNSPECIFIED, KEY_COMPROMISE, AFFILIATION_CHANGED, SUPERSEDED and CESSATION_OF_OPERATION. Other RFC 5280 reasons are rejected by the API. | `KEY_COMPROMISE` | Optional |
| RevocationComment | Free text stored with the revocation, passed to the command's "comment" argument. Carries the Cortex case identifier so the action is traceable from Certificate Manager SaaS back to Cortex. The Next-Gen Trust Security gateway's web filter rejects some wordings (for example "Revoked in Cortex case 123"), so test a changed comment before relying on it. | `Revoked by Cortex (case ${incident.id})` | Optional |
| AutoRequestReplacement | Whether to request a replacement certificate after a successful revocation. When true, the revoke question says that Revoke also requests a replacement. | `false` | Optional |
| RevokeApproverRole | The Cortex role that answers the "Revoke this certificate?" question, for example Certificate Approvers. Only the assignee can complete the question. When empty, it goes to the case owner. Set it when the playbook starts automatically: a new issue has no owner yet, so without a role nobody is assigned and anyone who can open the case can answer. |  | Optional |
| ApplicationID | The identifier of the Certificate Manager SaaS application the replacement certificate is requested for. Required for Certificate Manager SaaS; not used by Next-Gen Trust Security. |  | Optional |
| CertificateIssuingTemplateID | The identifier of the Certificate Manager SaaS issuing template the replacement is issued under. Required by the request sub-playbook. |  | Optional |

## Playbook Outputs

| Path | Description | Type |
| --- | --- | --- |
| CertManagerSaaS.Certificate.Fingerprint | The fingerprint of the certificate that was acted on. | string |
| CertManagerSaaS.Certificate.Status | The Certificate Manager SaaS status of the certificate after revocation. | string |
| CertManagerSaaS.CertificateRequest.Succeeded | Whether a replacement certificate was issued. | boolean |
| CertManagerSaaS.CertificateRequest.ID | The identifier of the replacement certificate request. | string |

## What this playbook does

It revokes a compromised certificate and requests a replacement, with both results recorded on
the same case.

1. Check that at least one of the two integrations is enabled. If neither is, say so and stop.
2. Resolve the certificate in every enabled integration. A fingerprint gets an exact lookup;
   anything else falls back to a common-name search, and only certificates whose common name
   matches exactly (ignoring case) are kept. Fingerprint is the natural key - the certificate
   identifier is not filterable upstream. If nothing is found, say so and stop.
3. Enrich the indicator with the `certificate` reputation command.
4. Write the certificate, its owning application, its machine installations and its TLS endpoints
   onto the case.
5. Offer revocation only when exactly one certificate was resolved. Several matches - for example
   a renewed certificate that shares the common name - stop here with a note to re-run with the
   exact fingerprint.
6. Ask the approver to confirm revocation: the question is assigned to `RevokeApproverRole`, or to
   the case owner when the input is empty, and only that assignee can answer it. When
   `AutoRequestReplacement` is true, the question says that Revoke also requests a replacement.
   "Do not revoke" is recorded on the case.
7. Check that the integration that found the certificate is still enabled (the question has no
   timeout), then revoke through that integration and instance (`SourceBrand`, `SourceInstance`).
8. Only a revocation with status `SUBMITTED` (sent to the CA) counts as done. A pending approval,
   or any other status, is reported as "Revocation not complete", with no replacement.
9. If the revoke fails, write "Revoke failed" and the reason into the case summary, and request no
   replacement.
10. After a successful revocation, optionally call the reusable certificate-request sub-playbook
    for a replacement, routed the same way.

## Why revocation is gated behind an approver

Revocation is irreversible and immediately breaks every service still presenting the certificate.
The installations written onto the case in step 4 are the blast radius the approver is being asked
to accept, which is why they are recorded before the question is asked rather than after.

The playbook starts automatically on "CertManagerSaaS Revocation Failed" issues, so a failed
revocation reaches the approver quickly. Nothing is revoked or requested until the approver
answers. **Set `RevokeApproverRole` for this case:** a newly fetched issue has no owner yet, so
without a role the question has no assignee, and anyone who can open the case can answer it.

## Revocation reasons

Certificate Manager SaaS accepts exactly five: `UNSPECIFIED`, `KEY_COMPROMISE`,
`AFFILIATION_CHANGED`, `SUPERSEDED`, `CESSATION_OF_OPERATION`. Other RFC 5280 reasons -
`CA_COMPROMISE`, `CERTIFICATE_HOLD`, `PRIVILEGE_WITHDRAWN`, `AA_COMPROMISE`, `REMOVE_FROM_CRL` -
are rejected by the API.

## A not-found answer is weak evidence

A malformed or mistyped fingerprint returns an ordinary empty result, not an error -
indistinguishable from a certificate that was genuinely deleted. This playbook never treats an
empty result as proof of absence; it reports it to the analyst instead.

## Playbook Image

---

![CertManagerSaaS Certificate Compromise Response](../doc_files/CertManagerSaaS_Certificate_Compromise_Response.png)
