[Arcanna.ai](https://www.arcanna.ai/)  Handle threats with decision assistance. Enhance your team's capability, streamlines threat handling and mitigates risk associated with alert fatigue.

### What does this pack do?

Communicates with Arcanna.AI instances (on-prem, cloud and SaaS) to get AI decisions for incidents and to send analyst feedback back to Arcanna.

The pack provides:

- The **Arcanna.AI** integration.
- The **Arcanna-Playbook** sub-playbook, which sends an incident to Arcanna, retrieves the decision, and optionally collects analyst feedback and sends it to Arcanna.
- Incident fields that store the Arcanna decision, confidence score, feedback and related details.
- The **Arcanna dashboard**, which summarizes the decisions and the analyst feedback.

### Upgrading from versions earlier than 1.2.9

Version 1.2.9 replaces the shared `Arcanna.Event` context path with a separate path per command, and requires the *job_id* argument in every command. The *Arcanna-Generic-Investigation* and *Arcanna-Generic-Investigation-V2-With-Feedback* playbooks and the *ArcannaFeedbackPostProcessing* and *PrepareArcannaRawJson* scripts are deprecated and do not work with this version. Use the **Arcanna-Playbook** playbook instead. See the Arcanna.AI integration README for the full list of context path changes.

### About Arcanna.AI

Challenges faced by cybersecurity experts in the area of alert triage include improving response time to incidents, coping with alert fatigue and making sure that the team's knowledge is preserved despite human resource dynamics.

Its capability to learn and adapt in the areas of alert triage gives operations professionals the edge they need to keep things running smoothly while creating additional capacity within the organization that could be  deployed on higher value activities.
