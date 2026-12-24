## iboss Help

This integration authenticates with an iboss API key.

1. In the iboss console, create an API user for the account and generate its API key. Give the API user **Full Access**, which covers every command. To use a delegated admin role instead, the API user needs group access to every policy group it edits, the block sites and allow sites permissions, the custom category and resource policy permissions for the policy layers it changes, and read-only access turned off.
2. Add the public IP address of the Cortex XSOAR server or engine that runs this integration to the API user's allowed IP ranges. Requests from other addresses are rejected.
3. Note when the API key expires and replace it in the integration instance before that date.
4. In **Account Settings ID**, enter the account's Account Settings ID. To find it, log in to [iboss](https://cloud.iboss.com), select the account in the drop-down list in the upper left, and copy the Account ID shown beside the account name. The integration looks up the account's primary gateway and performs all block list and allow list actions there.

For more detailed information about the API and method parameters, please see:
* [General API](https://support.ibosscloud.com/hc/en-us?sections/360000265034=)
* [Allow List](https://support.ibosscloud.com/hc/en-us?articles/4408978206103)
* [Block List](https://support.ibosscloud.com/hc/en-us?articles/4408971404439)
