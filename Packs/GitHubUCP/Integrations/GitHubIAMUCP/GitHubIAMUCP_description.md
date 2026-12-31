## GitHub IAM

Provide the GitHub URL and an API token when configuring the integration instance. The organization name is optional, but it is required to run the GitHub IAM commands.

### Create a personal access token

1. In GitHub, click your profile picture, then click **Settings**.
2. In the left sidebar, click **Developer settings**.
3. Under **Personal access tokens**, click **Tokens (classic)**.
4. Select **Generate new token**, then click **Generate new token (classic)**.
5. Enter a **Note** and an **Expiration**, and select the scopes the integration needs (see **Permissions**).
6. Click **Generate token**, then copy the token and save it in a secure location.

### Permissions

The token must belong to an organization owner. A classic token must also be authorized for the organization's SAML SSO.

| Operation | Classic token scope | Fine-grained token permission |
| --- | --- | --- |
| Get users | `admin:org` | Organization **Members**: Read |
| Create, update or disable users | `admin:org` | Organization **Members**: Write |
