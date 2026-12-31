## GitHub Feed

Provide the owner (username) and the name of the repository to fetch indicators from. An API token is recommended, to avoid being rate limited.

### Create a personal access token

1. In GitHub, click your profile picture, then click **Settings**.
2. In the left sidebar, click **Developer settings**.
3. Under **Personal access tokens**, click **Tokens (classic)**.
4. Select **Generate new token**, then click **Generate new token (classic)**.
5. Enter a **Note** and an **Expiration**, and select the scopes the integration needs (see **Permissions**).
6. Click **Generate token**, then copy the token and save it in a secure location.

### Permissions

| Repository | Classic token scope | Fine-grained token permission |
| --- | --- | --- |
| Public | No scope | Repository **Contents** and **Metadata**: Read |
| Private | `repo` | Repository **Contents** and **Metadata**: Read |

### Parameters

- `Repository owner:` The owner of the repository (see the example)
- `Repository name:` The name of the repository (see the example)
- `Feed type:` The type of indicators to publish
- `Branch name:` The required head branch
- `Files extensions to fetch:` A list of file extensions from which only the indicators will be extracted

### Owner and repository example

![GitHub repository page showing the owner and repository name](../../doc_files/owner-repo-example.png)
