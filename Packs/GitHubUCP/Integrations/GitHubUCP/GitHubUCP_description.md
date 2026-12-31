## GitHub

Provide the repository owner, the repository name and an API token when configuring the integration instance.

### Create a personal access token

1. In GitHub, click your profile picture, then click **Settings**.
2. In the left sidebar, click **Developer settings**.
3. Under **Personal access tokens**, click **Tokens (classic)**.
4. Select **Generate new token**, then click **Generate new token (classic)**.
5. Enter a **Note** and an **Expiration**, and select the scopes the integration needs (see **Permissions**).
6. Click **Generate token**, then copy the token and save it in a secure location.

### Permissions

Grant the token the read-only access, plus the access of every write command you use.

| Commands | User role | Classic token scope | Fine-grained token permission |
| --- | --- | --- | --- |
| Fetch issues | Repository member | `repo` | Repository **Metadata**, **Issues** and **Pull requests**: Read |
| Read-only commands | Repository member | `repo` | Repository **Metadata**, **Contents**, **Issues**, **Pull requests** and **Actions**: Read. Organization **Members**: Read (team commands) |
| ***github-create-issue***, ***github-close-issue***, ***github-update-issue*** | Repository member with write access | `repo` | Repository **Issues**: Write |
| ***github-add-label***, ***github-add-assignee***, ***github-create-comment***, ***github-update-comment***, ***github-delete-comment*** | Repository member with write access | `repo` | Repository **Issues** or **Pull requests**: Write |
| ***github-create-pull-request***, ***github-update-pull-request***, ***github-request-review*** | Repository member with write access | `repo` | Repository **Pull requests**: Write |
| ***github-create-branch***, ***github-delete-branch***, ***github-commit-file***, ***github-delete-file***, ***github-create-release*** | Repository member with write access | `repo`. Also `workflow` to change workflow files | Repository **Contents**: Write. Also **Workflows**: Write to change workflow files |
| ***github-trigger-workflow***, ***github-cancel-workflow***, ***github-delete-actions-cache***, ***github-delete-actions-artifact*** | Repository member with write access | `repo` | Repository **Actions**: Write |

The ***github-get-check-run***, ***github-add-issue-to-project-board*** and ***github-revoke-credentials*** commands do not support a fine-grained token.
