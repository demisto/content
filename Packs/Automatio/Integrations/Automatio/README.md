Reads a web page or takes its picture on Automatio's servers, so an analyst does not open a suspicious link. Also searches the web and hands a research task to the Automatio AI agent.
This integration was integrated and tested with version 1 of the Automatio API.

## Configure Automatio in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The address of the Automatio service. | True |
| API Key | The API key of your Automatio account, created in Automatio under Integrations > API Keys. The task commands need a key with "Agent runs" turned on. | True |
| Use system proxy settings | Whether to send the integration's requests through the proxy that the Cortex server is set to use. | False |
| Trust any certificate (not secure) | Whether to skip the check of the TLS certificate. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### automatio-page-read

***
Reads a web page on Automatio's servers and returns its title and text. Accepts a defanged address such as hxxps://example[.]com.

#### Base Command

`automatio-page-read`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| url | The address of the page. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Automatio.Page.RequestedURL | String | The address that was asked for. |
| Automatio.Page.URL | String | The address that was read. |
| Automatio.Page.Title | String | The title of the page. |
| Automatio.Page.Content | String | The text of the page. |

#### Command example

```!automatio-page-read url="hxxps://www.iana[.]org/help/example-domains"```

#### Context Example

```json
{
    "Automatio": {
        "Page": {
            "Content": "A number of domains such as `example.com` and `example.org` are maintained for documentation purposes. These domains may be used as illustrative examples in documents without prior coordination with us. They are not available for registration or transfer.\n\nWe provide a web service on the example domain hosts to provide basic information on the purpose of the domain. These web services are provided as best effort, but are not designed to support production applications. We strongly recommend you do not design applications that require the example domains to have operating HTTP service.\n\n## Further Reading\n\n*   [IANA-managed Reserved Domains](https://www.iana.org/domains/reserved)\n*   [Special-Use Domain Names](https://www.iana.org/go/rfc6761) (RFC 6761)\n*   [Reserved Top Level DNS Names](https://www.iana.org/go/rfc2606) (RFC 2606)\n\nLast revised 3 months ago.",
            "RequestedURL": "https://www.iana.org/help/example-domains",
            "Title": "Example Domains",
            "URL": "https://www.iana.org/help/example-domains"
        }
    }
}
```

#### Human Readable Output

>### Automatio read https://www.iana.org/help/example-domains
>
>|Title|URL|
>|---|---|
>| Example Domains | https://www.iana.org/help/example-domains |
>
>```
>A number of domains such as `example.com` and `example.org` are maintained for documentation purposes. These domains may be used as illustrative examples in documents without prior coordination with us. They are not available for registration or transfer.
>
>We provide a web service on the example domain hosts to provide basic information on the purpose of the domain. These web services are provided as best effort, but are not designed to support production applications. We strongly recommend you do not design applications that require the example domains to have operating HTTP service.
>
>## Further Reading
>
>*   [IANA-managed Reserved Domains](https://www.iana.org/domains/reserved)
>*   [Special-Use Domain Names](https://www.iana.org/go/rfc6761) (RFC 6761)
>*   [Reserved Top Level DNS Names](https://www.iana.org/go/rfc2606) (RFC 2606)
>
>Last revised 3 months ago.
>```

### automatio-page-screenshot

***
Takes a screenshot of a web page on Automatio's servers and adds it to the War Room. Accepts a defanged address such as hxxps://example[.]com.

#### Base Command

`automatio-page-screenshot`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| url | The address of the page. | Required |
| device | The screen the page is opened on. Possible values are: desktop, tablet, mobile. Default is desktop. | Optional |
| full_page | Whether to capture the whole height of the page. Possible values are: true, false. Default is false. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Automatio.Screenshot.RequestedURL | String | The address that was asked for. |
| Automatio.Screenshot.URL | String | The address that was captured. |
| Automatio.Screenshot.Title | String | The title of the page. |
| Automatio.Screenshot.ScreenshotURL | String | The address of the picture. Anyone who has this address can open the picture until it expires. |
| Automatio.Screenshot.ExpiresAt | Date | The date and time when Automatio deletes its copy of the picture, in ISO 8601 format (for example, 2027-01-30T07:16:53Z). |

#### Command example

```!automatio-page-screenshot url="example.com"```

#### Context Example

```json
{
    "Automatio": {
        "Screenshot": {
            "ExpiresAt": "2027-01-30T22:22:49.292Z",
            "RequestedURL": "https://example.com",
            "ScreenshotURL": "https://ue3kcebnzhso5m0y.public.blob.vercel-storage.com/page-screenshots/5229d6ac-1f6a-4cf6-a43c-5c71cd2e57e0-SsMy1Rh8ScmgWpn0BHDQaK2WTbe0Ve.png",
            "Title": "Example Domain",
            "URL": "https://example.com/"
        }
    }
}
```

#### Human Readable Output

>### Automatio screenshot of https://example.com
>
>|URL|Title|Expires At|
>|---|---|---|
>| https://example.com/ | Example Domain | 2027-01-30T22:22:49.292Z |

### automatio-web-search

***
Searches the web and returns titles, addresses and descriptions.

#### Base Command

`automatio-web-search`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| query | The search query. | Required |
| country | The two-letter code of the country to search from, for example us. | Optional |
| language | The two-letter code of the language of the results, for example en. | Optional |
| limit | The largest number of results to return. Default is 10. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Automatio.Search.Query | String | The search query. |
| Automatio.Search.Result.Title | String | The title of the result. |
| Automatio.Search.Result.URL | String | The address of the result. |
| Automatio.Search.Result.Description | String | The description of the result. |
| Automatio.Search.Result.Date | String | The date of the result, where the search gives one. |

#### Command example

```!automatio-web-search query="IANA reserved example domains" limit=3```

#### Context Example

```json
{
    "Automatio": {
        "Search": {
            "Query": "IANA reserved example domains",
            "Result": [
                {
                    "Description": "Example domains As described in RFC 2606 and RFC 6761, a number of domains such as example.com and example.org are maintained for documentation purposes.",
                    "Title": "IANA-managed Reserved Domains",
                    "URL": "https://www.iana.org/domains/reserved"
                },
                {
                    "Date": "Sep 27, 2026",
                    "Description": "A number of domains such as example.com and example.org are maintained for documentation purposes. These domains may be used as illustrative ...",
                    "Title": "Example Domains",
                    "URL": "https://www.iana.org/help/example-domains"
                },
                {
                    "Description": "The .example top-level domain is reserved against usage in the global Domain Name System so it may used tutorials, training, and other forms of documentation.",
                    "Title": ".example Top-Level Domain",
                    "URL": "https://www.iana.org/domains/root/db/example"
                }
            ]
        }
    }
}
```

#### Human Readable Output

>### Automatio web search: IANA reserved example domains
>
>|Title|URL|Description|Date|
>|---|---|---|---|
>| IANA-managed Reserved Domains | https://www.iana.org/domains/reserved | Example domains As described in RFC 2606 and RFC 6761, a number of domains such as example.com and example.org are maintained for documentation purposes. |  |
>| Example Domains | https://www.iana.org/help/example-domains | A number of domains such as example.com and example.org are maintained for documentation purposes. These domains may be used as illustrative ... | Sep 27, 2026 |
>| .example Top-Level Domain | https://www.iana.org/domains/root/db/example | The .example top-level domain is reserved against usage in the global Domain Name System so it may used tutorials, training, and other forms of documentation. |  |

### automatio-task-run

***
Hands a task in plain words to the Automatio AI agent and waits for the answer. The agent works in the Automatio account of the API key and spends its credits.

#### Base Command

`automatio-task-run`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| goal | The question to answer or the work to do, in plain words. Do not include data that may not leave your organization. | Required |
| conversation_id | The id of an earlier task, to continue its conversation. | Optional |
| model | The id of the AI model. Leave empty for the default model of the account. | Optional |
| interval_in_seconds | The number of seconds between two checks for the answer. Default is 15. | Optional |
| timeout_in_seconds | The number of seconds to wait for the answer. The task itself goes on after that. Default is 1800. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Automatio.Task.ID | String | The id of the task. |
| Automatio.Task.Status | String | The state of the task (running, awaiting_input, completed, failed or cancelled). |
| Automatio.Task.Goal | String | The question or the work that the agent was given. |
| Automatio.Task.Result | String | The answer of the agent. |
| Automatio.Task.StoppedEarly | String | The reason the task ended before the agent was done, if it did. |
| Automatio.Task.CreditsSpent | Number | The credits the task spent. |
| Automatio.Task.Model | String | The id of the AI model that did the task. |

#### Command example

```!automatio-task-run goal="Which organization runs the domain example.com? Answer in one sentence."```

#### Context Example

```json
{
    "Automatio": {
        "Task": {
            "CreditsSpent": 22,
            "Goal": "Which organization runs the domain example.com? Answer in one sentence.",
            "ID": "4d8e9050-c18c-5f89-b9e3-d11b6f36655e",
            "Model": "zai/glm-5.3-flash",
            "Result": "example.com is run by IANA (the Internet Assigned Numbers Authority, operated by ICANN) and is reserved under RFC 2606 for use in documentation and examples.",
            "Status": "completed"
        }
    }
}
```

#### Human Readable Output

>### Automatio task
>
>|ID|Status|Goal|Credits Spent|
>|---|---|---|---|
>| 4d8e9050-c18c-5f89-b9e3-d11b6f36655e | completed | Which organization runs the domain example.com? Answer in one sentence. | 22 |
>
>### Answer
>
>example.com is run by IANA (the Internet Assigned Numbers Authority, operated by ICANN) and is reserved under RFC 2606 for use in documentation and examples.

### automatio-task-get

***
Returns the state of a task and its answer.

#### Base Command

`automatio-task-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| task_id | The id of the task. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Automatio.Task.ID | String | The id of the task. |
| Automatio.Task.Status | String | The state of the task (running, awaiting_input, completed, failed or cancelled). |
| Automatio.Task.Goal | String | The question or the work that the agent was given. |
| Automatio.Task.Result | String | The answer of the agent. |
| Automatio.Task.StoppedEarly | String | The reason the task ended before the agent was done, if it did. |
| Automatio.Task.CreditsSpent | Number | The credits the task spent. |
| Automatio.Task.Model | String | The id of the AI model that did the task. |

#### Command example

```!automatio-task-get task_id="4d8e9050-c18c-5f89-b9e3-d11b6f36655e"```

#### Context Example

```json
{
    "Automatio": {
        "Task": {
            "CreditsSpent": 22,
            "ID": "4d8e9050-c18c-5f89-b9e3-d11b6f36655e",
            "Model": "zai/glm-5.3-flash",
            "Result": "example.com is run by IANA (the Internet Assigned Numbers Authority, operated by ICANN) and is reserved under RFC 2606 for use in documentation and examples.",
            "Status": "completed"
        }
    }
}
```

#### Human Readable Output

>### Automatio task
>
>|ID|Status|Credits Spent|
>|---|---|---|
>| 4d8e9050-c18c-5f89-b9e3-d11b6f36655e | completed | 22 |
>
>### Answer
>
>example.com is run by IANA (the Internet Assigned Numbers Authority, operated by ICANN) and is reserved under RFC 2606 for use in documentation and examples.

### automatio-task-cancel

***
Stops a running task that this API key started. The credits it has spent stay spent.

#### Base Command

`automatio-task-cancel`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| task_id | The id of the task. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Automatio.Task.ID | String | The id of the task. |
| Automatio.Task.Status | String | The state of the task (running, awaiting_input, completed, failed or cancelled). |
| Automatio.Task.Goal | String | The question or the work that the agent was given. |
| Automatio.Task.Result | String | The answer of the agent. |
| Automatio.Task.StoppedEarly | String | The reason the task ended before the agent was done, if it did. |
| Automatio.Task.CreditsSpent | Number | The credits the task spent. |
| Automatio.Task.Model | String | The id of the AI model that did the task. |

#### Command example

```!automatio-task-cancel task_id="e8049fb4-1267-5a76-8d44-9b194ecb16d2"```

#### Context Example

```json
{
    "Automatio": {
        "Task": {
            "CreditsSpent": 0,
            "ID": "e8049fb4-1267-5a76-8d44-9b194ecb16d2",
            "Model": "zai/glm-5.3-flash",
            "Status": "cancelled"
        }
    }
}
```

#### Human Readable Output

>### Automatio task
>
>|ID|Status|Credits Spent|
>|---|---|---|
>| e8049fb4-1267-5a76-8d44-9b194ecb16d2 | cancelled | 0 |
>
>The task was cancelled.
