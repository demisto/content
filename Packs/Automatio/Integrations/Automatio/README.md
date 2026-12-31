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

```!automatio-page-read url="hxxps://example[.]com"```

#### Context Example

```json
{
    "Automatio": {
        "Page": {
            "Content": "This domain is for use in documentation examples without needing permission. This is not a service; avoid relying on it for testing and monitoring purposes.",
            "RequestedURL": "https://example.com",
            "Title": "Example Domain",
            "URL": "https://example.com/"
        }
    }
}
```

#### Human Readable Output

>### Automatio read https://example.com/
>
>|Title|URL|
>|---|---|
>| Example Domain | https://example.com/ |
>
>This domain is for use in documentation examples without needing permission. This is not a service; avoid relying on it for testing and monitoring purposes.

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
            "ExpiresAt": "2027-01-30T07:16:53.373Z",
            "RequestedURL": "https://example.com",
            "ScreenshotURL": "https://storage.example.com/page-screenshots/1.png",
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
>| https://example.com/ | Example Domain | 2027-01-30T07:16:53.373Z |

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

```!automatio-web-search query="IANA reserved example domains" limit=1```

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
                }
            ]
        }
    }
}
```

#### Human Readable Output

>### Automatio web search: IANA reserved example domains
>
>|Title|URL|Description|
>|---|---|---|
>| IANA-managed Reserved Domains | https://www.iana.org/domains/reserved | Example domains As described in RFC 2606 and RFC 6761, a number of domains such as example.com and example.org are maintained for documentation purposes. |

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
            "ID": "8e62649e-f5a7-5b36-891a-81f851ba9cf8",
            "Model": "zai/glm-5.3-flash",
            "Result": "Example.com is a reserved documentation domain maintained by the Internet Assigned Numbers Authority (IANA), a function operated by ICANN, under RFC 2606.",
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
>| 8e62649e-f5a7-5b36-891a-81f851ba9cf8 | completed | Which organization runs the domain example.com? Answer in one sentence. | 22 |
>
>### Answer
>
>Example.com is a reserved documentation domain maintained by the Internet Assigned Numbers Authority (IANA), a function operated by ICANN, under RFC 2606.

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

```!automatio-task-get task_id="8e62649e-f5a7-5b36-891a-81f851ba9cf8"```

#### Context Example

```json
{
    "Automatio": {
        "Task": {
            "CreditsSpent": 22,
            "ID": "8e62649e-f5a7-5b36-891a-81f851ba9cf8",
            "Model": "zai/glm-5.3-flash",
            "Result": "Example.com is a reserved documentation domain maintained by the Internet Assigned Numbers Authority (IANA), a function operated by ICANN, under RFC 2606.",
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
>| 8e62649e-f5a7-5b36-891a-81f851ba9cf8 | completed | 22 |
>
>### Answer
>
>Example.com is a reserved documentation domain maintained by the Internet Assigned Numbers Authority (IANA), a function operated by ICANN, under RFC 2606.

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

```!automatio-task-cancel task_id="04a6f84f-586f-5459-90e7-c52c31d2a009"```

#### Context Example

```json
{
    "Automatio": {
        "Task": {
            "CreditsSpent": 0,
            "ID": "04a6f84f-586f-5459-90e7-c52c31d2a009",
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
>| 04a6f84f-586f-5459-90e7-c52c31d2a009 | cancelled | 0 |
>
>The task was cancelled.
