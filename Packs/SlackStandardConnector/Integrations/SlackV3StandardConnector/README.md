## SlackV3 (Standard Connector)

This integration is configured automatically as part of the Slack Standard Connector.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.

### mirror-investigation

***
Mirrors the investigation between Slack and the Cortex XSOAR War Room.

#### Base Command

`mirror-investigation`

#### Input

| **Argument Name** | **Description**                                                                                                                                                                                          | **Required** |
|-------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| type              | The mirroring type. Can be "all", which mirrors everything, "chat", which mirrors only chats (not commands), or "none", which stops all mirroring. Possible values are: all, chat, none. Default is all. | Optional     |
| autoclose         | Whether the channel is auto-closed when an investigation is closed. Can be "true" or "false". Default is "true".                                                                                         | Optional     |
| direction         | The mirroring direction. Can be "FromDemisto", "ToDemisto", or "Both". Default value is "Both".                                                                                                          | Optional     |
| mirrorTo          | The channel type. Can be "channel" or "group". The default value is "group".                                                                                                                             | Optional     |
| channelName       | The name of the channel. The default is "incident-&lt;incidentID&gt;".                                                                                                                                   | Optional     |
| channelTopic      | The topic of the channel.                                                                                                                                                                                | Optional     |
| kickAdmin         | Whether to remove the Slack administrator (channel creator) from the mirrored channel. Possible values are: true, false. Default is false.                                                               | Optional     |
| private | Whether the mirrored channel should be private or not. Possible values are: true, false. Default is true. | Optional |

#### Context Output

There is no context output for this command.

#### Command Example

```
!mirror-investigation direction="FromDemisto" channelName="example" using-brand="SlackV3"
```

#### Human Readable Output

> Investigation mirrored successfully, channel:example

### send-notification

***
Sends a message to a user, group, or channel.

#### Base Command

`send-notification`

#### Input

| **Argument Name** | **Description**                                                                                                          | **Required** |
|-------------------|--------------------------------------------------------------------------------------------------------------------------|--------------|
| message           | The message content. When mentioning another Slack user, make sure to do so in the following format: &lt;@user_name&gt;. | Optional     |
| to                | The user to whom to send the message. Can be either the username or email address.                                       | Optional     |
| channel           | The name of the Slack channel to which to send the message.                                                              | Optional     |
| channel_id        | The ID of the Slack channel to which to send the message.                                                                | Optional     |
| entry             | An entry ID to send as a link.                                                                                           | Optional     |
| ignoreAddURL      | Whether to include a URL to the relevant component in Cortex XSOAR. Can be "true" or "false". Default value is "false".  | Optional     |
| threadID          | The ID of the thread to which to reply. Can be retrieved from a previous send-notification command.                      | Optional     |
| blocks            | A JSON string of Slack blocks to send in the message.                                                                    | Optional     |

#### Context Output

| **Path**        | **Type** | **Description**      |
|-----------------|----------|----------------------|
| Slack.Thread.ID | String   | The Slack thread ID. |

#### Command Example

```!send-notification channel="example" using-brand="SlackV3"```

#### Context Example

```json
{
    "Slack": {
        "Thread": {
            "ID": "1624272821.000700"
        }
    }
}
```

#### Human Readable Output

> Message sent to Slack successfully.
> Thread ID is: 1624272821.000700

### close-channel

***
Archives a Slack channel.

#### Base Command

`close-channel`

#### Input

| **Argument Name** | **Description**                                                                                                              | **Required** |
|-------------------|------------------------------------------------------------------------------------------------------------------------------|--------------|
| channel           | The name of the channel to archive. If not provided, the mirrored investigation channel is archived (if the channel exists). | Optional     |
| channel_id        | The ID of the channel to archive. If not provided, the mirrored investigation channel is archived (if the channel exists).   | Optional     |

#### Context Output

There is no context output for this command.

#### Command Example

```
!close-channel channel=new-slack-channel
```

#### Human Readable Output

> Channel successfully archived.

### slack-send-file

***
Sends a file to a user, channel, or group. If not specified, the file is sent to the mirrored investigation channel (if
the channel exists).

#### Base Command

`slack-send-file`

#### Permissions

Permission scopes required for this command:

| **Token Type**    | **Scope**                     |
| --- | --- |
| Granular bot      | files:write                   |
| User              | files:write files:write:user  |
| Legacy bot        | bot                           |

The full list of Slack API scopes can be accessed [here](https://api.slack.com/scopes).

#### Limitations

There are no known limitations for this command.

#### Input

| **Argument Name** | **Description**                                                                                     | **Required** |
| --- | --- | --- |
| file              | The ID of the file entry to send.                                                                   | Required     |
| to                | The user to whom to send the file. Can be the username or the email address.                        | Optional     |
| group             | The name of the Slack group (private channel) to which to send the file.                            | Optional     |
| channel           | The name of the Slack channel to which to send the file.                                            | Optional     |
| channel_id        | The ID of the Slack channel to which to send the file.                                              | Optional     |
| threadID          | The ID of the thread to which to reply. Can be retrieved from a previous send-notification command. | Optional     |
| comment           | A comment to add to the file.                                                                       | Optional     |

#### Context Output

There is no context output for this command.

#### Command Example

```
!slack-send-file file=87@129 channel=testing-docs comment="Look at this gif!"
```

#### Human Readable Output

> File sent to Slack successfully.

### slack-set-channel-topic

***
Sets the topic for a channel.

#### Base Command

`slack-set-channel-topic`

#### Input

| **Argument Name** | **Description**                                                                                                          | **Required** |
|-------------------|--------------------------------------------------------------------------------------------------------------------------|--------------|
| channel           | The channel name. If not specified, the topic of the mirrored investigation channel is set (if the channel exists).      | Optional     |
| channel_id        | The ID of the channel. If not specified, the topic of the mirrored investigation channel is set (if the channel exists). | Optional     |
| topic             | The topic for the channel.                                                                                               | Required     |

#### Context Output

There is no context output for this command.

#### Command Example

```
!slack-set-channel-topic topic="Testing topic for documentation" channel=testing-docs
```

#### Human Readable Output

> Topic successfully set.

### slack-create-channel

***
Creates a channel in Slack.

#### Base Command

`slack-create-channel`

#### Input

| **Argument Name** | **Description**                                                                                       | **Required** |
|-------------------|-------------------------------------------------------------------------------------------------------|--------------|
| type              | The channel type. Can be "private" or "public". Default is private.                                   | Optional     |
| name              | The name of the channel.                                                                              | Required     |
| users             | A CSV list of user names or email addresses to invite to the channel. For example: "user1, user2...". | Optional     |

#### Context Output

| **Path**           | **Type** | **Description**          |
|--------------------|----------|--------------------------|
| Slack.Channel.ID   | String   | The ID of the channel.   |
| Slack.Channel.Name | String   | The name of the channel. |

#### Context Example

```json
{
    "Slack": {
        "Channel": {
            "ID": "C0R2D2C3PO",
            "Name": "random"
        }
    }
}
```

#### Command Example

```
!slack-create-channel type="private" name="testing-docs"
```

#### Human Readable Output

> Successfully created the channel testing-docs

### slack-invite-to-channel

***
Invites users to join a channel.

#### Base Command

`slack-invite-to-channel`

#### Input

| **Argument Name** | **Description**                                                                                                                                                                    | **Required** |
|-------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| users             | A CSV list of usernames or email addresses to invite to join the channel. For example: "user1, user2...".                                                                          | Required     |
| channel           | The name of the channel to which to invite the users. If the name of the channel is not specified, the name of the mirrored investigation channel is used (if the channel exists). | Optional     |
| channel_id        | The ID of the channel to which to invite the users. If the ID of the channel is not specified, the name of the mirrored investigation channel is used (if the channel exists).     | Optional     |

#### Context Output

There is no context output for this command.

#### Command Example

```
!slack-invite-to-channel users="Sir Testing McTesterface" channel=new-slack-channel
```

#### Human Readable Output

> Successfully invited users to the channel.

### slack-kick-from-channel

***
Removes users from the specified channel.

#### Base Command

`slack-kick-from-channel`

#### Input

| **Argument Name** | **Description**                                                                                                                                                          | **Required** |
|-------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| users             | A CSV list of usernames or email addresses to remove from the a channel. For example: "user1, user2...".                                                                 | Required     |
| channel           | The name of the channel from which to remove the users. If the name of the channel is not specified, the mirrored investigation channel is used (if the channel exists). | Optional     |
| channel_id        | The ID of the channel from which to remove the users. If the ID of the channel is not specified, the mirrored investigation channel is used (if the channel exists).     | Optional     |

#### Context Output

There is no context output for this command.

#### Command Example

```
!slack-kick-from-channel users="Sir Testing McTesterface" channel=new-slack-channel
```

#### Human Readable Output

> Successfully kicked users from the channel.

### slack-rename-channel

***
Renames a channel in Slack.

#### Base Command

`slack-rename-channel`

#### Input

| **Argument Name** | **Description**                                                                                                                                   | **Required** |
|-------------------|---------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| name              | The new name of the channel.                                                                                                                      | Required     |
| channel           | The current name of the channel. If the name of the channel is not specified, the mirrored investigation channel is used (if the channel exists). | Optional     |
| channel_id        | The current ID of the channel. If the ID of the channel is not specified, the mirrored investigation channel is used (if the channel exists).     | Optional     |

#### Context Output

There is no context output for this command.

#### Command Example

```
!slack-rename-channel name="new-slack-channel" channel="testing-docs"
```

#### Human Readable Output

> Channel renamed successfully.

### slack-get-user-details

***
Get details about a specified user.

#### Base Command

`slack-get-user-details`

#### Input

| **Argument Name** | **Description**                     | **Required** |
|-------------------|-------------------------------------|--------------|
| user              | The Slack user (username or email). | Required     |

#### Context Output

| **Path**               | **Type** | **Description**                |
|------------------------|----------|--------------------------------|
| Slack.User.ID          | String   | The ID of the user.            |
| Slack.User.Username    | String   | The username of the user.      |
| Slack.User.Name        | String   | The actual name of the user.   |
| Slack.User.DisplayName | String   | The display name of the user.  |
| Slack.User.Email       | String   | The email address of the user. |
| Slack.User.StatusText  | String   | The status text of the user.   |

#### Command Example

```!slack-get-user-details user="cortex_xsoar" using-brand="SlackV3"```

#### Context Example

```json
{
    "Slack": {
        "User": {
            "ID": "U0XXXXXXXX",
            "Name": "cortex_xsoar",
            "Username": "demisto_integration",
            "StatusText": "In a meeting"
        }
    }
}
```

#### Human Readable Output

> ### Details for Slack user: cortex_xsoar
>
>|ID|Username|Name|Status Text|
>|---|---|---|---|
>| U0XXXXXXXX | demisto_integration | cortex_xsoar | In a meeting |

### slack-get-integration-context

***
Returns the integration context as a file. Use this command for debug purposes only.

#### Base Command

`slack-get-integration-context`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### slack-pin-message

***
Pins a selected message to the given channel.

#### Base Command

`slack-pin-message`

#### Input

| **Argument Name** | **Description**                                                                                   | **Required** |
|-------------------|---------------------------------------------------------------------------------------------------|--------------|
| channel           | The channel the message is posted in.                                                             | Optional     |
| channel_id        | The ID of the channel the message is posted in.                                                   | Optional     |
| threadID          | The ID of the thread of which to pin. Can be retrieved from a previous send-notification command. | Required     |

#### Context Output

There is no context output for this command.

#### Command Example

```!slack-pin-message channel=random threadID=1629281551.001000```

#### Human Readable Output

> The message was successfully pinned.

### slack-edit-message

***
Edit an existing Slack message.

#### Base Command

`slack-edit-message`

#### Input

| **Argument Name** | **Description**                                                                                                  | **Required** |
|-------------------|------------------------------------------------------------------------------------------------------------------|--------------|
| channel           | The channel the message is posted in.                                                                            | Optional     |
| channel_id        | The ID of the channel the message is posted in.                                                                  | Optional     |
| threadID          | The ID of the thread of which to edit. Can be retrieved from a previous send-notification command.               | Required     |
| message           | The updated message.                                                                                             | Optional     |
| blocks            | A JSON string of the block to send.                                                                              | Optional     |
| ignore_add_url    | Whether to include a URL to the relevant component in XSOAR. Can be "true" or "false". Default value is "false". | Optional     |

#### Context Output

| **Path**             | **Type** | **Description**                           |
|----------------------|----------|-------------------------------------------|
| Slack.Thread.ID      | String   | The timestamp identifier for the message. |
| Slack.Thread.Channel | String   | The channel ID the message was posted in. |
| Slack.Thread.Text    | String   | The text the message was updated with.    |

#### Command Example

```!slack-edit-message channel="random" threadID="1629281551.001000" message="Eyy"```

#### Context Example

```json
{
    "Slack": {
        "Thread": {
            "ID": "1629281551.001000",
            "Channel": "C0XXXXXXXX",
            "Text": "Eyy"
        }
    }
}
```

#### Human Readable Output

> The message was successfully edited.

### slack-list-channels

***
List all of the channels in the organization workspace. This command required scopes depend on the type of channel-like
object you're working with. To use the command, you'll need at least one of the channels:, groups:, im: or mpim: scopes
corresponding to the conversation type you're working with.

#### Base Command

`slack-list-channels`

#### Input

| **Argument Name** | **Description**                                                                                                                                                                                                                                                                                                                                     | **Required** |
|-------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| name_filter       | Supply this argument to only return channels with this name .                                                                                                                                                                                                                                                                                       | Optional     |
| channel_types     | Default is "public_channel". You can provide a comma separated list of other channels to include in your results. Possible options are: "public_channel", "private_channel", "mpim", and "im".  Including these options may require changes to your Bot's OAuth scopes in order to read channels like private, group message, or personal messages. | Optional     |
| exclude_archived  | Default is true (exclude archived channels). This setting allows the command to read channels that have been archived.                                                                                                                                                                                                                              | Optional     |
| limit             | Default is 100. Set this argument to specify how many results to return. If you have more results than the limit you set, you will need to use the cursor argument to paginate your results.                                                                                                                                                        | Optional     |
| cursor            | Default is the first page of results. If you have more results than your limit, you need to paginate your results with this argument.  This is found with the next_cursor attribute returned by a previous request's response_metadata .                                                                                                            | Optional     |

#### Context Output

| **Path**               | **Type** | **Description**                              |
|------------------------|----------|----------------------------------------------|
| Slack.Channels.ID      | string   | The ID for the channel                       |
| Slack.Channels.Name    | string   | Name of the channel                          |
| Slack.Channels.Created | number   | Epoch timestamp when the channel was created |
| Slack.Channels.Creator | string   | ID for the creator of the channel            |
| Slack.Channels.Purpose | string   | The purpose, or description, of the channel  |

### slack-get-conversation-history

***
Fetches a conversation's history of messages and events

#### Base Command

`slack-get-conversation-history`

#### Input

| **Argument Name** | **Description**                                                                                                                                                              | **Required** |
|-------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| conversation_name | The name of the conversation. For channels, provide the channel name. For direct messages, use the username or display name. Either this or *conversation_id* is required. If both are provided, *conversation_id* takes precedence. | Optional     |
| conversation_id   | The ID of the conversation. Either this or *conversation_name* is required. If both are provided, *conversation_id* takes precedence.                                        | Optional     |
| limit             | Set this argument to specify how many results to return.                                                                                                                     | Optional     |
| from_time         | Lower bound for conversation history (sent to Slack 'oldest' query parameter). Returns messages with time stamp ≥ this value. Accepts Unix timestamp or ISO strings (e.g., "1727448000.000200", "2025-10-12T09:00:00+03:00"). Results are returned in descending order. | Optional     |
| page_token        | Token to retrieve the next page of results.                                                                                                                                  | Optional     |

#### Context Output

| **Path**                          | **Type** | **Description**                                      |
|-----------------------------------|----------|------------------------------------------------------|
| Slack.Messages.Type               | string   | The type of the message (e.g., message, file_share, etc.). |
| Slack.Messages.Text               | string   | The text content of the message.                     |
| Slack.Messages.UserId             | string   | The user ID of the message sender.                   |
| Slack.Messages.Name               | string   | The username of the message sender.                  |
| Slack.Messages.FullName           | string   | The full name of the message sender.                 |
| Slack.Messages.TimeStamp          | string   | The timestamp of the message.                        |
| Slack.Messages.HasReplies         | string   | Whether the message has replies.                     |
| Slack.Messages.ThreadTimeStamp    | string   | The thread timestamp of the message.                 |
| SlackConversationHistory.NextPageToken   | string   | Token to retrieve the next page of results.          |

#### Command Example

```!slack-get-conversation-history conversation_name="general" limit="2"```

#### Context Example

```json
{
    "Slack": {
        "Messages": [
            {
                "Type": "message",
                "Text": "Hello team, please review the latest security report.",
                "UserId": "U0XXXXXXXX",
                "Name": "exampleUser1",
                "FullName": "exampleUser2",
                "TimeStamp": "1727448123.000100",
                "HasReplies": "false",
                "ThreadTimeStamp": "1727448123.000100"
            },
            {
                "Type": "message",
                "Text": "Incident #1234 has been resolved.",
                "UserId": "U0YYYYYYYY",
                "Name": "exampleUser2",
                "FullName": "exampleUser2",
                "TimeStamp": "1727448000.000200",
                "HasReplies": "true",
                "ThreadTimeStamp": "1727448000.000200"
            }
        ]
    },
    "SlackConversationHistory": {
        "NextPageToken": "exampleToken"
    }
}
```

#### Human Readable Output

> ### Conversation History for general
>
>|Type|Text|UserId|Name|FullName|TimeStamp|HasReplies|ThreadTimeStamp|
>|---|---|---|---|---|---|---|---|
>| message | Hello team, please review the latest security report. | U0XXXXXXXX | exampleUser1 | exampleUser1 | 1727448123.000100 | false | 1727448123.000100 |
>| message | Incident #1234 has been resolved. | U0YYYYYYYY | exampleUser2 | exampleUser2 | 1727448000.000200 | true | 1727448000.000200 |

### slack-get-conversation-replies

***
Retrieves replies to specific messages, regardless of whether it's from a public or private channel, direct message, or
otherwise.

#### Base Command

`slack-get-conversation-replies`

#### Input

| **Argument Name** | **Description**    | **Required** |
|-------------------|--------------------|--------------|
| channel_id        | ID of the channel. | Required     |
| thread_timestamp | The timestamp of the thread, that can be extracted using the `slack-get-conversation-history` command. | Required |
| limit | Set this argument to specify how many results to return. Default is 100. | Optional |

#### Context Output

There is no context output for this command.
