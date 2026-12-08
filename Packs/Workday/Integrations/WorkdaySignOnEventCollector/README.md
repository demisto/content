Use the Workday Sign On Event Collector integration to get sign on logs from Workday.
This integration was integrated and tested with version v37.0 of Workday Sign On Event Collector.

## Configure Workday Sign On Event Collector in Cortex

| **Parameter**                                      | **Description** | **Required** |
|----------------------------------------------------| --- |--------------|
| Server URL (e.g., https://services1.myworkday.com) | The Workday host only, without any path, for example, `https://wd5-services1.myworkday.com`. Can be obtained from the Workday Web Services Endpoint in the View API Clients report (`https://<host>/ccx/service/<tenant>`). | True         |
| Tenant Name                                        | The name of the Workday Tenant, for example, `acme`. Can be obtained from View API Clients report in Workday application. | True         |
| API Version                                        | Some tenants may be using different API versions. Check in your Workday tenant to determine the version to use. Default is v40.0. | False        |
| Username                                           | The integration system user name in the `Username@TenantName` format. | True         |
| Password                                           | The integration system user password. | True         |
| Trust any certificate (not secure)                 |  | False        |
| Use system proxy settings                          |  | False        |
| Max events per fetch                               | The maximum number of sign on events to retrieve. Large amount of events may cause performance issues. | False        |
| Events Fetch Interval                              |  | False        |

The integration sends requests to `<Server URL>/ccx/service/<Tenant Name>/Identity_Management/<API Version>`.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### workday-get-sign-on-events

***
Returns sign on events extracted from Workday. This command is used for developing/debugging and is to be used with caution, as it can create events, leading to events duplication and exceeding the API request limitation.

#### Base Command

`workday-get-sign-on-events`

#### Input

| **Argument Name**  | **Description**                                                                                                                                                                                      | **Required** |
|--------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| should_push_events | Set this argument to True in order to create events, otherwise the command will only display them. Possible values are: True, False. Default is False.                                               | Required     |
| limit              | The maximum number of events to return. Default is 1000.                                                                                                                                             | Optional     |
| from_date          | The date and time of the earliest event. The default timezone is UTC/GMT. The time format is "{yyyy}-{mm}-{dd}T{hh}:{mm}:{ss}Z". Example: "2021-05-18T13:45:14Z" indicates May 18, 2021, 1:45PM UTC. Default is 1 hour before to_date. The range between from_date and to_date must be less than 24 hours. | Optional     |
| to_date            | The date and time of the latest event. The time format is "{yyyy}-{mm}-{dd}T{hh}:{mm}:{ss}Z". Example: "2021-05-18T13:45:14Z" indicates May 18, 2021, 1:45PM UTC. Default is the current time. | Optional     |
| relative_from_date | The query from date, for example, "5 minutes". Overrides from_date and to_date, and the range ends at the current time. Must be less than 24 hours. | Optional     |

#### Context Output

There is no context output for this command.

## Known Limitations

- Workday rejects any sign-on request whose start and end times are 24 hours or more apart (error `The range for Signon request criteria must be 0-24 hours`). Older events can still be requested, as long as each request covers less than 24 hours.
  - **Fetch events:** each fetch requests the range from the last fetched sign-on to the current time. If the last fetched sign-on is 23 hours and 55 minutes or more in the past (for example, after the instance was disabled or could not connect for a day), the next fetch starts 23 hours and 55 minutes before the current time. Sign-on events before that time are not fetched, and an info-level log message shows the range that was skipped.
  - ***workday-get-sign-on-events***: the range between *from_date* and *to_date* (or *relative_from_date* and the current time) must be less than 24 hours.
- Workday does not return sign-on events sorted by time, so each fetch reads every page of its time range. If a range holds more events than *Max events per fetch*, the fetch shortens the range and collects the rest in the next runs.
