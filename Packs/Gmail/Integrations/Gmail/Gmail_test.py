import datetime
import uuid
from datetime import UTC

import demistomock as demisto
import pytest
from freezegun import freeze_time
from Gmail import validate_gmail_message_id
from test_data import input_data

MOCK_MAIL_NO_LABELS = {
    "internalDate": "1572251535000",
    "historyId": "249781",
    "payload": {
        "mimeType": "multipart/mixed",
        "body": {"size": 0},
        "partId": "",
        "filename": "",
        "headers": [
            {
                "name": "Received",
                "value": "from 1041831412594 named unknown by gmailapi.google.com with "
                "HTTPREST; Mon, 28 Oct 2019 04:32:15 -0400",
            },
            {"name": "Content-Type", "value": 'mixed; boundary="===============4922146810840031257=="'},
            {"name": "MIME-Version", "value": "1.0"},
            {"name": "to", "value": "<some_mail>"},
            {"name": "cc", "value": ""},
            {"name": "bcc", "value": ""},
            {"name": "from", "value": "<some_mail>"},
            {"name": "subject", "value": "a mail subject"},
            {"name": "reply-to", "value": ""},
            {"name": "Date", "value": "Mon, 28 Oct 2019 04:32:15 -0400"},
            {"name": "Message-Id", "value": "<some_id>"},
        ],
        "parts": [
            {
                "mimeType": "text/plain",
                "headers": [
                    {"name": "Content-Type", "value": 'text/plain; charset="utf-8"'},
                    {"name": "MIME-Version", "value": "1.0"},
                    {"name": "Content-Transfer-Encoding", "value": "base64"},
                ],
                "body": {"data": "<data>", "size": 9},
                "partId": "0",
                "filename": "",
            }
        ],
    },
    "snippet": "some info",
    "sizeEstimate": 637,
    "threadId": "<id>",
    "id": "<id>",
}

EXPECTED_GMAIL_CONTEXT = {
    "To": "<some_mail>",
    "Body": "",
    "From": "<some_mail>",
    "Attachments": "",
    "Format": "mixed",
    "Cc": "",
    "Labels": "",
    "Mailbox": "some_mail",
    "Headers": [
        {
            "Name": "Received",
            "Value": "from 1041831412594 named unknown by gmailapi.google.com with HTTPREST; Mon, 28 Oct 2019 04:32:15 -0400",
        },
        {"Name": "Content-Type", "Value": 'mixed; boundary="===============4922146810840031257=="'},
        {"Name": "MIME-Version", "Value": "1.0"},
        {"Name": "to", "Value": "<some_mail>"},
        {"Name": "cc", "Value": ""},
        {"Name": "bcc", "Value": ""},
        {"Name": "from", "Value": "<some_mail>"},
        {"Name": "subject", "Value": "a mail subject"},
        {"Name": "reply-to", "Value": ""},
        {"Name": "Date", "Value": "Mon, 28 Oct 2019 04:32:15 -0400"},
        {"Name": "Message-Id", "Value": "<some_id>"},
    ],
    "Html": None,
    "RawData": None,
    "ThreadId": "<id>",
    "Date": "Mon, 28 Oct 2019 04:32:15 -0400",
    "Bcc": "",
    "Type": "Gmail",
    "ID": "<id>",
    "Subject": "a mail subject",
}


def test_timestamp_to_date():
    from Gmail import create_base_time

    valid_timestamp = "1566819604000"
    valid_header_date = "Mon, 26 Aug 2019 14:40:04 +0300"
    # this does contain the utc time change
    invalid_header_date = "25 Aug 2019 06:25:38"
    # this does contain the utc time change
    semi_valid_header_date = "26 Aug 2019 14:40:04 +0300"
    assert str(create_base_time(valid_timestamp, valid_header_date)) == "Mon, 26 Aug 2019 14:40:04 +0300"
    assert str(create_base_time(valid_timestamp, semi_valid_header_date)) == "Mon, 26 Aug 2019 14:40:04 +0300"
    assert str(create_base_time(valid_timestamp, invalid_header_date)) == "Mon, 26 Aug 2019 11:40:04 -0000"


def test_move_to_gmt():
    from Gmail import move_to_gmt

    valid_header_date = "Mon, 26 Aug 2019 14:40:04 +0300"
    no_utc_header_date = "Mon, 26 Aug 2019 14:40:04 -0000"
    assert str(move_to_gmt(valid_header_date)) == "2019-08-26T11:40:04Z"
    assert str(move_to_gmt(no_utc_header_date)) == "2019-08-26T14:40:04Z"


def test_no_label_mail_context_creation():
    from Gmail import get_email_context

    context_gmail, _, _, _, _ = get_email_context(MOCK_MAIL_NO_LABELS, "some_mail")
    assert context_gmail.get("Labels") == EXPECTED_GMAIL_CONTEXT.get("Labels")
    assert context_gmail.get("To") == EXPECTED_GMAIL_CONTEXT.get("To")
    assert context_gmail.get("From") == EXPECTED_GMAIL_CONTEXT.get("From")
    assert context_gmail.get("Subject") == EXPECTED_GMAIL_CONTEXT.get("Subject")


def test_parse_privileges():
    from Gmail import parse_privileges

    privileges = [
        {"serviceId": "", "privilegeName": "name_no_id"},
        {"serviceId": "", "privilegeName": ""},
        {"serviceId": "id", "privilegeName": "name"},
    ]
    assert sorted(parse_privileges(privileges), key=lambda i: i["Name"]) == sorted(
        [{"ServiceID": "id", "Name": "name"}, {"Name": "name_no_id"}], key=lambda i: i["Name"]
    )


def test_dict_keys_snake_to_camelcase():
    """
    Tests dict_keys_snake_to_camelcase method works as expected.
    e.g. family_name -> familyName
    """
    from Gmail import dict_keys_snake_to_camelcase

    dictionary = {"user_name": "user1", "user_id": "2"}
    assert dict_keys_snake_to_camelcase(dictionary) == {"userName": "user1", "userId": "2"}


def test_labels_to_entry():
    """
    Given:
        gmail label api response

    When:
        executing labels_to_entry function.

    Then:
        the context and human readable are valid
    """
    from Gmail import labels_to_entry

    labels = [
        {"id": "CHAT", "labelListVisibility": "labelHide", "messageListVisibility": "hide", "name": "CHAT", "type": "system"},
        {"id": "SENT", "labelListVisibility": "labelHide", "messageListVisibility": "hide", "name": "SENT", "type": "system"},
    ]
    expected_human_readable = (
        "### test\n|Name|ID|Type|MessageListVisibility|LabelListVisibility|"
        "\n|---|---|---|---|---|\n| CHAT | CHAT | system | hide | labelHide "
        "|\n| SENT | SENT | system | hide | labelHide |\n"
    )
    expected_context_output = [
        {
            "ID": "CHAT",
            "LabelListVisibility": "labelHide",
            "MessageListVisibility": "hide",
            "Name": "CHAT",
            "Type": "system",
            "UserID": "me",
        },
        {
            "ID": "SENT",
            "LabelListVisibility": "labelHide",
            "MessageListVisibility": "hide",
            "Name": "SENT",
            "Type": "system",
            "UserID": "me",
        },
    ]

    result = labels_to_entry("test", labels, "me")
    assert result.outputs == expected_context_output
    assert result.readable_output == expected_human_readable


@pytest.mark.parametrize(
    "params_str, expected_result", [('{"varname" :{"value": "some value", "key": "context key"}}', {"varname": "some value"})]
)
def test_template_params(params_str, expected_result):
    """
    Tests template_params function.
        Given:
            - values are in the form of a JSON document.
        When:
            - sending email.
        Then:
            - the output dictionary is valid.
    """

    from Gmail import template_params

    assert template_params(params_str) == expected_result


@pytest.mark.parametrize(
    "title, response, expected_result",
    [("User 000000000000000000000:", input_data.response_test_users_to_entry, input_data.expected_result_test_users_to_entry)],
)
def test_users_to_entry(title, response, expected_result):
    """
    Tests users_to_entry function.
        Given:
            - gmail get list of users api response.
        When:
            - executing users_to_entry function.
        Then:
            -the outputs, raw response, and human readable are valid.
    """

    from Gmail import users_to_entry

    result = users_to_entry(title, response)
    assert result.readable_output == expected_result.get("expected_human_readable")
    assert result.outputs == expected_result.get("expected_outputs")
    assert result.raw_response == expected_result.get("expected_raw_response")


@pytest.mark.parametrize(
    "title, response, user_id, expected_result",
    [
        (
            "User johndoe@test.com:",
            [input_data.get_auto_replay_result],
            "johndoe@test.com",
            input_data.expected_result_test_autoreply_to_entry,
        )
    ],
)
def test_autoreply_to_entry(title, response, user_id, expected_result):
    """
    Tests autoreply_to_entry function.
        Given:
            -gmail get autoreply api response (from get_autoreply function).
        When:
            - executing autoreply_to_entry function.
        Then:
            -the outputs, raw response, and human readable are valid.
    """

    from Gmail import autoreply_to_entry

    result = autoreply_to_entry(title, response, user_id)
    assert result.readable_output == expected_result.get("expected_human_readable")
    assert result.outputs == expected_result.get("expected_outputs")
    assert result.raw_response == expected_result.get("expected_raw_response")


@pytest.mark.parametrize(
    "title, role, expected_result",
    [("Role 00000000000000000 details:", input_data.role_test_role_to_entry, input_data.expected_result_test_role_to_entry)],
)
def test_role_to_entry(title, role, expected_result):
    """
    Tests role_to_entry function.
        Given:
            - gmail get role api response (from get_role function).
        When:
            - executing role_to_entry function.
        Then:
            -the outputs, raw response, and human readable are valid.
    """

    from Gmail import role_to_entry

    result = role_to_entry(title, role)
    assert result.readable_output == expected_result.get("expected_human_readable")
    assert result.outputs == expected_result.get("expected_outputs")
    assert result.raw_response == expected_result.get("expected_raw_response")


@pytest.mark.parametrize(
    "title, response, expected_result",
    [
        (
            "User Roles of 222222222222222222222:",
            input_data.get_user_role_mock_result,
            input_data.expected_result_user_roles_to_entry,
        )
    ],
)
def test_user_roles_to_entry(title, response, expected_result):
    """
    Tests user_roles_to_entry function.
        Given:
            - gmail get user role api response (from get_user_role function).
        When:
            - executing user_roles_to_entry function.
        Then:
            -the outputs, raw response, and human readable are valid.
    """

    from Gmail import user_roles_to_entry

    result = user_roles_to_entry(title, response)
    assert result.readable_output == expected_result.get("expected_human_readable")
    assert result.outputs == expected_result.get("expected_outputs")
    assert result.raw_response == expected_result.get("expected_raw_response")


@pytest.mark.parametrize(
    "title, response, expected_result",
    [("Tokens:", input_data.get_user_tokens_mock_result, input_data.expected_result_test_tokens_to_entry)],
)
def test_tokens_to_entry(title, response, expected_result):
    """
    Tests tokens_to_entry function.
        Given:
            - gmail get user tokens api response (from get_user_tokens function).
        When:
            - executing tokens_to_entry function.
        Then:
            -the outputs, raw response, and human readable are valid.
    """

    from Gmail import tokens_to_entry

    result = tokens_to_entry(title, response)
    assert result.readable_output == expected_result.get("expected_human_readable")
    assert result.outputs == expected_result.get("expected_outputs")
    assert result.raw_response == expected_result.get("expected_raw_response")


@pytest.mark.parametrize(
    "title, response, to, emailfrom, cc, bcc, body, subject, expected_result",
    [
        (
            "Email sent:",
            [input_data.send_mail_mock_result],
            ["helloworld@gmail.com"],
            "test@gmail.com",
            [],
            [],
            None,
            "ls",
            input_data.expected_result_test_sent_mail_to_entry,
        )
    ],
)
def test_sent_mail_to_entry(title, response, to, emailfrom, cc, bcc, body, subject, expected_result):
    """
    Tests sent_mail_to_entry function.
        Given:
            - gmail send mail api response (from send_mail function).
        When:
            - executing sent_mail_to_entry function.
        Then:
            -the outputs, raw response, and human readable are valid.
    """

    from Gmail import sent_mail_to_entry

    result = sent_mail_to_entry(title, response, to, emailfrom, cc, bcc, body, subject)
    assert result.readable_output == expected_result.get("expected_human_readable")
    assert result.outputs == expected_result.get("expected_outputs")
    assert result.raw_response == expected_result.get("expected_raw_response")


@pytest.mark.parametrize(
    "title, mailbox, response, expected_result",
    [("filters:", "1111111", input_data.list_filters_mock_result, input_data.expected_result_test_filters_to_entry)],
)
def test_filters_to_entry(title, mailbox, response, expected_result):
    """
    Tests filters_to_entry function.
        Given:
            - gmail get filters list api response (from list_filters function).
        When:
            - executing filters_to_entry function.
        Then:
            -the contents and human readable are valid.
    """

    from Gmail import filters_to_entry

    result = filters_to_entry(title, mailbox, response)
    assert result.get("Contents") == expected_result.get("except_contents")
    assert result.get("HumanReadable") == expected_result.get("expected_human_readable")


@pytest.mark.parametrize(
    "mailboxes, expected_result", [(input_data.list_mailboxes, input_data.expected_result_test_mailboxes_to_entry)]
)
def test_mailboxes_to_entry(mailboxes, expected_result):
    """
    Tests mailboxes_to_entry function.
        Given:
            - gmail get message list api response (from search_command function).
        When:
            - executing mailboxes_to_entry function.
        Then:
            -the contents and human readable are valid.
    """

    from Gmail import mailboxes_to_entry

    result = mailboxes_to_entry(mailboxes)
    assert result[0].outputs == expected_result.get("except_contents")
    assert result[0].readable_output == expected_result.get("expected_human_readable")


@pytest.mark.parametrize(
    "title, raw_emails, format_data, mailbox, expected_result",
    [
        (
            'Search in 11111:\nquery: "subject:helloworld"',
            input_data.mails,
            "full",
            "11111",
            input_data.expected_result_test_emails_to_entry,
        )
    ],
)
def test_emails_to_entry(title, raw_emails, format_data, mailbox, expected_result):
    """
    Tests emails_to_entry function.
        Given:
             - gmail get message list api response (from search_command function).
        When:
            - executing emails_to_entry function.
        Then:
            -the contents and human readable are valid.
    """

    from Gmail import emails_to_entry

    result = emails_to_entry(title, raw_emails, format_data, mailbox)
    assert result.get("Contents") == expected_result.get("except_contents")
    assert result.get("HumanReadable") == expected_result.get("expected_human_readable")


def test_forwarding_address_list_command(mocker):
    """
    Tests forwarding_address_list function.
        Given:
             - demisto arg user_id.
        When:
            - executing forwarding_address_list function.
        Then:
            -the raw_response,outputs and readable_output are valid.
    """

    import Gmail
    from Gmail import forwarding_address_list_command

    mocker.patch.object(demisto, "args", return_value={"user_id": "111", "forwarding_email": "test@gmail.com"})
    mocker.patch.object(
        Gmail,
        "forwarding_address_list",
        return_value={
            "forwardingAddresses": [
                {"forwardingEmail": "test1@gmail.com", "verificationStatus": "accepted"},
                {"forwardingEmail": "test2@gmail.com", "verificationStatus": "accepted"},
            ]
        },
    )

    result = forwarding_address_list_command()
    assert result.raw_response == {
        "forwardingAddresses": [
            {"forwardingEmail": "test1@gmail.com", "userId": "111", "verificationStatus": "accepted"},
            {"forwardingEmail": "test2@gmail.com", "userId": "111", "verificationStatus": "accepted"},
        ]
    }
    assert result.outputs == [
        {"forwardingEmail": "test1@gmail.com", "userId": "111", "verificationStatus": "accepted"},
        {"forwardingEmail": "test2@gmail.com", "userId": "111", "verificationStatus": "accepted"},
    ]
    assert (
        result.readable_output
        == '### Forwarding addresses list for: "111"\n|forwardingEmail|\
verificationStatus|\n|---|---|\n| test1@gmail.com | accepted |\n| test2@gmail.com | accepted |\n'
    )


def test_forwarding_address_remove_command(mocker):
    """
    Tests forwarding_address_remove_command function.
        Given:
             - demisto arg user_id and forwarding_email.
        When:
            - executing forwarding_address_remove_command function.
        Then:
            -the raw_response,outputs and readable_output are valid.
    """

    import Gmail
    from Gmail import forwarding_address_remove_command

    mocker.patch.object(demisto, "args", return_value={"user_id": "111", "forwarding_email": "test@gmail.com"})
    mocker.patch.object(Gmail, "forwarding_address_remove", return_value="")

    result = forwarding_address_remove_command()
    assert result.readable_output == 'Forwarding address "test@gmail.com" for "111" was deleted successfully .'


@pytest.mark.parametrize(
    "return_value_from_mocker_args, expected_result",
    [
        ({"user_id": "111", "forwarding_email": "test@gmail.com"}, input_data.expected_result_forwarding_address_get_command_1),
        ({"user_id": "111"}, input_data.expected_result_forwarding_address_get_command_2),
    ],
)
def test_forwarding_address_get_command(mocker, return_value_from_mocker_args, expected_result):
    """
    Tests forwarding_address_get_command function.
        Given:
             - demisto arg user_id.
        When:
            - executing forwarding_address_list function.
        Then:
            -the raw_response,outputs and readable_output are valid.
    """

    import Gmail
    from Gmail import forwarding_address_get_command

    mocker.patch.object(demisto, "args", return_value=return_value_from_mocker_args)
    mocker.patch.object(
        Gmail, "forwarding_address_get", return_value={"forwardingEmail": "test@gmail.com", "verificationStatus": "accepted"}
    )
    mocker.patch.object(
        Gmail,
        "forwarding_address_list",
        return_value={
            "forwardingAddresses": [
                {"forwardingEmail": "test1@gmail.com", "verificationStatus": "accepted"},
                {"forwardingEmail": "test2@gmail.com", "verificationStatus": "accepted"},
                {"forwardingEmail": "test3@gmail.com", "verificationStatus": "accepted"},
            ]
        },
    )

    result = forwarding_address_get_command()
    assert result.raw_response == expected_result.get("raw_response")
    assert result.outputs == expected_result.get("outputs")
    assert result.readable_output == expected_result.get("readable_output")


def test_forwarding_address_add(mocker):
    """
    Tests forwarding_address_get_command function.
        Given:
             - demisto arg user_id.
        When:
            - executing forwarding_address_list function.
        Then:
            -the raw_response,outputs and readable_output are valid.
    """

    import Gmail
    from Gmail import forwarding_address_add_command

    mocker.patch.object(
        Gmail,
        "forwarding_address_add",
        return_value=(
            {"forwardingEmail": "test@gmail.com", "verificationStatus": "accepted", "userId": "me"},
            False,
            {"forwardingEmail": "test@gmail.com", "errorMessage": "", "userId": "me"},
        ),
    )
    mocker.patch.object(demisto, "args", return_value={"user_id": "me", "forwarding_email": "test@gmail.com"})
    result = forwarding_address_add_command()[0]
    assert result.outputs == [{"forwardingEmail": "test@gmail.com", "verificationStatus": "accepted", "userId": "me"}]
    assert (
        result.readable_output
        == '### Forwarding addresses results for "me":\n|forwardingEmail|userId|verificationStatus|\n|\
---|---|---|\n| test@gmail.com | me | accepted |\n'
    )
    assert result.raw_response == [{"forwardingEmail": "test@gmail.com", "verificationStatus": "accepted", "userId": "me"}]


def test_forwarding_address_update(mocker):
    """
    Tests forwarding_address_get_command function.
        Given:
             - demisto arg user_id.
        When:
            - executing forwarding_address_list function.
        Then:
            -the raw_response,outputs and readable_output are valid.
    """

    import Gmail
    from Gmail import forwarding_address_update_command

    mocker.patch.object(
        Gmail,
        "forwarding_address_update",
        return_value=(
            {"enabled": True, "emailAddress": "test@gmail.com", "disposition": "markRead", "userId": "me"},
            None,
            {"emailAddress": "test@gmail.com", "errorMessage": None, "userId": "me"},
        ),
    )
    mocker.patch.object(
        demisto, "args", return_value={"user_id": "me", "forwarding_email": "test@gmail.com", "disposition": "markRead"}
    )
    result = forwarding_address_update_command()[0]
    assert result.outputs == [{"enabled": True, "forwardingEmail": "test@gmail.com", "disposition": "markRead", "userId": "me"}]
    assert (
        result.readable_output
        == '### Forwarding addresses update results for "me":\n|forwardingEmail|userId|disposition|\
enabled|\n|---|---|---|---|\n| test@gmail.com | me | markRead | true |\n'
    )
    assert result.raw_response == [
        {"enabled": True, "forwardingEmail": "test@gmail.com", "disposition": "markRead", "userId": "me"}
    ]


def test_no_date_mail():
    """
    Tests get_email_context function.
        Given:
             - An email without a valid date header.
        When:
            - executing get_email_context function.
        Then:
            -the 'Date' is valid.
    """
    from email.utils import format_datetime

    from Gmail import get_email_context

    expected_date = datetime.datetime(2020, 12, 21, 20, 11, 57, tzinfo=UTC)
    context_gmail, _, _, occurred, is_valid = get_email_context(input_data.email_without_date, "some_mail")
    # check that the x-received date was usd
    assert occurred.timestamp() == expected_date.timestamp()
    assert is_valid
    assert context_gmail.get("Date") == format_datetime(expected_date)


class MockMessages:
    def messages(self):
        return MockListAndGet()


class MockExecuteMessagesList:
    def execute(self):
        return input_data.service_result


class MockExecute:
    def __init__(self, name, userId, pageToken, q, msgid):
        self.name = name
        self.user_id = userId
        self.pageToken = pageToken
        self.q = q
        self.msgid = msgid

    def message(self):
        if self.msgid == "1845fa4c3a5618cb":
            return input_data.first_message
        else:
            return input_data.second_message
        return 0

    def execute(self):
        if self.name == "list":
            if self.pageToken:
                return input_data.service_result_with_pageToken
            else:
                return input_data.service_result_without_pageToken
        if self.name == "get":
            return self.message()
        return None


class MockListAndGet:
    def list(self, userId, maxResults, pageToken, q):
        return MockExecute("list", 0, pageToken, q, 0)

    def get(self, id, userId):
        return MockExecute("get", userId, None, 0, id)


class MockService:
    def users(self):
        return MockMessages()


@pytest.mark.parametrize(
    "return_value_get_last_run, expected_result",
    [
        ({"lastRun": "2018-10-24T14:13:20+00:00", "gmt_time": "2017-10-24T14:13:20Z"}, input_data.first_incident_result),
        (
            {"lastRun": "2018-10-24T14:13:20+00:00", "gmt_time": "2017-10-24T14:13:20Z", "page_token": "02582292467408105606"},
            input_data.second_incident_result,
        ),
    ],
)
@freeze_time("2012-10-24 14:13:20", tz_offset=+0)
def test_fetch_incidents(mocker, return_value_get_last_run, expected_result):
    """
    Tests fetch_incidents function.
        Given:
             - lastRun object.
        When:
            - executing fetch_incidents function.
        Then:
            - the incidents are valid.
    """

    import Gmail
    from Gmail import fetch_incidents

    service = MockService()
    mocker.patch.object(Gmail, "get_service", return_value=service)
    mocker.patch.object(demisto, "params", return_value={"queryUserKey": "111", "query": "", "fetch_limit": "1"})
    mocker.patch.object(demisto, "getLastRun", return_value=return_value_get_last_run)
    incidents = fetch_incidents()
    assert incidents == expected_result


def test_last_run_after_fetch_incidents(mocker):
    """
    Tests the result of last_run obj after fetch_incidents.
        Given:
             - lastRun object.
        When:
            - executing fetch_incidents function.
        Then:
            - verify the gmt_time in setLastRun is the newest message + 1 sec.
    """
    import Gmail
    from Gmail import fetch_incidents

    messages_gen = (message for message in [input_data.third_message, input_data.fourth_message])

    def mocked_get_message():
        return next(messages_gen)

    mocked_messages = {
        "messages": [
            {"id": "1845fa4c3a5618cd", "threadId": "1845fa4c3a5618cd"},
            {"id": "1845fa4c2d5dfbb1", "threadId": "1845fa4c2d5dfbb1"},
        ]
    }

    mocked_get_service = mocker.patch.object(Gmail, "get_service")
    mocked_get_service().users().messages().list().execute.return_value = mocked_messages
    mocked_get_service().users().messages().get().execute.side_effect = mocked_get_message
    mocker.patch.object(demisto, "setLastRun")
    mocker.patch.object(demisto, "params", return_value={"queryUserKey": "111", "query": "", "fetch_limit": "1"})
    mocker.patch.object(demisto, "getLastRun", return_value={"gmt_time": "2017-10-24T14:13:20Z"})

    fetch_incidents()

    assert demisto.setLastRun.call_args[0][0]["gmt_time"] == "2022-11-10T03:45:45Z"


INITIAL_GMT_TIME = "2017-10-24T14:13:20Z"


def _mock_fetch_with_failing_email(mocker, error: Exception, skip_unparsable_emails: bool, fail_in: str = "get", last_run=None):
    """
    Sets up fetch_incidents with 3 listed emails, where the second one ('bad_id') fails with `error`.
    fail_in="get" raises while retrieving the email, fail_in="parse" raises while parsing it.
    Returns the setLastRun mock, the updateModuleHealth mock and the mocked messages().get method.
    """
    import Gmail

    listed_ids = ["1845fa4c3a5618cd", "bad_id", "1845fa4c2d5dfbb1"]
    emails = {"1845fa4c3a5618cd": input_data.third_message, "1845fa4c2d5dfbb1": input_data.fourth_message}

    def get_side_effect(id=None, userId=None):
        request = mocker.Mock()
        if id == "bad_id":
            if fail_in == "get":
                request.execute.side_effect = error
            else:
                request.execute.return_value = {"id": "bad_id"}
        else:
            request.execute.return_value = emails[id]
        return request

    mocked_messages = mocker.Mock()
    mocked_messages.list.return_value.execute.return_value = {"messages": [{"id": msg_id} for msg_id in listed_ids]}
    mocked_messages.get.side_effect = get_side_effect
    mocked_service = mocker.Mock()
    mocked_service.users.return_value.messages.return_value = mocked_messages
    mocker.patch.object(Gmail, "get_service", return_value=mocked_service)

    if fail_in == "parse":
        original_mail_to_incident = Gmail.mail_to_incident

        def mail_to_incident_side_effect(msg, service, user_key):
            if msg.get("id") == "bad_id":
                raise error
            return original_mail_to_incident(msg, service, user_key)

        mocker.patch.object(Gmail, "mail_to_incident", side_effect=mail_to_incident_side_effect)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"queryUserKey": "111", "query": "", "fetch_limit": "3", "skip_unparsable_emails": skip_unparsable_emails},
    )
    mocker.patch.object(demisto, "getLastRun", return_value=last_run or {"gmt_time": INITIAL_GMT_TIME})
    mocker.patch.object(demisto, "error")  # demistomock prints to stdout, which the conftest fails on
    return mocker.patch.object(demisto, "setLastRun"), mocker.patch.object(demisto, "updateModuleHealth"), mocked_messages.get


def _http_error(status_code: int):
    from googleapiclient.errors import HttpError
    import httplib2

    return HttpError(httplib2.Response({"status": status_code}), b"error")


def _decode_ratio_error():
    from httplib2.decode import DecodeRatioError

    return DecodeRatioError("Amplification ratio 107.1 (14035850/131072) exceeds limit 100")


@pytest.mark.parametrize(
    "error_factory, fail_in",
    [
        (_decode_ratio_error, "get"),
        (lambda: _http_error(400), "get"),
        (lambda: _http_error(404), "get"),
        (lambda: ValueError("Malformed MIME structure"), "parse"),
    ],
    ids=["decode_ratio_error", "http_400", "http_404", "parsing_error"],
)
def test_fetch_incidents_skips_email_specific_error(mocker, error_factory, fail_in):
    """
    Given:
        - skip_unparsable_emails is enabled.
        - One email fails with an error caused by the email itself (decompression error, HTTP 400/404, parsing error).
    When:
        - Running fetch_incidents.
    Then:
        - The other emails are still returned as incidents.
        - The failing email is added to ignore_ids and the fetch time moves forward.
        - A warning (is_error=False) naming the skipped message ID is sent to the fetch history.
    """
    from Gmail import fetch_incidents

    mock_set_last_run, mock_module_health, _ = _mock_fetch_with_failing_email(
        mocker, error_factory(), skip_unparsable_emails=True, fail_in=fail_in
    )

    incidents = fetch_incidents()

    assert len(incidents) == 2
    last_run = mock_set_last_run.call_args[0][0]
    assert last_run["ignore_ids"] == ["bad_id"]
    assert last_run["ignore_list_used"] is True
    assert last_run["gmt_time"] != INITIAL_GMT_TIME
    mock_module_health.assert_called_once()
    assert "message ID bad_id" in mock_module_health.call_args[0][0]
    assert mock_module_health.call_args[1] == {"is_error": False}


def test_fetch_incidents_second_run_does_not_retry_skipped_email(mocker):
    """
    Given:
        - skip_unparsable_emails is enabled and one email always fails with a decompression error.
    When:
        - Running fetch_incidents twice, feeding the saved last run into the second run.
    Then:
        - The second run does not retrieve the failing email again and does not fail.
        - The failing email stays in ignore_ids.
    """
    from Gmail import fetch_incidents

    mock_set_last_run, _, _ = _mock_fetch_with_failing_email(mocker, _decode_ratio_error(), skip_unparsable_emails=True)
    fetch_incidents()
    first_last_run = mock_set_last_run.call_args[0][0]

    mock_set_last_run, mock_module_health, mocked_get = _mock_fetch_with_failing_email(
        mocker, _decode_ratio_error(), skip_unparsable_emails=True, last_run=first_last_run
    )
    fetch_incidents()

    assert "bad_id" not in [call.kwargs.get("id") for call in mocked_get.call_args_list]
    assert "bad_id" in mock_set_last_run.call_args[0][0]["ignore_ids"]
    mock_module_health.assert_not_called()


def test_fetch_incidents_unparsable_email_fails_by_default(mocker):
    """
    Given:
        - skip_unparsable_emails is disabled (default).
        - One email fails with a decompression error.
    When:
        - Running fetch_incidents.
    Then:
        - The error is raised (the fetch fails as before) and the last run is not updated.
    """
    from httplib2.decode import DecodeRatioError
    from Gmail import fetch_incidents

    mock_set_last_run, mock_module_health, _ = _mock_fetch_with_failing_email(
        mocker, _decode_ratio_error(), skip_unparsable_emails=False
    )

    with pytest.raises(DecodeRatioError):
        fetch_incidents()

    mock_set_last_run.assert_not_called()
    mock_module_health.assert_not_called()


def _google_refresh_error():
    from google.auth.exceptions import RefreshError

    return RefreshError("token refresh failed")


def _incomplete_read_error():
    import http.client

    return http.client.IncompleteRead(b"partial attachment")


@pytest.mark.parametrize(
    "error_factory, fail_in",
    [
        *[(lambda code=code: _http_error(code), "get") for code in (401, 403, 429, 500, 503)],
        (lambda: TimeoutError("timed out"), "get"),
        (lambda: ConnectionResetError("connection reset"), "get"),
        (lambda: __import__("httplib2").ServerNotFoundError("Unable to find the server"), "get"),
        (_google_refresh_error, "get"),
        (lambda: Exception("unknown error while retrieving"), "get"),
        (lambda: TimeoutError("timed out while downloading an attachment"), "parse"),
        (_incomplete_read_error, "parse"),
    ],
    ids=[
        "http_401",
        "http_403",
        "http_429",
        "http_500",
        "http_503",
        "timeout",
        "connection_reset",
        "server_not_found",
        "google_auth_refresh",
        "unknown_get_error",
        "timeout_during_parsing",
        "incomplete_read_during_parsing",
    ],
)
def test_fetch_incidents_does_not_skip_non_email_errors(mocker, error_factory, fail_in):
    """
    Given:
        - skip_unparsable_emails is enabled.
        - One email fails with an error that is not caused by the email (network, auth, quota, server or unknown
          retrieval error).
    When:
        - Running fetch_incidents.
    Then:
        - The error is raised instead of skipping the email, so the email is not lost and is fetched again next run.
    """
    from Gmail import fetch_incidents

    error = error_factory()
    mock_set_last_run, mock_module_health, _ = _mock_fetch_with_failing_email(
        mocker, error, skip_unparsable_emails=True, fail_in=fail_in
    )

    with pytest.raises(type(error)):
        fetch_incidents()

    mock_set_last_run.assert_not_called()
    mock_module_health.assert_not_called()


@pytest.mark.parametrize(
    "error_factory, during_parsing, expected",
    [
        (_decode_ratio_error, False, True),
        (lambda: __import__("httplib2.decode", fromlist=["DecodeLimitError"]).DecodeLimitError("too big"), False, True),
        (lambda: __import__("httplib2").FailedToDecompressContent("failed", {}, b""), False, True),
        (lambda: _http_error(400), False, True),
        (lambda: _http_error(404), False, True),
        (lambda: _http_error(429), False, False),
        (lambda: _http_error(500), False, False),
        (TimeoutError, True, False),
        (lambda: __import__("httplib2").ServerNotFoundError(), True, False),
        (_google_refresh_error, True, False),
        (_incomplete_read_error, True, False),
        (lambda: ValueError("bad email"), True, True),
        (lambda: ValueError("unknown"), False, False),
    ],
)
def test_is_email_specific_error(error_factory, during_parsing, expected):
    """
    Given:
        - An error raised while retrieving or parsing an email.
    When:
        - Calling is_email_specific_error.
    Then:
        - Only errors caused by the email itself are email-specific.
    """
    from Gmail import is_email_specific_error

    assert is_email_specific_error(error_factory(), during_parsing=during_parsing) is expected


EMAIL_NO_INTERNALDATE = input_data.email_without_date
EXPECTED_OCCURRED_NO_INTERNALDATE = datetime.datetime(2020, 12, 21, 20, 11, 57, tzinfo=UTC)
EMAIL_INTERNALDATE_EARLY = input_data.email_with_early_internalDate
EXPECTED_OCCURRED_INTERNALDATE_EARLY = datetime.datetime(2020, 12, 21, 20, 11, 40, tzinfo=UTC)
EMAIL_HEADER_EARLY = input_data.email_with_internalDate_header_early
EXPECTED_OCCURRED_HEADER_EARLY = datetime.datetime(2020, 12, 21, 20, 11, 57, tzinfo=UTC)
EMAIL_NO_HEADER = input_data.email_no_header
EXPECTED_OCCURRED_NO_HEADER = datetime.datetime(2020, 12, 21, 20, 11, 58, tzinfo=UTC)
EMAIL_NO_DATE = input_data.email_no_date
EXPECTED_OCCURRED_NO_DATE = datetime.datetime(2020, 12, 22, 14, 13, 20, tzinfo=UTC)


@pytest.mark.parametrize(
    "email_data, expected_occurred, expected_occurred_is_valid",
    [
        # no internalDate
        (EMAIL_NO_INTERNALDATE, EXPECTED_OCCURRED_NO_INTERNALDATE, True),
        # both internalDate and date header, but the internalDate is earlier
        (EMAIL_INTERNALDATE_EARLY, EXPECTED_OCCURRED_INTERNALDATE_EARLY, True),
        # both internalDate and date header, but the date header is earlier
        (EMAIL_HEADER_EARLY, EXPECTED_OCCURRED_HEADER_EARLY, True),
        # no date in the headers
        (EMAIL_NO_HEADER, EXPECTED_OCCURRED_NO_HEADER, True),
        # no internalDate and no date in the headers -> datetime.now
        (EMAIL_NO_DATE, EXPECTED_OCCURRED_NO_DATE, False),
    ],
)
@freeze_time("2020-12-22 14:13:20", tz_offset=+0)
def test_get_occurred_date(email_data, expected_occurred, expected_occurred_is_valid):
    """
    Tests test_get_occurred_date function.
        Given:
             - case A: an email without an internalDate.
             - case B: an email with an internalDate and a date header, but the internalDate is earlier.
             - case C: an email with an internalDate and a date header, but the date header is earlier.
             - case D: an email without a date in the headers.
             - case E: an email without an internalDate and no date in the headers.
        When:
            - executing test_get_occurred_date function.
        Then:
            - the occurred date is valid and corresponding to the date in the email.
            - case A: the occurred date is the date in the headers.
            - case B: the occurred date is the date in the internalDate.
            - case C: the occurred date is the date in the date header.
            - case D: the occurred date is the date in the internalDate.
            - case E: the occurred date is the current date in UTC (datetime.now).
    """
    from Gmail import get_occurred_date

    occurred, occurred_is_valid = get_occurred_date(email_data)
    assert str(occurred) == str(expected_occurred)
    assert occurred == expected_occurred
    assert occurred_is_valid is expected_occurred_is_valid


def test_get_date_from_email_header():
    """
    Tests test_get_occurred_date function.
        Given:
             - an email header with a date.
        When:
            - executing get_date_from_email_header function.
        Then:
            - the date is valid and corresponding to the date in the header.
    """

    from Gmail import get_date_from_email_header

    result = get_date_from_email_header(
        "by 2002:a9d:4b03:: with SMTP id q3mr13206164otf.88.1608581517297;\
            Mon, 21 Dec 2020 12:11:57 -0800 (PST)"
    )
    assert str(result) == "2020-12-21 12:11:57-08:00"
    assert result == datetime.datetime(
        2020, 12, 21, 12, 11, 57, tzinfo=datetime.timezone(datetime.timedelta(days=-1, seconds=57600))
    )


def test_get_date_isoformat_server():
    """
    Tests test_get_occurred_date function.
        Given:
             - a datetime object.
        When:
            - executing test_get_date_isoformat_server function.
        Then:
            - the date string is valid.
    """
    from Gmail import get_date_isoformat_server

    date = get_date_isoformat_server(
        datetime.datetime(2022, 11, 9, 22, 45, 44, tzinfo=datetime.timezone(datetime.timedelta(days=-1, seconds=68400)))
    )
    assert date == "2022-11-10T03:45:44Z"


def test_parse_date_isoformat_server():
    """
    Tests parse_date_isoformat_server function.
        Given:
             - a string that represents a date.
        When:
            - executing parse_date_isoformat_server function.
        Then:
            - the datetime is valid.
    """
    from Gmail import parse_date_isoformat_server

    date = parse_date_isoformat_server("2017-10-24T14:13:20Z")
    assert date == datetime.datetime(2017, 10, 24, 14, 13, 20, tzinfo=UTC)
    assert str(date) == "2017-10-24 14:13:20+00:00"


@pytest.mark.parametrize(
    "fields, expected_result",
    [
        (None, None),
        ("test", None),
        ("test,test", None),
        ("id", None),
        ("subject", ["Subject", "ID"]),
        ("subject,html", ["Subject", "Html", "ID"]),
    ],
)
def test_format_fields_argument(fields: str | None, expected_result: list[str] | None):
    """
    Given:
        - A string or None in fields argument.

    When:
        - `format_fields_argument` is called with the fields.

    Then:
        Ensure:
        - When given None returns None
        - When an invalid field is given, None is returned
        - When valid fields are given the list returned contains the given fields
        - When valid fields are given, the ID field will always be included in the list
    """
    from CommonServerPython import argToList
    from Gmail import format_fields_argument

    assert format_fields_argument(argToList(fields)) == expected_result


@pytest.mark.parametrize(
    "full_mail, filter_fields, expected_result",
    [
        (
            {
                "Type": "Gmail",
                "Mailbox": "test",
                "ID": "id",
                "ThreadId": "test",
                "Labels": "test",
                "Headers": "test",
                "Attachments": "test",
                "RawData": "test",
                "Format": "test",
                "Subject": "test",
                "From": "test",
                "To": "test",
                "Body": "test",
                "Cc": "test",
                "Bcc": "test",
                "Date": "test",
                "Html": "test",
            },
            ["ID", "Labels", "From"],
            {
                "ID": "id",
                "Labels": "test",
                "From": "test",
            },
        )
    ],
)
def test_filter_by_fields(full_mail: dict[str, str], filter_fields: list[str], expected_result: dict[str, str]):
    """
    Given:
        - A full mail object, a list of filter fields.
    When:
        - `filter_by_fields` is called.
    Then:
        - Ensure the email is filtered by the fields that given.
    """
    from Gmail import filter_by_fields

    assert filter_by_fields(full_mail, filter_fields) == expected_result


def test_handle_html_image_with_new_line(mocker):
    """
    Given:
        - html body of a message with an attached base64 image.
    When:
        - run handle_html function.
    Then:
        - Ensure attachments list contains correct data, name and cid fields.
    """
    import Gmail

    mocker.patch.object(demisto, "uniqueFile", return_value="1234567")
    mocker.patch.object(demisto, "getFilePath", return_value={"path": "", "name": ""})
    mocker.patch.object(uuid, "uuid4", return_value="111111111")
    htmlBody = """
<html>
    <body>
        <img\n\t\t\t\t\t  src="data:image/png;base64,Aa=="/>
    </body>
</html>"""

    expected_attachments = [
        {
            "maintype": "image",
            "subtype": "png",
            "data": b"\x01",
            "name": "image0.png",
            "cid": "image0.png@11111111_11111111",
            "ID": "image0.png@11111111_11111111",
        }
    ]
    expected_cleanBody = (
        """\n<html>\n    <body>\n        <img\n\t\t\t\t\t  src="cid:image0.png@11111111_11111111"/>\n    </body>\n</html>"""  # noqa: E501
    )

    cleanBody, attachments = Gmail.handle_html(htmlBody)

    assert expected_cleanBody == cleanBody
    assert expected_attachments == attachments


part_test1 = [
    {
        "filename": "image-1.png",
        "headers": [{"name": "Content-ID", "value": "<5678>"}, {"name": "Content-Disposition", "value": "inline"}],
        "body": {"attachmentId": "1234"},
        "mimeType": "",
    }
]

part_test2 = [
    {
        "filename": "image-1.png",
        "headers": [{"name": "Content-ID", "value": "5678"}, {"name": "Content-Disposition", "value": "inline"}],
        "body": {"attachmentId": "1234"},
        "mimeType": "",
    }
]

part_test3 = [
    {
        "filename": "image-1.png",
        "headers": [{"name": "Content-ID", "value": "None"}, {"name": "Content-Disposition", "value": "attachment"}],
        "body": {"attachmentId": "1234"},
        "mimeType": "",
    }
]


@pytest.mark.parametrize(
    "part, expected_result",
    [
        (part_test1, ("", "", [{"ID": "1234", "Name": "5678-attachmentName-image-1.png"}])),
        (part_test2, ("", "", [{"ID": "1234", "Name": "5678-attachmentName-image-1.png"}])),
        (part_test3, ("", "", [{"ID": "1234", "Name": "image-1.png"}])),
    ],
)
def test_parse_mail_parts(part, expected_result):
    """
    Given:
        - Part of message from gmail API response.
    When:
        - run parse_mail_parts function.
    Then:
        - Ensure attachment's name was correctly constructed and parsing was correctly done.
    """
    from Gmail import parse_mail_parts

    result = parse_mail_parts(part)
    assert result == expected_result


@pytest.mark.parametrize(
    "part, expected_result",
    [
        (part_test1, ("", "", [{"ID": "1234", "Name": "image-1.png"}])),
        (part_test2, ("", "", [{"ID": "1234", "Name": "image-1.png"}])),
        (part_test3, ("", "", [{"ID": "1234", "Name": "image-1.png"}])),
    ],
)
def test_parse_mail_parts_use_legacy_name(monkeypatch, part, expected_result):
    """
    Given:
        - Part of message from Gmail API response.
    When:
        - Run parse_mail_parts function LEGACY_NAME is true.
    Then:
        - Ensure attachment's name was correctly constructed and parsing was correctly done.
    """
    from Gmail import parse_mail_parts

    monkeypatch.setattr("Gmail.LEGACY_NAME", True)
    result = parse_mail_parts(part)
    assert result == expected_result


@pytest.mark.parametrize("display_name", [("Sender Name"), (None)])
def test_send_mail_sender_display_name(mocker, display_name):
    """
    Given:
        - sender_display_name.
    When:
        - The send_mail function is called and the email message is constructed.
    Then:
        - Ensure that the encoded message contains the correct 'From' field with the sender_display_name.
    """
    import Gmail
    from Gmail import send_mail

    mocked_get_service = mocker.patch.object(Gmail, "get_service")
    mocked_get_service().users().messages().list().execute.return_value = {"id": "mock_id"}
    mock_b64encode = mocker.patch("base64.urlsafe_b64encode")
    send_mail(
        [],
        "sender@example.com",
        "",
        "",
        [],
        [],
        [],
        None,
        "",
        [],
        [],
        [],
        [],
        None,
        [],
        [],
        None,
        display_name,
        None,
        None,
        False,
    )

    args, _ = mock_b64encode.call_args
    encoded_bytes = args[0]  #  This is the bytes before encoding
    message_str = encoded_bytes.decode("utf-8")
    if display_name:
        expected_from_header = f"{display_name} <sender@example.com>"
    else:
        expected_from_header = "sender@example.com"

    assert f"from: {expected_from_header}" in message_str


def test_search_command_with_next_page_token(mocker):
    """
    Tests search_command function with nextPageToken.
        Given:
            - A search query that returns results with a nextPageToken.
        When:
            - Executing search_command function.
        Then:
            - The result contains the nextPageToken in the context.
    """
    import Gmail
    from Gmail import search_command

    mocker.patch.object(
        Gmail,
        "search",
        return_value=(
            [input_data.first_message],
            "subject:test",
            "next_page_token_123",
        ),
    )

    mocker.patch.object(demisto, "args", return_value={"user-id": "test@example.com", "subject": "test", "max-results": "100"})

    result = search_command()

    assert result is not None
    assert "EntryContext" in result
    assert "GmailEmails" in result["EntryContext"]
    assert result["EntryContext"]["GmailEmails"]["NextPageToken"] == "next_page_token_123"


def test_search_command_without_next_page_token(mocker):
    """
    Tests search_command function without nextPageToken.
        Given:
            - A search query that returns results without a nextPageToken.
        When:
            - Executing search_command function.
        Then:
            - The result does not contain the nextPageToken in the context.
    """
    import Gmail
    from Gmail import search_command

    mocker.patch.object(
        Gmail,
        "search",
        return_value=(
            [input_data.first_message],
            "subject:test",
            None,
        ),
    )

    mocker.patch.object(demisto, "args", return_value={"user-id": "test@example.com", "subject": "test", "max-results": "100"})

    result = search_command()

    assert result is not None
    assert "EntryContext" in result
    assert "GmailEmails" not in result["EntryContext"]


class TestValidateGmailMessageId:
    """Tests for the validate_gmail_message_id function."""

    def test_valid_internal_id(self):
        """Test that a valid Gmail internal ID passes validation."""
        assert validate_gmail_message_id("18a1b2c3d4e5f6g7") == "18a1b2c3d4e5f6g7"

    def test_valid_internal_id_with_whitespace(self):
        """Test that leading/trailing whitespace is stripped."""
        assert validate_gmail_message_id("  18a1b2c3d4e5f6g7  ") == "18a1b2c3d4e5f6g7"

    def test_empty_message_id(self):
        """Test that an empty message ID raises ValueError."""
        with pytest.raises(ValueError, match="'message-id' argument is required"):
            validate_gmail_message_id("")

    def test_none_message_id(self):
        """Test that a None message ID raises ValueError."""
        with pytest.raises(ValueError, match="'message-id' argument is required"):
            validate_gmail_message_id(None)

    def test_whitespace_only_message_id(self):
        """Test that a whitespace-only message ID raises ValueError."""
        with pytest.raises(ValueError, match="'message-id' argument is required"):
            validate_gmail_message_id("   ")

    def test_rfc822_message_id_with_angle_brackets(self):
        """Test that an RFC 822 Message-ID with angle brackets is rejected."""
        with pytest.raises(ValueError, match="Invalid Gmail message ID"):
            validate_gmail_message_id("<CABx+XJ@mail.gmail.com>")

    def test_rfc822_message_id_with_at_sign(self):
        """Test that a message ID containing '@' is rejected."""
        with pytest.raises(ValueError, match="Invalid Gmail message ID"):
            validate_gmail_message_id("CABx+XJ@mail.gmail.com")

    def test_message_id_with_spaces(self):
        """Test that a message ID containing spaces (potential injection) is rejected."""
        with pytest.raises(ValueError, match="Invalid Gmail message ID"):
            validate_gmail_message_id("fake_id OR in:anywhere")

    def test_message_id_with_angle_brackets_only(self):
        """Test that angle brackets alone are rejected."""
        with pytest.raises(ValueError, match="Invalid Gmail message ID"):
            validate_gmail_message_id("<some_id>")


@pytest.mark.parametrize(
    "function_name, function_args",
    [
        ("forwarding_address_list", ("user@example.com",)),
        ("forwarding_address_get", ("user@example.com", "forward@example.com")),
        ("get_autoreply", ("user@example.com",)),
    ],
)
def test_read_only_settings_commands_request_minimal_scope(mocker, function_name, function_args):
    """
    Given:
        - A read-only Gmail settings function (forwarding addresses list/get, autoreply get).
    When:
        - The function builds the Gmail service.
    Then:
        - Only the gmail.settings.basic scope is requested, so a service account that was not
          granted https://mail.google.com/ in domain-wide delegation can still run the command.
    """
    import Gmail

    mocked_get_service = mocker.patch.object(Gmail, "get_service")

    getattr(Gmail, function_name)(*function_args)

    requested_scopes = mocked_get_service.call_args.kwargs.get("additional_scopes") or mocked_get_service.call_args.args[2]
    assert requested_scopes == ["https://www.googleapis.com/auth/gmail.settings.basic"]


def test_get_credentials_does_not_accumulate_scopes(mocker):
    """
    Given:
        - Two consecutive get_credentials calls with different additional scopes.
    When:
        - Building credentials for each call.
    Then:
        - The second call does not carry over the first call's scopes, and the module-level SCOPES is unchanged.
    """
    import Gmail

    mocker.patch.object(Gmail, "PRIVATE_KEY_CONTENT", "{}")
    mocked_from_info = mocker.patch.object(Gmail.service_account.Credentials, "from_service_account_info")
    original_scopes = list(Gmail.SCOPES)

    Gmail.get_credentials(additional_scopes=["scope-a"], delegated_user="user@example.com")
    Gmail.get_credentials(additional_scopes=["scope-b"], delegated_user="user@example.com")

    with_scopes_calls = mocked_from_info.return_value.with_scopes.call_args_list
    assert with_scopes_calls[1].args[0] == [*original_scopes, "scope-b"]
    assert original_scopes == Gmail.SCOPES


# The PSIRT case from XSUP-83877: relayed through a Google Group, so the internalDate (21:27:33) is earlier
# than the arrival in the mailbox (top X-Received, 21:28:14). The previous fetch saved a cursor of 21:27:36.
RELAYED_MSG = {
    "id": "relayed_id",
    "internalDate": "1796765253000",  # 2026-12-08T21:27:33Z
    "payload": {"headers": [{"name": "X-Received", "value": "by 2002:a05:6214:1d0b; Tue, 08 Dec 2026 21:28:14 +0000"}]},
}
RELAYED_OCCURRED = datetime.datetime(2026, 12, 8, 21, 27, 33, tzinfo=UTC)
RELAYED_ARRIVAL = datetime.datetime(2026, 12, 8, 21, 28, 14, tzinfo=UTC)
CURSOR_BETWEEN = "2026-12-08T21:27:36Z"


@pytest.mark.parametrize(
    "email_data, expected",
    [
        (RELAYED_MSG, RELAYED_ARRIVAL),  # header wins over an earlier internalDate
        # no date header: internalDate
        ({"internalDate": "1796765253000", "payload": {"headers": [{"name": "Subject", "value": "x"}]}}, RELAYED_OCCURRED),
        ({"payload": {"headers": [{"name": "Subject", "value": "x"}]}}, None),  # no date at all
    ],
)
def test_get_arrival_date(email_data, expected):
    """
    Given:
        - An email with an X-Received header later than its internalDate, one with only an internalDate, one with neither.
    When:
        - Calling get_arrival_date.
    Then:
        - The header date is used first, the internalDate is the fallback, and None is returned when there is no date.
    """
    from Gmail import get_arrival_date

    assert get_arrival_date(email_data) == expected


@freeze_time("2026-12-08 21:28:00", tz_offset=+0)
def test_get_arrival_date_future_header_capped():
    """
    Given:
        - An email whose X-Received header (21:28:14) is later than the current time (21:28:00).
    When:
        - Calling get_arrival_date.
    Then:
        - The current time is returned, so the fetch cursor can't move past emails that haven't arrived yet.
    """
    from Gmail import get_arrival_date

    assert get_arrival_date(RELAYED_MSG) == datetime.datetime(2026, 12, 8, 21, 28, 0, tzinfo=UTC)


def _run_fetch_with_msgs(mocker, last_run, msgs, next_page_token=""):
    """Run fetch_incidents with the given messages listed, mocking mail_to_incident. Returns (incidents, saved last run)."""
    import Gmail

    by_id = {m["id"]: m for m in msgs}
    service = mocker.patch.object(Gmail, "get_service").return_value
    service.users().messages().list().execute.return_value = {
        "messages": [{"id": m["id"]} for m in msgs],
        "nextPageToken": next_page_token,
    }
    service.users().messages().get.side_effect = lambda id, userId: mocker.Mock(execute=lambda: by_id[id])
    mocker.patch.object(
        Gmail,
        "mail_to_incident",
        side_effect=lambda msg, *_: ({"name": msg["id"]}, Gmail.get_occurred_date(msg)[0], True),
    )
    mocker.patch.object(demisto, "params", return_value={"queryUserKey": "111", "query": "", "fetch_limit": "50"})
    mocker.patch.object(demisto, "getLastRun", return_value=last_run)
    set_last_run = mocker.patch.object(demisto, "setLastRun")
    incidents = Gmail.fetch_incidents()
    return incidents, set_last_run.call_args[0][0]


def test_fetch_incidents_relayed_email_not_skipped(mocker):
    """
    Given:
        - A last run saved by this version, with a cursor (21:27:36) between the email's internalDate and its arrival.
    When:
        - Running fetch_incidents and the query returns the relayed email.
    Then:
        - The email is fetched (it used to be skipped as "lower date"), its occurred time is unchanged,
          and the cursor moves to its arrival + 1 second.
    """
    incidents, last_run = _run_fetch_with_msgs(mocker, {"gmt_time": CURSOR_BETWEEN, "cursor_type": "arrival"}, [RELAYED_MSG])

    assert [i["name"] for i in incidents] == ["relayed_id"]
    assert last_run["gmt_time"] == "2026-12-08T21:28:15Z"
    assert last_run["last_fetched_ids"] == ["relayed_id"]
    assert last_run["cursor_type"] == "arrival"


def test_fetch_incidents_legacy_last_run_keeps_old_skip_once(mocker):
    """
    Given:
        - A last run saved by an older version (no cursor_type), so its cursor was built from the occurred date.
    When:
        - Running fetch_incidents once after the upgrade.
    Then:
        - The old occurred-based skip check is used for this run only, so emails fetched by the old version are not
          created again, and the saved last run switches to the arrival cursor.
    """
    incidents, last_run = _run_fetch_with_msgs(mocker, {"gmt_time": CURSOR_BETWEEN}, [RELAYED_MSG])

    assert incidents == []
    assert last_run["cursor_type"] == "arrival"
    assert last_run["gmt_time"] == "2026-12-08T21:28:15Z"


def test_fetch_incidents_legacy_last_run_while_paging(mocker):
    """
    Given:
        - A last run saved by an older version, and the query result has another page.
    When:
        - Running fetch_incidents.
    Then:
        - The cursor is kept and the last run stays legacy until the paging ends.
    """
    _, last_run = _run_fetch_with_msgs(mocker, {"gmt_time": CURSOR_BETWEEN}, [RELAYED_MSG], next_page_token="token")

    assert last_run["gmt_time"] == CURSOR_BETWEEN
    assert last_run["cursor_type"] is None


def test_fetch_incidents_no_duplicate_from_previous_run(mocker):
    """
    Given:
        - A last run that lists an email ID as fetched in the previous run.
    When:
        - The inclusive `after:` query returns that email again.
    Then:
        - No incident is created for it, and the previous IDs are kept since nothing new was fetched.
    """
    incidents, last_run = _run_fetch_with_msgs(
        mocker,
        {"gmt_time": CURSOR_BETWEEN, "cursor_type": "arrival", "last_fetched_ids": ["relayed_id"]},
        [RELAYED_MSG],
    )

    assert incidents == []
    assert last_run["last_fetched_ids"] == ["relayed_id"]
