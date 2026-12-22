import importlib

import demistomock as demisto
import pytest
import XsoarWsParseContext
from XsoarWsParseContext import get_pending_links

PENDING_LINK_1 = {"link_uuid": "l1", "email": "a@example.com", "emailhtml": "<p>a</p>", "response_received": False}
ANSWERED_LINK = {"link_uuid": "l2", "email": "b@example.com", "emailhtml": "<p>b</p>", "response_received": True}
PENDING_LINK_2 = {"link_uuid": "l3", "email": "c@example.com", "emailhtml": "<p>c</p>", "response_received": False}
OTHER_JOB_LINK = {"link_uuid": "l4", "email": "d@example.com", "emailhtml": "<p>d</p>", "response_received": False}
CONTEXT = {
    "WS-ActionStatus": [
        {"job_uuid": "job-1", "link_tracker": [PENDING_LINK_1, ANSWERED_LINK, PENDING_LINK_2]},
        {"job_uuid": "job-2", "link_tracker": [OTHER_JOB_LINK]},
    ]
}


def test_get_pending_links_matching_job_uuid():
    """
    Given:
        - Context with two WS-ActionStatus jobs, each with link_tracker items.
    When:
        - Calling get_pending_links with the job_uuid of the first job.
    Then:
        - Make sure only the items of that job without a response are returned.
    """
    assert get_pending_links(CONTEXT, "job-1") == [PENDING_LINK_1, PENDING_LINK_2]


def test_get_pending_links_single_job_and_link_dicts():
    """
    Given:
        - Context where WS-ActionStatus and link_tracker are single dicts and not lists.
    When:
        - Calling get_pending_links with the job_uuid.
    Then:
        - Make sure the pending item is returned in a list.
    """
    context = {"WS-ActionStatus": {"job_uuid": "job-1", "link_tracker": PENDING_LINK_1}}
    assert get_pending_links(context, "job-1") == [PENDING_LINK_1]


@pytest.mark.parametrize("job_uuid", ["job-1') || (val.job_uuid=='job-2", "' || true || '", "job-1'=='job-1", "(job-1)"])
def test_get_pending_links_special_characters(job_uuid):
    """
    Given:
        - Context with WS-ActionStatus jobs.
        - A job_uuid that contains quotes, parentheses or operators.
    When:
        - Calling get_pending_links.
    Then:
        - Make sure no items of other jobs are returned.
    """
    assert get_pending_links(CONTEXT, job_uuid) == []


@pytest.mark.parametrize("context", [{}, None, {"WS-ActionStatus": []}, CONTEXT])
def test_get_pending_links_no_match(context):
    """
    Given:
        - Context without WS-ActionStatus, or without a job with the requested job_uuid.
    When:
        - Calling get_pending_links.
    Then:
        - Make sure an empty list is returned.
    """
    assert get_pending_links(context, "job-3") == []


def test_script_sends_mail_to_pending_recipients(mocker):
    """
    Given:
        - Script arguments with a job uuid, subject and attachment IDs.
        - Context with a job that has pending and answered link_tracker items.
    When:
        - Running the script.
    Then:
        - Make sure send-mail is executed only for the pending recipients of the job.
    """
    mocker.patch.object(demisto, "args", return_value={"uuid": "job-1", "emailsubject": "subject", "attachIDs": "1@1"})
    mocker.patch.object(demisto, "context", return_value=CONTEXT)
    execute_command = mocker.patch.object(demisto, "executeCommand")

    importlib.reload(XsoarWsParseContext)

    assert execute_command.call_count == 2
    execute_command.assert_any_call(
        "send-mail", {"subject": "subject", "to": "a@example.com", "attachIDs": "1@1", "htmlBody": "<p>a</p>"}
    )
    execute_command.assert_any_call(
        "send-mail", {"subject": "subject", "to": "c@example.com", "attachIDs": "1@1", "htmlBody": "<p>c</p>"}
    )
