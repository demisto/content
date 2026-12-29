import tempfile
from email import message_from_bytes
from pathlib import Path

import demistomock as demisto
import pytest
from CommonServerPython import *
from ParseEmailFilesV2 import data_to_md, extract_file_info, main, parse_nesting_level, remove_root_attachment_disposition
from pytest_mock import MockerFixture

TEST_DATA_DIR = Path(__file__).parent / "test_data"


def exec_command_for_file(
    file_path,
    info="RFC 822 mail text, with CRLF line terminators",
    file_name=None,
    file_type="",
):
    """
    Return a executeCommand function which will return the passed path as an entry to the call 'getFilePath'

    Arguments:
        file_path {string} -- file name of file residing in test_data dir

    Raises:
        ValueError: if call with differed name from getFilePath or getEntry

    Returns:
        [function] -- function to be used for mocking
    """
    if not file_name:
        file_name = file_path
    path = "test_data/" + file_path

    def executeCommand(name, args=None):
        if name == "getFilePath":
            return [{"Type": entryTypes["note"], "Contents": {"path": path, "name": file_name}}]
        elif name == "getEntry":
            return [{"Type": entryTypes["file"], "FileMetadata": {"info": info, "type": file_type}}]
        else:
            raise ValueError(f"Unimplemented command called: {name}")

    return executeCommand


def test_eml_type(mocker):
    """
    Given:
        - A eml file
    When:
        - run the ParseEmailFilesV2 script
    Then:
        - Ensure its was parsed successfully
    """

    def executeCommand(name, args=None):
        if name == "getFilePath":
            return [
                {"Type": entryTypes["note"], "Contents": {"path": "test_data/smtp_email_type.eml", "name": "smtp_email_type.eml"}}
            ]
        elif name == "getEntry":
            return [
                {"Type": entryTypes["file"], "FileMetadata": {"info": "SMTP mail, UTF-8 Unicode text, with CRLF terminators"}}
            ]
        else:
            raise ValueError(f"Unimplemented command called: {name}")

    mocker.patch.object(demisto, "args", return_value={"entryid": "test"})
    mocker.patch.object(demisto, "executeCommand", side_effect=executeCommand)
    mocker.patch.object(
        demisto, "context", return_value=mock_context_for_file("SMTP mail, UTF-8 Unicode text, with CRLF terminators")
    )
    mocker.patch.object(demisto, "results")
    # validate our mocks are good
    assert demisto.args()["entryid"] == "test"
    # assert demisto.executeCommand('getFilePath', {})[0]['Type'] == entryTypes['note']
    main()
    assert demisto.results.call_count == 1
    # call_args is tuple (args list, kwargs). we only need the first one
    results = demisto.results.call_args[0]
    assert len(results) == 1
    assert results[0]["Type"] == entryTypes["note"]
    assert results[0]["EntryContext"]["Email"]["Subject"] == "Test Smtp Email"


def test_eml_contains_eml(mocker):
    """
    Given:
        - A eml file contains eml
    When:
        - run the ParseEmailFilesV2 script
    Then:
        - Ensure the was parsed successfully
        - Ensure both files was parsed
        - Ensure the attachments was returned
    """

    def executeCommand(name, args=None):
        if name == "getFilePath":
            return [
                {
                    "Type": entryTypes["note"],
                    "Contents": {
                        "path": "test_data/Fwd_test-inner_attachment_eml.eml",
                        "name": "Fwd_test-inner_attachment_eml.eml",
                    },
                }
            ]
        elif name == "getEntry":
            return [{"Type": entryTypes["file"], "FileMetadata": {"info": "news or mail text, ASCII text"}}]
        else:
            raise ValueError(f"Unimplemented command called: {name}")

    mocker.patch.object(demisto, "args", return_value={"entryid": "test"})
    mocker.patch.object(demisto, "executeCommand", side_effect=executeCommand)
    mocker.patch.object(demisto, "context", return_value=mock_context_for_file("news or mail text, ASCII text"))
    mocker.patch.object(demisto, "results")
    # validate our mocks are good
    assert demisto.args()["entryid"] == "test"

    main()
    assert demisto.results.call_count == 4
    # call_args is tuple (args list, kwargs). we only need the first one
    results = demisto.results.call_args_list

    assert len(results) == 4

    assert results[0].args[0]["File"] == "ArcSight_ESM_fixes.yml"

    assert results[1].args[0]["File"] == "test - inner attachment eml.eml"

    assert results[2].args[0]["EntryContext"]["Email"]["Subject"] == "Fwd: test - inner attachment eml"
    assert "ArcSight_ESM_fixes.yml" in results[2].args[0]["EntryContext"]["Email"]["Attachments"]
    assert "ArcSight_ESM_fixes.yml" in results[2].args[0]["EntryContext"]["Email"]["AttachmentsData"][0]["Name"]
    assert "test - inner attachment eml.eml" in results[2].args[0]["EntryContext"]["Email"]["Attachments"]
    assert "test - inner attachment eml.eml" in results[2].args[0]["EntryContext"]["Email"]["AttachmentsData"][1]["Name"]
    assert results[2].args[0]["EntryContext"]["Email"]["Depth"] == 0

    assert results[3].args[0]["EntryContext"]["Email"]["Subject"] == "test - inner attachment eml"
    assert results[3].args[0]["EntryContext"]["Email"]["Depth"] == 1


def test_eml_contains_msg(mocker):
    """
    Given:
        - A eml file contains msg
    When:
        - run the ParseEmailFilesV2 script
    Then:
        - Ensure the was parsed successfully
        - Ensure both files was parsed
        - Ensure the attachments was returned
    """

    def executeCommand(name, args=None):
        if name == "getFilePath":
            return [
                {
                    "Type": entryTypes["note"],
                    "Contents": {"path": "test_data/DONT_OPEN-MALICIOUS.eml", "name": "DONT_OPEN-MALICIOUS.eml"},
                }
            ]
        elif name == "getEntry":
            return [{"Type": entryTypes["file"], "FileMetadata": {"info": "news or mail text, ASCII text"}}]
        else:
            raise ValueError(f"Unimplemented command called: {name}")

    mocker.patch.object(demisto, "args", return_value={"entryid": "test"})
    mocker.patch.object(demisto, "executeCommand", side_effect=executeCommand)
    mocker.patch.object(demisto, "context", return_value=mock_context_for_file("news or mail text, ASCII text"))
    mocker.patch.object(demisto, "results")
    # validate our mocks are good
    assert demisto.args()["entryid"] == "test"

    main()
    results = demisto.results.call_args_list

    assert demisto.results.call_count == 3

    assert len(results) == 3

    assert results[0].args[0]["File"] == "Attacker+email+.msg"

    assert results[1].args[0]["EntryContext"]["Email"]["Subject"] == "DONT OPEN - MALICIOS"
    assert "Attacker+email+.msg" in results[1].args[0]["EntryContext"]["Email"]["Attachments"]
    assert "Attacker+email+.msg" in results[1].args[0]["EntryContext"]["Email"]["AttachmentsData"][0]["Name"]
    assert results[1].args[0]["EntryContext"]["Email"]["Depth"] == 0

    assert results[2].args[0]["EntryContext"]["Email"]["Subject"] == "Attacker email"
    assert results[2].args[0]["EntryContext"]["Email"]["Depth"] == 1


def test_eml_contains_eml_depth(mocker):
    """
    Given:
        - A eml file contains eml
        - depth = 1
    When:
        - run the ParseEmailFilesV2 script
    Then:
        - Ensure only the first mail is parsed
        - Ensure the attachments of the first mail was returned
    """

    def executeCommand(name, args=None):
        if name == "getFilePath":
            return [
                {
                    "Type": entryTypes["note"],
                    "Contents": {
                        "path": "test_data/Fwd_test-inner_attachment_eml.eml",
                        "name": "Fwd_test-inner_attachment_eml.eml",
                    },
                }
            ]
        elif name == "getEntry":
            return [{"Type": entryTypes["file"], "FileMetadata": {"info": "news or mail text, ASCII text"}}]
        else:
            raise ValueError(f"Unimplemented command called: {name}")

    mocker.patch.object(demisto, "args", return_value={"entryid": "test", "max_depth": "1"})
    mocker.patch.object(demisto, "executeCommand", side_effect=executeCommand)
    mocker.patch.object(demisto, "context", return_value=mock_context_for_file("news or mail text, ASCII text"))
    mocker.patch.object(demisto, "results")
    # validate our mocks are good
    assert demisto.args()["entryid"] == "test"

    main()
    assert demisto.results.call_count == 3
    # call_args is tuple (args list, kwargs). we only need the first one
    results = demisto.results.call_args_list

    assert len(results) == 3

    assert results[0].args[0]["File"] == "ArcSight_ESM_fixes.yml"

    assert results[1].args[0]["File"] == "test - inner attachment eml.eml"

    assert results[2].args[0]["EntryContext"]["Email"]["Depth"] == 0
    assert "ArcSight_ESM_fixes.yml" in results[2].args[0]["EntryContext"]["Email"]["Attachments"]
    assert "ArcSight_ESM_fixes.yml" in results[2].args[0]["EntryContext"]["Email"]["AttachmentsData"][0]["Name"]
    assert "test - inner attachment eml.eml" in results[2].args[0]["EntryContext"]["Email"]["Attachments"]
    assert "test - inner attachment eml.eml" in results[2].args[0]["EntryContext"]["Email"]["AttachmentsData"][1]["Name"]


def test_msg(mocker):
    """
    Given:
        - A msg file
    When:
        - run the ParseEmailFilesV2 script
    Then:
        - Ensure its was parsed successfully
    """
    info = "CDFV2 Microsoft Outlook Message"
    mocker.patch.object(demisto, "args", return_value={"entryid": "test"})
    mocker.patch.object(demisto, "executeCommand", side_effect=exec_command_for_file("smime-p7s.msg", info=info))
    mocker.patch.object(demisto, "context", return_value=mock_context_for_file("CDFV2 Microsoft Outlook Message"))
    mocker.patch.object(demisto, "results")
    # validate our mocks are good
    assert demisto.args()["entryid"] == "test"
    main()
    # assert demisto.results.call_count == 1
    # call_args is tuple (args list, kwargs). we only need the first one
    results = demisto.results.call_args[0]
    assert len(results) == 1
    assert results[0]["Type"] == entryTypes["note"]
    assert results[0]["EntryContext"]["Email"]["Subject"] == "test"


def test_no_content_type_file(mocker):
    """
    Given:
        - A eml with no_content_type
    When:
        - run the ParseEmailFilesV2 script
    Then:
        - Ensure its was parsed successfully
    """
    mocker.patch.object(demisto, "args", return_value={"entryid": "test"})
    mocker.patch.object(demisto, "executeCommand", side_effect=exec_command_for_file("no_content_type.eml", info="ascii text"))
    mocker.patch.object(demisto, "context", return_value=mock_context_for_file("ascii text"))
    mocker.patch.object(demisto, "results")
    main()
    results = demisto.results.call_args[0]
    assert len(results) == 1
    assert results[0]["Type"] == entryTypes["note"]
    assert results[0]["EntryContext"]["Email"]["Subject"] == "No content type"


def mock_context_for_file(file_type: str, file_info: str | None = None, entry_id: str = "test") -> dict:
    """Return an incident context with a File entry for the given entry ID, File.Type and File.Info (defaults to File.Type)."""
    return {"File": [{"EntryID": entry_id, "Type": file_type, "Info": file_type if file_info is None else file_info}]}


@pytest.mark.parametrize("padding", ["", "A", "AA", "AAA"])
def test_headers_only_no_content_type_file(mocker, tmp_path, padding):
    """
    Given:
        - A headers-only eml with no Content-Type (e.g. a Microsoft Teams meeting submission report),
          detected as ASCII text with a text/plain File.Info, so it goes through the parser's ascii text path.
          It is padded so its base64-alphabet character count covers every remainder mod 4.
    When:
        - run the ParseEmailFilesV2 script
    Then:
        - Ensure it was parsed successfully regardless of the character count
    """
    file_path = tmp_path / "headers_only.eml"
    file_path.write_bytes(
        (TEST_DATA_DIR / "headers_only_no_content_type.eml").read_bytes() + f"X-Padding: {padding}\r\n".encode()
    )

    def execute_command(name, args=None):
        if name == "getFilePath":
            return [{"Type": entryTypes["note"], "Contents": {"path": str(file_path), "name": "Submission.eml"}}]
        raise ValueError(f"Unimplemented command called: {name}")

    mocker.patch.object(demisto, "args", return_value={"entryid": "test"})
    mocker.patch.object(demisto, "executeCommand", side_effect=execute_command)
    mocker.patch.object(
        demisto,
        "context",
        return_value=mock_context_for_file("ASCII text, with CRLF line terminators", "text/plain"),
    )
    mocker.patch.object(demisto, "results")
    main()
    results = demisto.results.call_args[0]
    assert len(results) == 1
    assert results[0]["Type"] == entryTypes["note"]
    assert results[0]["EntryContext"]["Email"]["HeadersMap"]["X-MS-Exchange-Antispam-SubmissionContentType"] == "TeamsMeeting"


def test_no_content_file(mocker):
    """
    Given:
        - A eml without content
    When:
        - run the ParseEmailFilesV2 script
    Then:
        - Ensure a error is returned
    """
    mocker.patch.object(demisto, "args", return_value={"entryid": "test"})
    mocker.patch.object(demisto, "executeCommand", side_effect=exec_command_for_file("no_content.eml", info="ascii text"))
    mocker.patch.object(demisto, "context", return_value=mock_context_for_file("ascii text"))
    mocker.patch.object(demisto, "results")
    try:
        main()
    except SystemExit:
        gotexception = True
    assert gotexception
    results = demisto.results.call_args[0]
    assert len(results) == 1
    assert "Could not extract email from file" in results[0]["Contents"]


def test_md_output_empty_body_text():
    """
    Given:
     - The input email_data where the value of the 'Text' field is None.

    When:
     - Running the data_to_md command on this email_data.

    Then:
     - Validate that output the md doesn't contain a row for the 'Text' field.
    """
    email_data = {"To": "email1@paloaltonetworks.com", "From": "email2@paloaltonetworks.com", "Text": None}
    expected = (
        "### Results:\n"
        "* From:\temail2@paloaltonetworks.com\n"
        "* To:\temail1@paloaltonetworks.com\n"
        "* CC:\t\n"
        "* BCC:\t\n"
        "* Subject:\t\n"
        "* Attachments:\t\n\n\n"
        "### HeadersMap\n"
        "**No entries.**\n"
    )

    md = data_to_md(email_data)
    assert expected == md

    email_data = {
        "To": "email1@paloaltonetworks.com",
        "From": "email2@paloaltonetworks.com",
    }
    expected = (
        "### Results:\n"
        "* From:\temail2@paloaltonetworks.com\n"
        "* To:\temail1@paloaltonetworks.com\n"
        "* CC:\t\n"
        "* BCC:\t\n"
        "* Subject:\t\n"
        "* Attachments:\t\n\n\n"
        "### HeadersMap\n"
        "**No entries.**\n"
    )

    md = data_to_md(email_data)
    assert expected == md


def test_md_output_with_body_text():
    """
    Given:
     - The input email_data with a value in the 'Text' field.

    When:
     - Running the data_to_md command on this email_data.

    Then:
     - Validate that the output md contains a row for the 'Text' field.
    """
    email_data = {"To": "email1@paloaltonetworks.com", "From": "email2@paloaltonetworks.com", "Text": "<email text>"}
    expected = (
        "### Results:\n"
        "* From:\temail2@paloaltonetworks.com\n"
        "* To:\temail1@paloaltonetworks.com\n"
        "* CC:\t\n"
        "* BCC:\t\n"
        "* Subject:\t\n"
        "* Body/Text:\t[email text]\n"
        "* Attachments:\t\n\n\n"
        "### HeadersMap\n"
        "**No entries.**\n"
    )

    md = data_to_md(email_data)
    assert expected == md


@pytest.mark.parametrize(
    "nesting_level_to_return, output, res",
    [
        ("All files", ["output1", "output2", "output3"], ["output1", "output2", "output3"]),
        ("Outer file", ["output1", "output2", "output3"], ["output1"]),
        ("Inner file", ["output1", "output2", "output3"], ["output3"]),
    ],
)
def test_parse_nesting_level(nesting_level_to_return, output, res):
    """
    Given:
    - parsed email output, nesting_level_to_return param - All files.
    - parsed email output, nesting_level_to_return param - Outer file.
    - parsed email output, nesting_level_to_return param - Inner file.

    When:
    calling the parse_nesting_level function.

    Then:
    - Validating the that all outputs are returned.
    - Validating the that only output1 is returned.
    - Validating the that only output3 is returned.
    """
    assert parse_nesting_level(nesting_level_to_return, output) == res


@pytest.mark.parametrize(
    "nesting_level_to_return, results_len, depth, results_index",
    [("All files", 4, 0, 2), ("Outer file", 3, 0, 2), ("Inner file", 1, 1, 0)],
)
def test_eml_contains_eml_nesting_level(mocker, nesting_level_to_return, results_len, depth, results_index):
    """
    Given:
    - A eml file contains eml, nesting_level_to_return param - All files.
    - A eml file contains eml, nesting_level_to_return param - Outer file.
    - A eml file contains eml, nesting_level_to_return param - Inner file.

    When: parsing the eml file.

    Then:
    - Validating the that call_args_list length is 4 (2 parsed eml files and 2 attachments).
    - Validating the that call_args_list length is 3 (the outer parsed eml file and is 2 attachments).
    - Validating the that call_args_list length is 1 ( the Inner parsed eml file).
    """

    def executeCommand(name, args=None):
        if name == "getFilePath":
            return [
                {
                    "Type": entryTypes["note"],
                    "Contents": {
                        "path": "test_data/Fwd_test-inner_attachment_eml.eml",
                        "name": "Fwd_test-inner_attachment_eml.eml",
                    },
                }
            ]
        elif name == "getEntry":
            return [{"Type": entryTypes["file"], "FileMetadata": {"info": "news or mail text, ASCII text"}}]
        else:
            raise ValueError(f"Unimplemented command called: {name}")

    mocker.patch.object(demisto, "args", return_value={"entryid": "test", "nesting_level_to_return": nesting_level_to_return})
    mocker.patch.object(demisto, "context", return_value=mock_context_for_file("news or mail text, ASCII text"))
    mocker.patch.object(demisto, "executeCommand", side_effect=executeCommand)
    mocker.patch.object(demisto, "results")
    main()
    # call_args is tuple (args list, kwargs). we only need the first one
    results = demisto.results.call_args_list

    assert len(results) == results_len
    assert results[results_index].args[0]["EntryContext"]["Email"]["Depth"] == depth


def test_eml_contains_empty_htm_not_containing_file_data(mocker):
    """
    Given: An email containing both an empty text file and a base64 encoded htm file.
    When: Parsing a valid email file with default parameters.
    Then: FileData is not one of the attachments' data attributes returned.
    """
    mocker.patch.object(demisto, "args", return_value={"entryid": "test"})
    mocker.patch.object(demisto, "executeCommand", side_effect=exec_command_for_file("eml_contains_emptytxt_htm_file.eml"))
    mocker.patch.object(demisto, "results")

    assert demisto.args()["entryid"] == "test"
    main()

    results = demisto.results.call_args[0]

    assert results[0]["EntryContext"]["Email"]["AttachmentsData"][0]["FileData"] is None


def test_smime_without_to_from_subject(mocker):
    """
    Given:
        multipart/signed p7m file without "To"/"From"/"Subject" fields contains an eml attachment
    When:
        Parsing the file
    Then:
        The attachment files are saved to the war-room
    """
    save_file = mocker.patch("ParseEmailFilesV2.save_file", return_value="mocked_file_path")
    mocker.patch.object(demisto, "args", return_value={"entryid": "test"})
    mocker.patch.object(
        demisto,
        "executeCommand",
        side_effect=exec_command_for_file(
            "smime_without_fields.p7m",
            info="ascii text",
            file_type='multipart/signed; protocol="application/pkcs7-signature";, ASCII text',
        ),
    )
    mocker.patch.object(demisto, "results")
    expected_email_content = (
        "Return-Path: <testing@gmail.com>\n"
        "Received: from [172.31.255.255] ([172.31.255.255])\n"
        "        by smtp.gmail.com with ESMTPSA id t6sm46056484wmb.29.2019.07.23.05.38.26\n"
        "        for <testing@gmail.com>\n"
        "        (version=TLS1_2 cipher=ECDHE-RSA-AES128-GCM-SHA256 bits=128/128);\n"
        "        Tue, 23 Jul 2019 05:38:26 -0700 (PDT)\n"
        "To: testing@gmail.com\n"
        "From: test ing <testing@gmail.com>\n"
        "Subject: Testing Email Attachment\n"
        "Message-ID: <a853a1b0-1ffe-4e37-d9a9-a27c6bc0bd5b@gmail.com>\n"
        "Date: Tue, 23 Jul 2019 15:38:25 +0300\n"
        "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.14; rv:60.0)\n"
        " Gecko/20100101 Thunderbird/60.8.0\n"
        "MIME-Version: 1.0\n"
        "Content-Type: text/plain; charset=utf-8; format=flowed\n"
        "Content-Transfer-Encoding: 7bit\n"
        "Content-Language: en-US\n"
        "\n"
        "This is the body of the attachment."
    )

    main()

    # Assert that save_file was called with the expected arguments
    save_file.assert_called_once_with("Attachment.eml", expected_email_content)
    results = demisto.results.call_args[0]
    assert len(results) == 1
    assert results[0]["EntryContext"]["Email"]["FileName"] == "Attachment.eml"


def test_remove_bom():
    """
    Given:
        an eml file which contains BOM
    When:
        executing the remove_bom function
    Then:
        - Ensure the new file does not contain BOM
        - Ensure the new file content is as expected
    """
    from ParseEmailFilesV2 import remove_bom

    # Create a temporary file with BOM
    with tempfile.NamedTemporaryFile(delete=False) as temp_file:
        temp_file.write(b"\xef\xbb\xbfThis is a test file with BOM.")
        temp_file_path = temp_file.name

    # Call the remove_bom function
    cleaned_file_path, file_type, file_name = remove_bom(temp_file_path, "message/rfc822", temp_file_path)

    # Read the content of the cleaned file
    with open(cleaned_file_path, "rb") as cleaned_file:
        cleaned_content = cleaned_file.read()

    # Assert that the BOM has been removed
    assert not cleaned_content.startswith(b"\xef\xbb\xbf")
    assert cleaned_content == b"This is a test file with BOM."

    # Clean up temporary files
    Path(temp_file_path).unlink()
    Path(cleaned_file_path).unlink()


def test_remove_bom_no_bom():
    """
    Given:
        an eml file which does not contain BOM
    When:
        executing the remove_bom function
    Then:
        - Ensure the all arguments were sent to remove_bom, remained as they are (file_path, file_type, file_name)
    """
    from ParseEmailFilesV2 import remove_bom

    # Create a temporary file with BOM
    with tempfile.NamedTemporaryFile(delete=False) as temp_file:
        temp_file.write(b"This is a test file with BOM.")
        temp_file_path = temp_file.name

    # Call the remove_bom function
    cleaned_file_path, file_type, file_name = remove_bom(temp_file_path, "message/rfc822", temp_file_path)

    # Assert all arguments remained as they are
    assert cleaned_file_path == temp_file_path
    assert file_type == "message/rfc822"
    assert temp_file_path == file_name

    # Clean up temporary files
    Path(temp_file_path).unlink()


def test_html_unescape_decodes_entities():
    """
    Given:
        - An HTML string containing HTML-encoded entities (e.g. '&amp;' in href attributes)
    When:
        - Calling html_unescape()
    Then:
        - All HTML entities are decoded (e.g. '&amp;' becomes '&')
        - URLs in href attributes are properly formed for indicator extraction
    """
    from ParseEmailFilesV2 import html_unescape

    raw_html = '<a href="https://example.com/page?foo=bar&amp;baz=1">link</a>'
    result = html_unescape(raw_html)

    assert "&amp;" not in result
    assert "https://example.com/page?foo=bar&baz=1" in result


def test_html_unescape_populated_in_context(mocker):
    """
    Given:
        - An EML file whose HTML body contains HTML-encoded entities (e.g. '&amp;' in href URLs)
    When:
        - Running the ParseEmailFilesV2 script
    Then:
        - The Email context contains an 'HTMLUnescape' key
        - The 'HTMLUnescape' value has HTML entities decoded (e.g. '&amp;' → '&')
        - The original 'HTML' key is unchanged
    """
    mocker.patch.object(
        demisto,
        "args",
        return_value={"entryid": "test"},
    )
    mocker.patch.object(
        demisto,
        "executeCommand",
        side_effect=exec_command_for_file(
            "html_with_entities.eml",
            info="RFC 822 mail text, with CRLF line terminators",
        ),
    )
    mocker.patch.object(
        demisto,
        "context",
        return_value=mock_context_for_file("RFC 822 mail text, with CRLF line terminators"),
    )
    mocker.patch.object(demisto, "results")

    main()

    results = demisto.results.call_args[0]
    assert len(results) == 1
    email_context = results[0]["EntryContext"]["Email"]

    # HTMLUnescape must be present and have entities decoded
    assert "HTMLUnescape" in email_context
    html_text = email_context["HTMLUnescape"]
    assert "&amp;" not in html_text, "HTML entities were not decoded in HTMLUnescape"
    assert "https://example.com/page?foo=bar&baz=1" in html_text

    # Original HTML key must still be present (unchanged)
    assert "HTML" in email_context


def run_script_on_email(
    mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch, email_path: Path, args: dict[str, str]
) -> list[dict]:
    """Run the script on an email file, mocking only the platform, and return the entries it returned."""
    monkeypatch.chdir(email_path.parent)  # the script saves the attachments in the working directory
    mocker.patch.object(demisto, "args", return_value={"entryid": "entry-id", **args})
    mocker.patch.object(
        demisto,
        "executeCommand",
        return_value=[{"Type": entryTypes["note"], "Contents": {"path": str(email_path), "name": email_path.name}}],
    )
    mocker.patch.object(demisto, "context", return_value=mock_context_for_file("RFC 822 mail text", entry_id="entry-id"))
    mocker.patch.object(demisto, "investigation", return_value={"id": "incident-id"})
    mocker.patch.object(demisto, "uniqueFile", side_effect=["file-1", "file-2"])
    results = mocker.patch.object(demisto, "results")

    main()

    return [call.args[0] for call in results.call_args_list]


@pytest.mark.parametrize("attached_email_content_type", ["message/rfc822", "application/octet-stream"])
@pytest.mark.parametrize(
    "max_depth, nesting_level, expected_depths, expected_files",
    [
        ("3", "All files", [0, 1], ["original_message.eml", "pixel.png"]),
        ("3", "Outer file", [0], ["original_message.eml"]),
        ("3", "Inner file", [1], ["pixel.png"]),
        ("1", "All files", [0], ["original_message.eml"]),
    ],
)
def test_root_attachment_email_with_attached_email(
    mocker: MockerFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    max_depth: str,
    nesting_level: str,
    expected_depths: list[int],
    expected_files: list[str],
    attached_email_content_type: str,
) -> None:
    """
    Given:
        - An email whose top-level part is marked as an attachment, with an attached email (base64 encoded message/rfc822,
          or application/octet-stream named .eml) which has an image attachment.
    When:
        - Running the script with different max_depth and nesting_level_to_return values.
    Then:
        - Ensure the attached email is parsed as a nested email of the email.
        - Ensure the attachments are saved with their original content.
    """
    original_email = (TEST_DATA_DIR / "original_message.eml").read_bytes()
    image = next(
        part.get_payload(decode=True) for part in message_from_bytes(original_email).walk() if part.get_filename() == "pixel.png"
    )
    expected_content = {"original_message.eml": original_email, "pixel.png": image}
    email = (TEST_DATA_DIR / "reported_message_root_attachment.eml").read_bytes()
    email_path = tmp_path / "reported_message_root_attachment.eml"
    email_path.write_bytes(
        email.replace(b"Content-Type: message/rfc822;", f"Content-Type: {attached_email_content_type};".encode())
    )

    entries = run_script_on_email(
        mocker, monkeypatch, email_path, {"max_depth": max_depth, "nesting_level_to_return": nesting_level}
    )

    files = {entry["File"]: entry["FileID"] for entry in entries if entry["Type"] == entryTypes["file"]}
    emails = [entry["EntryContext"]["Email"] for entry in entries if "Email" in entry.get("EntryContext", {})]
    assert sorted(files) == sorted(expected_files)
    for file_name, file_id in files.items():
        assert (tmp_path / f"incident-id_{file_id}").read_bytes() == expected_content[file_name]
    assert [email["Depth"] for email in emails] == expected_depths
    assert all(email["ParentFileName"] == email_path.name for email in emails if email["Depth"] == 1)


def test_root_attachment_email_parse_only_headers(mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """
    Given:
        - An email whose top-level part is marked as an attachment, with an attached email.
    When:
        - Running the script with parse_only_headers=true.
    Then:
        - Ensure the headers are parsed from the file as is, including the Content-Disposition header, and no copy is saved.
    """
    email_path = tmp_path / "reported_message_root_attachment.eml"
    email_path.write_bytes((TEST_DATA_DIR / "reported_message_root_attachment.eml").read_bytes())

    entries = run_script_on_email(mocker, monkeypatch, email_path, {"parse_only_headers": "true"})

    assert [entry["EntryContext"]["Email"]["HeadersMap"]["Content-Disposition"] for entry in entries] == ["attachment"]
    assert list(tmp_path.iterdir()) == [email_path]


def build_root_attachment_email(
    attached_email_content_type: str, disposition_type: str = "attachment", file_name: str = "report.eml"
) -> tuple[bytes, bytes, bytes]:
    """Build an email whose top-level part has a folded Content-Disposition header, with an attached .eml file."""
    headers = b'From: reporter@example.org\r\nContent-Type: multipart/mixed; boundary="boundary"\r\n'
    disposition_header = (
        b"Content-Disposition: " + disposition_type.encode() + b';\r\n\tfilename="' + file_name.encode() + b'"\r\n'
    )
    rest_of_email = (
        b"Subject: Report\r\n\r\n"
        b"--boundary\r\n"
        b"Content-Type: " + attached_email_content_type.encode() + b"\r\n"
        b'Content-Disposition: attachment; filename="original.eml"\r\n\r\n'
        b"From: sender@example.com\r\nSubject: Original\r\n\r\nOriginal body.\r\n"
        b"--boundary--\r\n"
    )
    return headers, disposition_header, rest_of_email


@pytest.mark.parametrize("disposition_type", ["attachment", "Attachment"])
@pytest.mark.parametrize("attached_email_content_type", ["message/rfc822", "application/octet-stream"])
def test_remove_root_attachment_disposition_removes_only_the_header(
    tmp_path: Path, attached_email_content_type: str, disposition_type: str
) -> None:
    """
    Given:
        - An email with CRLF line endings, whose top-level part is marked as an attachment by a folded header
          (the disposition type is case-insensitive), with an attached email (message/rfc822,
          or application/octet-stream named .eml) which is marked as an attachment as well.
    When:
        - Removing the Content-Disposition header of the top-level part.
    Then:
        - Ensure a copy of the file is saved, which differs from the file only by the lines of that header.
    """
    headers, disposition_header, rest_of_email = build_root_attachment_email(attached_email_content_type, disposition_type)
    email_path = tmp_path / "email.eml"
    email_path.write_bytes(headers + disposition_header + rest_of_email)

    copy_path = remove_root_attachment_disposition(str(email_path))

    assert copy_path != str(email_path)
    assert Path(copy_path).read_bytes() == headers + rest_of_email


@pytest.mark.parametrize(
    "attached_email_content_type, disposition_type, file_name",
    [
        ("text/plain", "attachment", "report.eml"),  # a text file named .eml, which the parser does not parse as an email
        ("message/rfc822", "inline", "attachment.eml"),  # an inline top-level part, whose file name contains "attachment"
    ],
)
def test_remove_root_attachment_disposition_is_not_copied(
    tmp_path: Path, attached_email_content_type: str, disposition_type: str, file_name: str
) -> None:
    """
    Given:
        - An email whose top-level part is marked as an attachment, with a text/plain file named .eml,
          or an email with an attached email, whose top-level part is inline.
    When:
        - Removing the Content-Disposition header of the top-level part.
    Then:
        - Ensure the path of the file is returned, and no copy is saved.
    """
    email_path = tmp_path / "email.eml"
    email_path.write_bytes(b"".join(build_root_attachment_email(attached_email_content_type, disposition_type, file_name)))

    assert remove_root_attachment_disposition(str(email_path)) == str(email_path)
    assert list(tmp_path.iterdir()) == [email_path]


@pytest.mark.parametrize(
    "file_name",
    [
        "eml_contains_emptytxt_htm_file.eml",  # the top-level part is marked as an attachment, without an attached email
        "Fwd_test-inner_attachment_eml.eml",  # an attached email, the top-level part is not marked as an attachment
    ],
)
def test_remove_root_attachment_disposition_other_emails_are_not_copied(tmp_path: Path, file_name: str) -> None:
    """
    Given:
        - An email whose top-level part is marked as an attachment without an attached email,
          or an email with an attached email, whose top-level part is not marked as an attachment.
    When:
        - Removing the Content-Disposition header of the top-level part.
    Then:
        - Ensure the path of the file is returned, and no copy is saved.
    """
    email_path = tmp_path / file_name
    email_path.write_bytes((TEST_DATA_DIR / file_name).read_bytes())

    assert remove_root_attachment_disposition(str(email_path)) == str(email_path)
    assert list(tmp_path.iterdir()) == [email_path]


def mock_get_file_path(mocker: MockerFixture, context: dict | None) -> None:
    """Mock getFilePath and the incident context used by extract_file_info."""
    mocker.patch.object(
        demisto,
        "executeCommand",
        return_value=[{"Type": entryTypes["note"], "Contents": {"path": "test_data/file.eml", "name": "file.eml"}}],
    )
    mocker.patch.object(demisto, "context", return_value=context)


def test_extract_file_info_match(mocker: MockerFixture):
    """
    Given:
        - An incident context with several files, one of them with the requested entry ID.
    When:
        - Calling extract_file_info.
    Then:
        - The type of the matching file is returned, with the path and name from getFilePath.
    """
    context = {
        "File": [
            {"EntryID": "1@1", "Type": "CDFV2 Microsoft Outlook Message", "Info": "application/vnd.ms-outlook"},
            {"EntryID": "2@1", "Type": "RFC 822 mail text", "Info": "message/rfc822"},
        ]
    }
    mock_get_file_path(mocker, context)

    assert extract_file_info("2@1") == ("RFC 822 mail text", "test_data/file.eml", "file.eml")


def test_extract_file_info_single_file_object(mocker: MockerFixture):
    """
    Given:
        - An incident context where File is a single object (not a list) with the requested entry ID.
    When:
        - Calling extract_file_info.
    Then:
        - The type of the file is returned.
    """
    mock_get_file_path(mocker, {"File": {"EntryID": "1@1", "Type": "RFC 822 mail text", "Info": "message/rfc822"}})

    assert extract_file_info("1@1")[0] == "RFC 822 mail text"


def test_extract_file_info_multiple_matches(mocker: MockerFixture):
    """
    Given:
        - An incident context with two files with the requested entry ID.
    When:
        - Calling extract_file_info.
    Then:
        - The type of the first matching file is returned.
    """
    context = {
        "File": [
            {"EntryID": "1@1", "Type": "RFC 822 mail text", "Info": "message/rfc822"},
            {"EntryID": "1@1", "Type": "CDFV2 Microsoft Outlook Message", "Info": "application/vnd.ms-outlook"},
        ]
    }
    mock_get_file_path(mocker, context)

    assert extract_file_info("1@1")[0] == "RFC 822 mail text"


def test_extract_file_info_uses_file_info(mocker: MockerFixture):
    """
    Given:
        - A matching file with type "eml" and an info value that describes an RFC 822 email.
    When:
        - Calling extract_file_info.
    Then:
        - The info value of the matching file is returned as the file type.
    """
    context = {
        "File": [
            {"EntryID": "1@1", "Type": "txt", "Info": "ASCII text"},
            {"EntryID": "2@1", "Type": "eml", "Info": "RFC 822 mail text"},
        ]
    }
    mock_get_file_path(mocker, context)

    assert extract_file_info("2@1")[0] == "RFC 822 mail text"


@pytest.mark.parametrize(
    "entry_id",
    [
        "x'",
        "x' || val.EntryID != 'x",
        "x') || (val.EntryID == 'other",
        "x == x",
        'x" || "1"=="1',
    ],
)
def test_extract_file_info_special_characters(mocker: MockerFixture, entry_id: str):
    """
    Given:
        - An entry ID containing quotes, parentheses or operators that does not match any file in the context.
    When:
        - Calling extract_file_info.
    Then:
        - No other file is matched and no file type is returned.
    """
    context = {
        "File": [
            {"EntryID": "x", "Type": "RFC 822 mail text", "Info": "message/rfc822"},
            {"EntryID": "other", "Type": "CDFV2 Microsoft Outlook Message", "Info": "application/vnd.ms-outlook"},
        ]
    }
    mock_get_file_path(mocker, context)

    assert extract_file_info(entry_id)[0] is None


def test_extract_file_info_special_characters_exact_match(mocker: MockerFixture):
    """
    Given:
        - An entry ID containing quotes and operators that matches a file in the context exactly.
    When:
        - Calling extract_file_info.
    Then:
        - Only the file with the exact same entry ID is matched.
    """
    entry_id = "x' || val.EntryID != 'x"
    context = {
        "File": [
            {"EntryID": "x", "Type": "RFC 822 mail text", "Info": "message/rfc822"},
            {"EntryID": entry_id, "Type": "CDFV2 Microsoft Outlook Message", "Info": "application/vnd.ms-outlook"},
        ]
    }
    mock_get_file_path(mocker, context)

    assert extract_file_info(entry_id)[0] == "CDFV2 Microsoft Outlook Message"


@pytest.mark.parametrize(
    "context",
    [
        None,
        {},
        {"File": []},
        {"File": [{"EntryID": "2@1", "Type": "RFC 822 mail text"}]},
        {"File": [{"EntryID": "1@1"}]},
    ],
)
def test_extract_file_info_no_match(mocker: MockerFixture, context: dict | None):
    """
    Given:
        - No context, no File key, no file with the requested entry ID, or a matching file without a type.
    When:
        - Calling extract_file_info.
    Then:
        - No file type is returned, and the path and name from getFilePath are still returned.
    """
    mock_get_file_path(mocker, context)

    assert extract_file_info("1@1") == (None, "test_data/file.eml", "file.eml")
