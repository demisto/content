import json

import demistomock as demisto
import pytest
from CommonServerPython import DemistoException
from Palo_Alto_Networks_WildFire_v2 import (
    NotFoundError,
    clean_token,
    create_dbot_score_from_url_verdict,
    create_dbot_score_from_verdict,
    create_dbot_score_from_verdicts,
    file_args_handler,
    get_agent,
    hash_args_handler,
    main,
    parse_file_report,
    parse_wildfire_object,
    prettify_report_entry,
    prettify_upload,
    prettify_url_verdict,
    prettify_verdict,
    prettify_verdicts,
    resolve_token,
    run_polling_command,
    test_module as _test_module,
    wildfire_file_command,
    wildfire_get_file_report,
    wildfire_get_report_command,
    wildfire_get_sample_command,
    wildfire_upload_url_command,
)
from pytest_mock import MockerFixture
from requests import Response


def test_prettify_upload():
    expected_upload_dict = {"MD5": "md5_hash", "SHA256": "sha256_hash", "FileType": "pdf", "Size": 5, "Status": "Pending"}
    prettify_upload_res = prettify_upload({"md5": "md5_hash", "sha256": "sha256_hash", "filetype": "pdf", "size": 5})
    assert expected_upload_dict == prettify_upload_res


def test_prettify_report_entry():
    expected_report_dict = {"MD5": "md5_hash", "SHA256": "sha256_hash", "FileType": "pdf", "Size": 5, "Status": "Completed"}
    prettify_report_entry_res = prettify_report_entry({"md5": "md5_hash", "sha256": "sha256_hash", "filetype": "pdf", "size": 5})
    assert expected_report_dict == prettify_report_entry_res


@pytest.mark.parametrize(
    "verdict_dict, expected_verdict",
    [
        (
            {"md5": "md5_hash", "sha256": "sha256_hash", "verdict": "1"},
            {"MD5": "md5_hash", "SHA256": "sha256_hash", "Verdict": "1", "VerdictDescription": "malware"},
        ),
        (
            {"md5": "md5_hash", "sha256": "sha256_hash", "verdict": "5"},
            {"MD5": "md5_hash", "SHA256": "sha256_hash", "Verdict": "5", "VerdictDescription": "c2"},
        ),
    ],
)
def test_prettify_verdict(verdict_dict, expected_verdict):
    prettify_verdict_res = prettify_verdict(verdict_dict)
    assert expected_verdict == prettify_verdict_res


def test_prettify_url_verdict():
    """
    Given:
     - The verdict response.

    When:
     - Running prettify_url_verdict function.

    Then:
     - Verify that the dictionary is prettified.
    """
    expected_verdict_dict = {
        "URL": "www.some-url.com",
        "Verdict": "0",
        "VerdictDescription": "benign",
        "Valid": "Yes",
        "AnalysisTime": "2021-12-13T11:30:55Z",
    }
    prettify_verdict_res = prettify_url_verdict(
        {"url": "www.some-url.com", "verdict": "0", "analysis_time": "2021-12-13T11:30:55Z", "valid": "Yes"}
    )
    assert expected_verdict_dict == prettify_verdict_res


def test_create_dbot_score_from_url_verdict():
    """
    Given:
     - A dictionary to create the dbot score from.

    When:
     - Running create_dbot_score_from_url_verdict function.

    Then:
     - Verify that the expected dbot score has been returned.
    """
    expected_dbot_score = [
        {"Indicator": "www.some-url.com", "Type": "url", "Vendor": "WildFire", "Score": 1, "Reliability": "B - Usually reliable"}
    ]
    dbot_score_dict = create_dbot_score_from_url_verdict({"URL": "www.some-url.com", "Verdict": "0"})
    assert expected_dbot_score == dbot_score_dict


def test_create_dbot_score_from_verdict():
    expected_dbot_score = [
        {"Indicator": "sha256_hash", "Type": "hash", "Vendor": "WildFire", "Score": 3, "Reliability": "B - Usually reliable"},
        {"Indicator": "sha256_hash", "Type": "file", "Vendor": "WildFire", "Score": 3, "Reliability": "B - Usually reliable"},
    ]
    dbot_score_dict = create_dbot_score_from_verdict({"SHA256": "sha256_hash", "Verdict": "1"})
    assert expected_dbot_score == dbot_score_dict


def test_prettify_verdicts():
    expected_verdicts_dict = [{"MD5": "md5_hash", "SHA256": "sha256_hash", "Verdict": "1", "VerdictDescription": "malware"}]
    prettify_verdicts_res = prettify_verdicts([{"md5": "md5_hash", "sha256": "sha256_hash", "verdict": "1"}])
    assert expected_verdicts_dict == prettify_verdicts_res


def test_create_dbot_score_from_verdicts():
    expected_dbot_scores = [
        {"Indicator": "sha256_hash", "Type": "hash", "Vendor": "WildFire", "Score": 3, "Reliability": "B - Usually reliable"},
        {"Indicator": "sha256_hash", "Type": "file", "Vendor": "WildFire", "Score": 3, "Reliability": "B - Usually reliable"},
        {"Indicator": "md5_hash", "Type": "hash", "Vendor": "WildFire", "Score": 1, "Reliability": "B - Usually reliable"},
        {"Indicator": "md5_hash", "Type": "file", "Vendor": "WildFire", "Score": 1, "Reliability": "B - Usually reliable"},
    ]
    dbot_score_dict = create_dbot_score_from_verdicts(
        [{"SHA256": "sha256_hash", "Verdict": "1"}, {"MD5": "md5_hash", "Verdict": "0"}]
    )
    assert expected_dbot_scores == dbot_score_dict


def test_hash_args_handler():
    expected_hash_list = ["12345678901234567890123456789012"]
    hash_list = hash_args_handler(md5="12345678901234567890123456789012")
    assert expected_hash_list == hash_list


def test_file_args_handler():
    expected_file_hash_list = [
        "12345678901234567890123456789012",
        "1d457069cb511af47a587287d59817148d404a2a7f39e1032d16094811f648e3",
    ]
    file_hash_list = file_args_handler(
        file="12345678901234567890123456789012,1d457069cb511af47a587287d59817148d404a2a7f39e1032d16094811f648e3"
    )
    assert expected_file_hash_list == file_hash_list


def test_get_sample(mocker):
    """
    Given:
     - SHA-256 hash of sample to get.

    When:
     - Running get-sample command.

    Then:
     - Verify file with the expected name is returned.
    """
    mocker.patch.object(demisto, "results")
    filename = "1d457069cb511af47a587287d59817148d404a2a7f39e1032d16094811f648e3.xlsx"
    get_sample_response = Response()
    get_sample_response.status_code = 200
    get_sample_response.headers = {
        "Server": "nginx",
        "Date": "Thu, 28 May 2020 15:03:35 GMT",
        "Content-Type": "application/octet-stream",
        "Transfer-Encoding": "chunked",
        "Connection": "keep-alive",
        "Content-Disposition": f"attachment; filename={filename}.000",
        "x-envoy-upstream-service-time": "258",
    }
    get_sample_response._content = "filecontent"
    mocker.patch("Palo_Alto_Networks_WildFire_v2.wildfire_get_sample", return_value=get_sample_response)
    mocker.patch.object(
        demisto, "args", return_value={"sha256": "1d457069cb511af47a587287d59817148d404a2a7f39e1032d16094811f648e3"}
    )
    wildfire_get_sample_command()
    results = demisto.results.call_args[0]
    assert results[0]["File"] == filename


def test_get_sample_benign_403(mocker):
    """
    Given:
     - SHA-256 hash of a sample that returns 403 Forbidden from WildFire (e.g., benign or dynamic-benign sample).

    When:
     - Running get-sample command on that sample.

    Then:
     - Verify that a 403 status code is handled correctly.
     - Verify the message explains that benign samples (including files found benign in dynamic analysis)
       are not available for download.
    """
    mocker.patch.object(demisto, "results")
    get_sample_response = Response()
    get_sample_response.status_code = 403
    get_sample_response.headers = {
        "Server": "nginx",
        "Date": "Thu, 28 May 2020 15:03:35 GMT",
        "Content-Type": "text/html",
        "Connection": "keep-alive",
    }
    get_sample_response._content = b"Forbidden"
    mocker.patch("Palo_Alto_Networks_WildFire_v2.wildfire_get_sample", return_value=get_sample_response)
    mocker.patch.object(
        demisto, "args", return_value={"sha256": "8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51"}
    )
    wildfire_get_sample_command()
    results = demisto.results.call_args[0]
    assert (
        results[0] == "Sample is not available for download. Benign samples (including files with a malicious static verdict "
        "that were found benign in dynamic analysis) are not available for download. "
        "For more info contact your WildFire representative."
    )


def test_report_chunked_response(mocker):
    """
    Given:
     - hash of file.

    When:
     - Running report command.

    Then:
     - outputs is valid.
    """
    mocker.patch.object(demisto, "results")
    get_sample_response = Response()
    get_sample_response.status_code = 200
    get_sample_response.headers = {
        "Server": "nginx",
        "Date": "Thu, 28 May 2020 15:03:35 GMT",
        "Transfer-Encoding": "chunked",
        "Connection": "keep-alive",
        "x-envoy-upstream-service-time": "258",
    }
    get_sample_response._content = (
        b'<?xml version="1.0" encoding="UTF-8"?><wildfire><version>2.0</version><file_info>'
        b"<file_signer>None</file_signer><malware>no</malware><sha1></sha1><filetype>PDF"
        b"</filetype><sha256>"
        b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256><md5>"
        b"4b41a3475132bd861b30a878e30aa56a</md5><size>3028</size></file_info><task_info>"
        b"<report><version>2.0</version><platform>100</platform><software>"
        b"PDF Static Analyzer</software><sha256>"
        b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256>"
        b"<md5>4b41a3475132bd861b30a878e30aa56a</md5><malware>no</malware><summary/>"
        b"</report></task_info></wildfire>"
    )
    mocker.patch("requests.request", return_value=get_sample_response)
    mocker.patch.object(
        demisto,
        "args",
        return_value={"hash": "8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51", "format": "xml"},
    )
    mocker.patch("Palo_Alto_Networks_WildFire_v2.URL", "https://wildfire.paloaltonetworks.com/publicapi")
    command_results, status = wildfire_get_report_command(
        {"hash": "8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51", "format": "xml"}
    )
    hr = (
        "### WildFire File Report\n|FileType|MD5|SHA256|Size|Status|\n|---|---|---|---|---|\n|"
        " PDF | 4b41a3475132bd861b30a878e30aa56a | 8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51 |"
        " 3028 | Completed |\n"
    )
    context = {"Status": "Success", "SHA256": "8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51"}

    assert command_results[0].outputs == context
    assert command_results[0].readable_output == hr


def test_file_command_with_array(mocker):
    """
    Given:
     - hash of file.

    When:
     - Running report command.

    Then:
     - outputs is valid.
    """
    mocker.patch.object(demisto, "results")
    get_sample_response = Response()
    get_sample_response.status_code = 200
    get_sample_response.headers = {
        "Server": "nginx",
        "Date": "Thu, 28 May 2020 15:03:35 GMT",
        "Transfer-Encoding": "chunked",
        "Connection": "keep-alive",
        "x-envoy-upstream-service-time": "258",
    }
    get_sample_response._content = (
        b'<?xml version="1.0" encoding="UTF-8"?><wildfire><version>2.0</version><file_info>'
        b"<file_signer>None</file_signer><malware>no</malware><sha1></sha1><filetype>PDF"
        b"</filetype><sha256>"
        b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256><md5>"
        b"4b41a3475132bd861b30a878e30aa56a</md5><size>3028</size></file_info><task_info>"
        b"<report><version>2.0</version><platform>100</platform><software>"
        b"PDF Static Analyzer</software><sha256>"
        b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256>"
        b"<md5>4b41a3475132bd861b30a878e30aa56a</md5><malware>no</malware><summary/>"
        b"</report></task_info></wildfire>"
    )
    mocker.patch("requests.request", return_value=get_sample_response)
    mocker.patch(
        "Palo_Alto_Networks_WildFire_v2.URL",
        "https://wildfire.paloaltonetworks.com/publicapi",
    )
    command_outputs = wildfire_file_command(
        {
            "file": "8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51"
            ",8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51"
        }
    )
    assert len(command_outputs) == 2


def util_load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.loads(f.read())


def test_running_polling_command_success(mocker):
    """
    Given:
        An upload request of a url or a file using the polling flow, that was already initiated priorly and is now
         complete.
    When:
        When, while in the polling flow, we are checking the status of on an upload that was initiated earlier and is
         already complete.
    Then:
        Return a command results object, without scheduling a new command.
    """
    args = {"url": "www.google.com"}
    response_upload = util_load_json("./tests_data/upload_url_response.json")
    upload_url_data = {
        "url": "https://www.demisto.com",
        "sha256": "c51a8231d1be07a2545ac99e86a25c5d68f88380b7ebf7ac91501661e6d678bb",
        "md5": "67632f32e6af123aa8ffd1fe8765a783",
    }
    mocker.patch("CommonServerPython.ScheduledCommand.raise_error_if_not_supported")
    mocker.patch("Palo_Alto_Networks_WildFire_v2.wildfire_upload_url", return_value=(response_upload, upload_url_data))
    response_report = util_load_json("./tests_data/report_url_response_success.json")
    mocker.patch("Palo_Alto_Networks_WildFire_v2.http_request", return_value=response_report)
    expected_outputs = util_load_json("./tests_data/expected_outputs_upload_url_success.json")
    command_results = run_polling_command(
        args, "wildfire-upload-url", wildfire_upload_url_command, wildfire_get_report_command, "URL"
    )
    assert command_results[0].outputs.get("detection_reasons") == expected_outputs.get("detection_reasons")
    assert command_results[0].scheduled_command is None


def test_running_polling_command_pending(mocker):
    """
    Given:
         An upload request of a url or a file using the polling flow, that was already initiated priorly and is not
          completed yet.
    When:
         When, while in the polling flow, we are checking the status of on an upload that was initiated earlier and is
         not complete yet.
    Then:
        Return a command results object, with scheduling a new command.
    """
    args = {"url": "wwwdom"}
    response_upload = util_load_json("./tests_data/upload_url_response.json")
    upload_url_data = {
        "url": "https://www.demisto.com",
        "sha256": "c51a8231d1be07a2545ac99e86a25c5d68f88380b7ebf7ac91501661e6d678bb",
        "md5": "67632f32e6af123aa8ffd1fe8765a783",
    }
    mocker.patch("CommonServerPython.ScheduledCommand.raise_error_if_not_supported")
    mocker.patch("Palo_Alto_Networks_WildFire_v2.wildfire_upload_url", return_value=(response_upload, upload_url_data))
    response_report = util_load_json("./tests_data/report_url_response_pending.json")
    mocker.patch("Palo_Alto_Networks_WildFire_v2.http_request", return_value=response_report)
    command_results = run_polling_command(
        args, "wildfire-upload-url", wildfire_upload_url_command, wildfire_get_report_command, "URL"
    )
    assert command_results[0].outputs is None
    assert command_results[0].scheduled_command is not None


def test_running_polling_command_new_search(mocker):
    """
    Given:
         An upload request of a url or a file using the polling flow, that was already initiated priorly and is not
          completed yet.
    When:
         When, while in the polling flow, we are checking the status of on an upload that was initiated earlier and is
         not complete yet.
    Then:
        Return a command results object, with scheduling a new command.
    """
    args = {"upload": "https://www.demisto.com"}
    mocker.patch("CommonServerPython.ScheduledCommand.raise_error_if_not_supported")
    response_upload = util_load_json("./tests_data/upload_url_response.json")
    upload_url_data = {
        "url": "https://www.demisto.com",
        "sha256": "c51a8231d1be07a2545ac99e86a25c5d68f88380b7ebf7ac91501661e6d678bb",
        "md5": "67632f32e6af123aa8ffd1fe8765a783",
    }
    mocker.patch("Palo_Alto_Networks_WildFire_v2.wildfire_upload_url", return_value=(response_upload, upload_url_data))
    response_report = util_load_json("./tests_data/report_url_response_pending.json")
    mocker.patch("Palo_Alto_Networks_WildFire_v2.http_request", return_value=response_report)
    command_results = run_polling_command(
        args, "wildfire-upload-url", wildfire_upload_url_command, wildfire_get_report_command, "URL"
    )
    expected_outputs = {
        "MD5": "67632f32e6af123aa8ffd1fe8765a783",
        "SHA256": "c51a8231d1be07a2545ac99e86a25c5d68f88380b7ebf7ac91501661e6d678bb",
        "Status": "Pending",
        "URL": "https://www.demisto.com",
    }
    assert command_results[0].outputs == expected_outputs
    assert command_results[0].scheduled_command is not None


def test_parse_wildfire_object():
    report = {
        "process_list": {
            "process": {
                "@command": "C:\\Program Files\\Microsoft Office\\Office12\\WINWORD.EXE",
                "@name": "WINWORD.EXE",
                "@pid": "952",
                "file": "test",
                "java_api": "test",
                "service": None,
            }
        }
    }
    expected_results = {
        "ProcessCommand": "C:\\Program Files\\Microsoft Office\\Office12\\WINWORD.EXE",
        "ProcessName": "WINWORD.EXE",
        "ProcessPid": "952",
        "ProcessFile": "test",
    }
    keys = [
        ("@command", "ProcessCommand"),
        ("@name", "ProcessName"),
        ("@pid", "ProcessPid"),
        ("file", "ProcessFile"),
        ("service", "Service"),
    ]
    results = parse_wildfire_object(report=report["process_list"]["process"], keys=keys)

    assert results == expected_results


def test_parse_file_report_network():
    """
    Given:
        - A report json from a WildFire response of the 'wildfire-report' command, that includes Network details.
    When:
        - Running 'parse_file_report' function.
    Then:
        - Verify that the Network details (TCP, UDP, DNS) are parsed correctly.
    """
    report = {
        "evidence": {"file": None, "mutex": None, "process": None, "registry": None},
        "malware": "yes",
        "md5": "test",
        "network": {
            "TCP": [
                {"@country": "US", "@ip": "1.1.1.1", "@ja3": "test", "@ja3s": "test", "@port": "443"},
                {"@country": "US", "@ip": "1.0.1.0", "@ja3": "test", "@ja3s": "", "@port": "80"},
            ],
            "UDP": {"@country": "US", "@ip": "1.1.1.1", "@ja3": "test", "@ja3s": "test", "@port": "55"},
            "dns": {"@query": "test.com", "@response": "1.1.1.1.", "@type": "A"},
            "url": {
                "@host": "test1.com",
                "@method": "GET",
                "@uri": "/test/72t0jjhmv7takwvisfnz_eejvf_h6v2ix/",
                "@user_agent": "test",
            },
        },
        "platform": "60",
        "process_list": {
            "process": {
                "@command": "C:\\Program Files\\Microsoft Office\\Office12\\WINWORD.EXE",
                "@name": "WINWORD.EXE",
                "@pid": "952",
                "file": "test",
                "java_api": "test",
                "service": "test",
            }
        },
        "process_tree": {
            "process": {
                "@name": "WINWORD.EXE",
                "@pid": "952",
                "@text": "C:\\Program Files\\Microsoft Office\\Office12\\WINWORD.EXE",
                "child": {"process": {"@name": "test", "@pid": "test", "@text": "test"}},
            }
        },
        "summary": {"entry": {"#text": "test", "@details": "test", "@behavior": "test"}},
        "extracted_urls": {"entry": {"@url": "test", "@verdict": "test"}},
        "elf_info": {"Shell_Commands": {"entry": "test"}},
    }
    expected_outputs_network_info = {
        "TCP": [
            {"IP": "1.1.1.1", "Port": "443", "Country": "US", "JA3": "test", "JA3S": "test"},
            {"IP": "1.0.1.0", "Port": "80", "Country": "US", "JA3": "test"},
        ],
        "UDP": [{"IP": "1.1.1.1", "Port": "55", "Country": "US", "JA3": "test", "JA3S": "test"}],
        "DNS": [{"Query": "test.com", "Response": "1.1.1.1.", "Type": "A"}],
        "URL": [{"Host": "test1.com", "Method": "GET", "URI": "/test/72t0jjhmv7takwvisfnz_eejvf_h6v2ix/", "UserAgent": "test"}],
    }
    expected_outputs_ProcessTree = [
        {
            "ProcessName": "WINWORD.EXE",
            "ProcessPid": "952",
            "ProcessText": "C:\\Program Files\\Microsoft Office\\Office12\\WINWORD.EXE",
            "Process": {"ChildName": "test", "ChildPid": "test", "ChildText": "test"},
        }
    ]
    expected_outputs_ProcessList = [
        {
            "ProcessCommand": "C:\\Program Files\\Microsoft Office\\Office12\\WINWORD.EXE",
            "ProcessName": "WINWORD.EXE",
            "ProcessPid": "952",
            "ProcessFile": "test",
            "Service": "test",
        }
    ]
    expected_outputs_Summary = [{"Text": "test", "Details": "test", "Behavior": "test"}]
    expected_outputs_elf = {"ShellCommands": ["test"]}
    outputs, feed_related_indicators, behavior, relationships = parse_file_report(
        file_hash="test", reports=report, file_info={}, extended_data=True
    )
    # assert expected_outputs_network == outputs.get('Network')
    assert expected_outputs_network_info == outputs.get("NetworkInfo")
    assert expected_outputs_ProcessTree == outputs.get("ProcessTree")
    assert expected_outputs_ProcessList == outputs.get("ProcessList")
    assert expected_outputs_Summary == outputs.get("Summary")
    assert expected_outputs_elf == outputs.get("ELF")


@pytest.mark.parametrize(
    "response, expected_output",
    [
        (
            b'<?xml version="1.0" encoding="UTF-8"?><wildfire><version>2.0</version><file_info>'
            b"<file_signer>None</file_signer><malware>no</malware><sha1></sha1><filetype>PDF"
            b"</filetype><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256><md5>"
            b"4b41a3475132bd861b30a878e30aa56a</md5><size>3028</size></file_info><task_info>"
            b"<report><version>2.0</version><platform>100</platform><software>"
            b"PDF Static Analyzer</software><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256>"
            b"<md5>4b41a3475132bd861b30a878e30aa56a</md5><malware>no</malware><summary/>"
            b"</report></task_info></wildfire>",
            [],
        ),
        (
            b'<?xml version="1.0" encoding="UTF-8"?><wildfire><version>2.0</version><file_info>'
            b"<file_signer>None</file_signer><malware>yes</malware><sha1></sha1><filetype>PDF"
            b"</filetype><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256><md5>"
            b"4b41a3475132bd861b30a878e30aa56a</md5><size>3028</size></file_info><task_info>"
            b"<report><version>2.0</version><platform>100</platform><software>"
            b"PDF Static Analyzer</software><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256>"
            b"<md5>4b41a3475132bd861b30a878e30aa56a</md5><malware>no</malware><summary/>"
            b"</report></task_info></wildfire>",
            ["malware"],
        ),
    ],
)
def test_tags_file_report_response(mocker, response, expected_output):
    """
    Given:
     - hash of a file with malware field which is set to no
     - hash of a file with malware field which is set to yes

    When:
     - Running report command.

    Then:
    Added tag 'malware' only if the malware field in the file info is set to yes
    - tags field is empty
    - add 'malware' to tags field
    """
    mocker.patch.object(demisto, "results")
    get_sample_response = Response()
    get_sample_response.status_code = 200
    get_sample_response.headers = {
        "Server": "nginx",
        "Date": "Thu, 28 May 2020 15:03:35 GMT",
        "Transfer-Encoding": "chunked",
        "Connection": "keep-alive",
        "x-envoy-upstream-service-time": "258",
    }
    get_sample_response._content = response
    mocker.patch("requests.request", return_value=get_sample_response)
    mocker.patch.object(
        demisto,
        "args",
        return_value={"hash": "8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51", "format": "xml"},
    )
    mocker.patch("Palo_Alto_Networks_WildFire_v2.URL", "https://wildfire.paloaltonetworks.com/publicapi")
    command_results, status = wildfire_get_report_command(
        {"hash": "8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51", "format": "xml"}
    )

    assert command_results[0].indicator.tags == expected_output


@pytest.mark.parametrize(
    "response, expected_output",
    [
        (
            b'<?xml version="1.0" encoding="UTF-8"?><wildfire><version>2.0</version><file_info>'
            b"<file_signer>None</file_signer><malware>no</malware><sha1></sha1><filetype>PDF"
            b"</filetype><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256><md5>"
            b"4b41a3475132bd861b30a878e30aa56a</md5><size>3028</size></file_info><task_info>"
            b"<report><version>2.0</version><platform>100</platform><software>"
            b"PDF Static Analyzer</software><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256>"
            b"<md5>4b41a3475132bd861b30a878e30aa56a</md5><malware>no</malware><summary/>"
            b"</report></task_info></wildfire>",
            1,
        ),
        (
            b'<?xml version="1.0" encoding="UTF-8"?><wildfire><version>2.0</version><file_info>'
            b"<file_signer>None</file_signer><malware>grayware</malware><sha1></sha1><filetype>PDF"
            b"</filetype><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256><md5>"
            b"4b41a3475132bd861b30a878e30aa56a</md5><size>3028</size></file_info><task_info>"
            b"<report><version>2.0</version><platform>100</platform><software>"
            b"PDF Static Analyzer</software><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256>"
            b"<md5>4b41a3475132bd861b30a878e30aa56a</md5><malware>no</malware><summary/>"
            b"</report></task_info></wildfire>",
            2,
        ),
        (
            b'<?xml version="1.0" encoding="UTF-8"?><wildfire><version>2.0</version><file_info>'
            b"<file_signer>None</file_signer><malware>yes</malware><sha1></sha1><filetype>PDF"
            b"</filetype><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256><md5>"
            b"4b41a3475132bd861b30a878e30aa56a</md5><size>3028</size></file_info><task_info>"
            b"<report><version>2.0</version><platform>100</platform><software>"
            b"PDF Static Analyzer</software><sha256>"
            b"8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51</sha256>"
            b"<md5>4b41a3475132bd861b30a878e30aa56a</md5><malware>no</malware><summary/>"
            b"</report></task_info></wildfire>",
            3,
        ),
    ],
)
def test_score_file_report_response(mocker, response, expected_output):
    """
    Given:
     - hash of a file with malware field which is set to no
     - hash of a file with malware field which is set to grayware
     - hash of a file with malware field which is set to yes

    When:
     - Running report command.

    Then:
    Check that the dbot_score assigned is correct.
    """
    mocker.patch.object(demisto, "results")
    get_sample_response = Response()
    get_sample_response.status_code = 200
    get_sample_response.headers = {
        "Server": "nginx",
        "Date": "Thu, 28 May 2020 15:03:35 GMT",
        "Transfer-Encoding": "chunked",
        "Connection": "keep-alive",
        "x-envoy-upstream-service-time": "258",
    }
    get_sample_response._content = response
    mocker.patch("requests.request", return_value=get_sample_response)
    mocker.patch.object(
        demisto,
        "args",
        return_value={"hash": "8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51", "format": "xml"},
    )
    mocker.patch("Palo_Alto_Networks_WildFire_v2.URL", "https://wildfire.paloaltonetworks.com/publicapi")
    command_results, status = wildfire_get_report_command(
        {"hash": "8decc8571946d4cd70a024949e033a2a2a54377fe9f1c1b944c20f9ee11a9e51", "format": "xml"}
    )
    assert command_results[0].indicator.dbot_score.score == expected_output


def test_wildfire_get_pending_file_report(mocker):
    """
    Given:
     - hash of a file pending to be constructed

    When:
     - Running report command.

    Then:
     - Assert CommandResults are returned.
     - Assert status is pending.
    """
    mocker.patch("Palo_Alto_Networks_WildFire_v2.URL", "SomeURL")
    get_sample_response = Response()
    get_sample_response.status_code = 200
    get_sample_response.headers = {
        "Server": "nginx",
        "Date": "Thu, 28 May 2020 15:03:35 GMT",
        "Transfer-Encoding": "chunked",
        "Connection": "keep-alive",
        "x-envoy-upstream-service-time": "258",
    }
    get_sample_response._content = b'<?xml version="1.0" encoding="UTF-8"?><response><version>2.0</version></response>'
    mocker.patch("requests.request", return_value=get_sample_response)
    command_results, status = wildfire_get_file_report(
        file_hash="some_hash", args={"extended_data": "false", "format": "xml", "verbose": "false"}
    )
    assert command_results
    assert status == "Pending"


@pytest.mark.parametrize(
    "api_key_source, is_xsiam_platform, is_version_ge_8, token, expected_agent, test_id",
    [
        # Happy path: explicit api_key_source values are always returned directly (token length > 32)
        ("xsoartim", False, False, "a" * 33, "xsoartim", "happy_path_xsoartim"),
        ("xdr", False, False, "a" * 33, "xdr", "happy_path_xdr"),
        ("pcc", False, False, "a" * 33, "pcc", "happy_path_pcc"),
        ("prismaaccessapi", False, False, "a" * 33, "prismaaccessapi", "happy_path_prismaaccessapi"),
        # Explicit api_key_source takes priority even with 32-char tokens
        ("xsoartim", True, True, "a" * 32, "xsoartim", "explicit_source_with_32_char_token"),
        ("xdr", True, True, "a" * 32, "xdr", "explicit_xdr_with_32_char_token"),
        # XSIAM/v8+ auto-detection returns "xdr" even with 32-char license tokens (XSUP-64888)
        ("", True, True, "a" * 32, "xdr", "xsiam_platform_32_char_license_token"),
        # Edge case: empty api_key_source on XSIAM (x2 platform) returns "xdr"
        ("", True, False, "a" * 33, "xdr", "edge_case_xsiam_platform"),
        # Edge case: empty api_key_source on non-XSIAM, non-v8 platform with 32-char token returns ""
        ("", False, False, "a" * 32, "", "edge_case_non_xsiam_32_char_token"),
        # Edge case: empty api_key_source on non-XSIAM, non-v8 platform returns ""
        ("", False, False, "a" * 33, "", "edge_case_non_xsiam_non_v8"),
        # Version-specific: empty api_key_source on XSOAR >= 8 (non-XSIAM) returns "xdr"
        ("", False, True, "a" * 33, "xdr", "version_case_xsoar_ge_8"),
        # Version-specific: empty api_key_source on XSIAM with version >= 8 also returns "xdr"
        ("", True, True, "a" * 33, "xdr", "version_case_xsiam_and_ge_8"),
        # Version-specific: empty api_key_source on XSOAR >= 8 with 32-char token returns "xdr"
        ("", False, True, "a" * 32, "xdr", "version_case_xsoar_ge_8_32_char_token"),
        # Error case: unknown api_key_source (not in known list) returns ""
        ("unknown", True, False, "a" * 33, "", "error_case_unknown_api_key_source"),
        # Error case: empty token with known api_key_source still returns the source (token length 0 != 32)
        ("xsoartim", False, False, "", "xsoartim", "error_case_empty_token"),
    ],
)
def test_get_agent(api_key_source, is_xsiam_platform, is_version_ge_8, token, expected_agent, test_id, mocker):
    """
    Given:
        - api_key_source: the configured API key source
        - is_xsiam_platform: whether the integration is running on XSIAM
        - is_version_ge_8: whether the XSOAR/XSIAM version is >= 8
        - token: the API token string
    When:
        - get_agent() is called
    Then:
        - The correct agent header value is returned based on the combination of inputs
    """
    mocker.patch("Palo_Alto_Networks_WildFire_v2.is_demisto_version_ge", return_value=is_version_ge_8)
    mocker.patch("Palo_Alto_Networks_WildFire_v2.is_xsiam", return_value=is_xsiam_platform)

    # Act
    agent = get_agent(api_key_source, token)

    # Assert
    assert agent == expected_agent, f"Test failed for {test_id}"


@pytest.mark.parametrize(
    "raw_value, expected_token, test_id",
    [
        ("real-api-key", "real-api-key", "real_token_returned_as_is"),
        ("  padded-api-key  ", "padded-api-key", "surrounding_whitespace_is_stripped"),
        (None, "", "none_is_treated_as_no_token"),
        ("", "", "empty_string_is_treated_as_no_token"),
        ("   ", "", "whitespace_only_is_treated_as_no_token"),
        ("****", "", "mask_placeholder_is_treated_as_no_token"),
        ("*", "", "single_asterisk_mask_is_treated_as_no_token"),
        ("  ****  ", "", "padded_mask_placeholder_is_treated_as_no_token"),
        ("abc****", "abc****", "token_merely_containing_asterisks_is_kept"),
        ("null", "", "stringified_json_null_is_treated_as_no_token"),
        ("NULL", "", "stringified_null_is_case_insensitive"),
        ("  null  ", "", "padded_stringified_null_is_treated_as_no_token"),
        ("None", "", "stringified_python_none_is_treated_as_no_token"),
        ("<nil>", "", "go_nil_rendering_is_treated_as_no_token"),
        ("undefined", "", "stringified_undefined_is_treated_as_no_token"),
        ("nullkey123456789", "nullkey123456789", "token_merely_starting_with_null_is_kept"),
        ("a" * 32, "a" * 32, "real_32_char_key_is_kept"),
    ],
)
def test_clean_token(raw_value, expected_token, test_id):
    """
    Given:
        - A raw secret value read from the instance configuration.
    When:
        - clean_token() is called.
    Then:
        - Blank values and asterisk-only mask placeholders normalize to an empty string,
          while real tokens are returned stripped.
    """
    assert clean_token(raw_value) == expected_token, f"Test failed for {test_id}"


@pytest.mark.parametrize(
    "params, expected_token, test_id",
    [
        ({"token": "token-param-key"}, "token-param-key", "token_param_is_used"),
        ({"credentials": {"password": "credentials-key"}}, "credentials-key", "credentials_password_is_used"),
        (
            {"token": "token-param-key", "credentials": {"password": "credentials-key"}},
            "token-param-key",
            "token_param_takes_priority_over_credentials",
        ),
        # The bug: a masked/blank 'token' param must not shadow a real credentials password.
        (
            {"token": "****", "credentials": {"password": "credentials-key"}},
            "credentials-key",
            "masked_token_param_falls_back_to_credentials",
        ),
        (
            {"token": "", "credentials": {"password": "credentials-key"}},
            "credentials-key",
            "empty_token_param_falls_back_to_credentials",
        ),
        # The bug: a masked credentials password must resolve to empty so the TIM license is used.
        ({"token": "", "credentials": {"password": "****"}}, "", "masked_credentials_resolve_to_empty"),
        ({"token": "****", "credentials": {"password": "****"}}, "", "both_masked_resolve_to_empty"),
        ({}, "", "no_params_resolve_to_empty"),
        ({"token": None, "credentials": None}, "", "none_params_resolve_to_empty"),
    ],
)
def test_resolve_token(params, expected_token, test_id):
    """
    Given:
        - Instance parameters holding the token in the 'token' field, the 'credentials'
          password field, both, or neither - possibly as a mask placeholder.
    When:
        - resolve_token() is called.
    Then:
        - The real configured token is returned, masked/blank values are ignored, and an
          empty string is returned when no real token exists.
    """
    assert resolve_token(params) == expected_token, f"Test failed for {test_id}"


def test_main_falls_back_to_license_when_token_is_masked(mocker: MockerFixture):
    """
    Given:
        - An instance configured with an asterisk mask placeholder instead of a real token.
    When:
        - Running main().
    Then:
        - The mask is not used as the API key, the TIM license token is fetched instead,
          and it is the value passed to set_http_params.
    """
    license_token = "X" * 32
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "token": "****"})
    mocker.patch("Palo_Alto_Networks_WildFire_v2.get_demisto_version", return_value={"platform": "xsoar"})
    mock_get_license = mocker.patch.object(demisto, "getLicenseCustomField", return_value=license_token)
    mock_set_http_params = mocker.patch("Palo_Alto_Networks_WildFire_v2.set_http_params")
    mocker.patch("Palo_Alto_Networks_WildFire_v2.test_module", return_value="ok")

    main()

    mock_get_license.assert_called()
    assert mock_set_http_params.call_args[0][0] == license_token


@pytest.mark.parametrize("platform", ["x2", "xsoar", "xsoar-hosted"])
def test_empty_api_token_with_get_license(mocker: MockerFixture, platform: str):
    """
    Given:
        - command, params, platform
    When:
        - run main function
    Then:
        - Ensure that `Tim license` supported for the integration for all platforms.
    """
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "token": ""})
    mocker.patch("Palo_Alto_Networks_WildFire_v2.get_demisto_version", return_value={"platform": platform})
    mock_get_license = mocker.patch.object(demisto, "getLicenseCustomField", return_value="".join(["X" for i in range(32)]))

    mocker.patch("Palo_Alto_Networks_WildFire_v2.set_http_params")
    mocker.patch("Palo_Alto_Networks_WildFire_v2.test_module", return_value="ok")
    main()

    mock_get_license.assert_called()


def test_test_module_uses_get_verdict(mocker: MockerFixture):
    """
    Given:
        - A configured WildFire instance with valid credentials.
    When:
        - Running test-module.
    Then:
        - It should call wildfire_get_verdict with a known hash (not wildfire_upload_url).
        - It should return 'ok'.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_verdict = mocker.patch.object(
        wf,
        "wildfire_get_verdict",
        return_value=(
            {"wildfire": {"get-verdict-info": {"sha256": "abc", "verdict": "1", "md5": "def"}}},
            {"sha256": "abc", "verdict": "1", "md5": "def"},
        ),
    )

    result = _test_module()

    mock_verdict.assert_called_once_with(file_hash="dca86121cc7427e375fd24fe5871d727")
    assert result == "ok"


def test_test_module_handles_not_found(mocker: MockerFixture):
    """
    Given:
        - A configured WildFire instance where the test hash is not found (e.g., on an appliance).
    When:
        - Running test-module.
    Then:
        - It should still return 'ok' since NotFoundError means auth and connectivity are working.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf, "wildfire_get_verdict", side_effect=NotFoundError("Not Found."))

    result = _test_module()

    assert result == "ok"


@pytest.mark.parametrize(
    "input_name, expected_basename",
    [
        ("/tmp/evil/../../../etc/passwd", "passwd"),
        ("report.pdf", "report.pdf"),
    ],
)
def test_wildfire_upload_file_uses_basename(mocker, input_name, expected_basename):
    """
    Given:
        - A file entry with a name that may contain directory components or path-traversal sequences,
          or a standard filename with no directory components.
    When:
        - Calling wildfire_upload_file.
    Then:
        - Verify that only the basename of the file name is used.
    """
    from Palo_Alto_Networks_WildFire_v2 import wildfire_upload_file
    import os

    mocker.patch("Palo_Alto_Networks_WildFire_v2.URL", "https://test.com")
    mocker.patch("Palo_Alto_Networks_WildFire_v2.URL_DICT", {"upload_file": "/submit/file"})
    mocker.patch("Palo_Alto_Networks_WildFire_v2.BODY_DICT", {"apikey": "test"})
    mocker.patch.object(
        demisto,
        "getFilePath",
        return_value={"path": "/tmp/testfile", "name": input_name, "id": "entry1"},
    )
    mock_copy = mocker.patch("shutil.copy")
    mocker.patch("builtins.open", mocker.mock_open(read_data=b"data"))
    mocker.patch("os.remove")
    mocker.patch(
        "Palo_Alto_Networks_WildFire_v2.http_request",
        return_value={"wildfire": {"upload-file-info": {"sha256": "abc123"}}},
    )

    wildfire_upload_file("entry1")

    # Verify shutil.copy was called with the sanitized basename only
    copy_call_args = mock_copy.call_args[0]
    assert copy_call_args[1] == expected_basename
    assert os.path.basename(copy_call_args[1]) == copy_call_args[1]


@pytest.mark.parametrize(
    "func_name, url_dict_key, link_field, response_key",
    [
        ("wildfire_upload_url", "upload_url", "link", "submit-link-info"),
        ("wildfire_upload_file_url", "upload_file_url", "url", "upload-file-info"),
    ],
)
def test_url_upload_uses_files_arg_for_multipart(mocker, func_name, url_dict_key, link_field, response_key):
    """
    Given:
        - wildfire_upload_url or wildfire_upload_file_url is invoked with a URL.
    When:
        - The integration constructs the HTTP request to the WildFire API.
    Then:
        - http_request is called with `files=` (so `requests` builds a compliant
          multipart/form-data body), and not with a manual `body=`/`headers=`.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf, "URL", "https://wildfire.example.com/publicapi")
    mocker.patch.object(wf, "URL_DICT", {url_dict_key: f"/{url_dict_key.replace('_', '/')}"})
    mocker.patch.object(wf, "BODY_DICT", {"apikey": "test-api-key", "agent": "xdr"})
    mock_http = mocker.patch.object(
        wf,
        "http_request",
        return_value={"wildfire": {response_key: {"md5": "m", "sha256": "s", "url": "https://example.com"}}},
    )

    func = getattr(wf, func_name)
    func("https://example.com")

    # Must use files= so requests builds RFC-compliant multipart/form-data.
    args, kwargs = mock_http.call_args
    assert "files" in kwargs, "Must pass files= so requests builds RFC-compliant multipart"
    files = kwargs["files"]
    assert files["apikey"] == (None, "test-api-key")
    assert files["agent"] == (None, "xdr")
    assert files[link_field] == (None, "https://example.com")
    # Defensive: ensure no hand-rolled body string snuck back in.
    assert kwargs.get("body") is None
    assert kwargs.get("headers") is None


@pytest.mark.parametrize(
    "api_response, expected_verdict_count",
    [
        pytest.param(
            {"sha256": "abc123", "md5": "def456", "verdict": "1"},
            1,
            id="single_hash_dict_response",
        ),
        pytest.param(
            [
                {"sha256": "abc123", "md5": "def456", "verdict": "1"},
                {"sha256": "xyz789", "md5": "uvw012", "verdict": "0"},
            ],
            2,
            id="multiple_hashes_list_response",
        ),
    ],
)
def test_wildfire_get_verdicts_normalizes_single_hash_response(mocker, api_response, expected_verdict_count):
    """
    Given:
        - The WildFire /get/verdicts API returns either a dict (single hash) or a list (multiple hashes).
    When:
        - wildfire_get_verdicts is called.
    Then:
        - verdicts_data is always returned as a list, regardless of the API response shape.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf, "URL", "https://wildfire.example.com/publicapi")
    mocker.patch.object(wf, "URL_DICT", {"verdicts": "/get/verdicts"})
    mocker.patch.object(wf, "BODY_DICT", {"apikey": "test-api-key"})
    mocker.patch.object(
        wf,
        "http_request",
        return_value={"wildfire": {"get-verdict-info": api_response}},
    )
    mocker.patch("builtins.open", mocker.mock_open(read_data=b"hash_data"))
    mocker.patch("shutil.rmtree")

    _result, verdicts_data = wf.wildfire_get_verdicts("/tmp/fake_hash_file")

    assert isinstance(verdicts_data, list)
    assert len(verdicts_data) == expected_verdict_count


def _make_response(status_code=200, reason="OK", content=b"", headers=None):
    """Build a requests.Response with the given attributes for metrics tests."""
    response = Response()
    response.status_code = status_code
    response.reason = reason
    response._content = content
    response.headers = headers or {}
    return response


@pytest.fixture(autouse=True)
def reset_execution_metrics():
    """Reset the module-level metrics state so tests do not leak counters into each other."""
    import Palo_Alto_Networks_WildFire_v2 as wf
    from CommonServerPython import ExecutionMetrics

    wf.EXECUTION_METRICS = ExecutionMetrics()
    wf.METRICS_REPORTED = False


def _metric_count(metric_type):
    """Return the APICallsCount recorded for the given metric type, or 0 if absent."""
    import Palo_Alto_Networks_WildFire_v2 as wf

    for metric in wf.EXECUTION_METRICS.get_metric_list():
        if metric["Type"] == metric_type:
            return metric["APICallsCount"]
    return 0


@pytest.mark.parametrize(
    "resp_type, content, headers",
    [
        ("xml", b"<wildfire><result>ok</result></wildfire>", {}),
        ("json", b'{"result": "ok"}', {}),
    ],
)
def test_http_request_success_counts(mocker, resp_type, content, headers):
    """
    Given: A 200 response with a parseable body.
    When:  Calling http_request.
    Then:  Exactly one success metric is counted.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch("requests.request", return_value=_make_response(content=content, headers=headers))
    wf.http_request("https://wildfire.example.com", "POST", resp_type=resp_type)

    assert wf.EXECUTION_METRICS.success == 1
    assert _metric_count("Successful") == 1


def test_http_request_success_ok_codes(mocker):
    """
    Given: A response whose status code is whitelisted via ok_codes.
    When:  Calling http_request.
    Then:  It is counted as a success and the raw response is returned.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    response = _make_response(status_code=403, reason="Forbidden")
    mocker.patch("requests.request", return_value=response)
    result = wf.http_request("https://wildfire.example.com", "POST", ok_codes=[403])

    assert result is response
    assert wf.EXECUTION_METRICS.success == 1
    assert wf.EXECUTION_METRICS.auth_error == 0


def test_http_request_success_return_raw(mocker):
    """
    Given: A chunked 200 response with return_raw=True.
    When:  Calling http_request.
    Then:  Exactly one success is counted and the raw response is returned.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    response = _make_response(headers={"Transfer-Encoding": "chunked"})
    mocker.patch("requests.request", return_value=response)
    result = wf.http_request("https://wildfire.example.com", "POST", return_raw=True)

    assert result is response
    assert wf.EXECUTION_METRICS.success == 1


@pytest.mark.parametrize(
    "status_code, reason, content, resp_type, expected_type",
    [
        # Status-code classification.
        (401, "Error", b"", None, "AuthError"),
        (403, "Error", b"", None, "AuthError"),
        (419, "Error", b"", None, "QuotaError"),
        (500, "Error", b"", None, "ServiceError"),
        (502, "Error", b"", None, "ServiceError"),
        (513, "Error", b"", None, "ServiceError"),
        (405, "Error", b"", None, "GeneralError"),
        (413, "Error", b"", None, "GeneralError"),
        (415, "Error", b"", None, "GeneralError"),
        (420, "Error", b"", None, "GeneralError"),
        # 499 is just below the >= 500 service-error boundary, so it stays a general error.
        (499, "Error", b"", None, "GeneralError"),
        # A 200 body carrying the "Forbidden. (403)" marker is an in-body auth failure.
        (200, "OK", b"Forbidden. (403)", None, "AuthError"),
        # A 200 with an unparseable JSON body (resp_type="json") is a general error.
        (200, "OK", b"not-json", "json", "GeneralError"),
    ],
)
def test_http_request_error_classification(mocker, status_code, reason, content, resp_type, expected_type):
    """
    Given: An error response (by status code or by body).
    When:  Calling http_request.
    Then:  Exactly the matching metric counter is incremented once (total == 1) and it raises.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch(
        "requests.request",
        return_value=_make_response(status_code=status_code, reason=reason, content=content),
    )
    kwargs = {"resp_type": resp_type} if resp_type else {}
    with pytest.raises(Exception):
        wf.http_request("https://wildfire.example.com", "POST", **kwargs)

    assert _metric_count(expected_type) == 1
    total = sum(m["APICallsCount"] for m in wf.EXECUTION_METRICS.get_metric_list())
    assert total == 1


def test_http_request_421_parseable_counts_once(mocker):
    """
    Given: A 421 response with a parseable XML error body.
    When:  Calling http_request.
    Then:  A general error is counted exactly once.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(demisto, "results")
    content = b"<error><error-message>bad args</error-message></error>"
    mocker.patch("requests.request", return_value=_make_response(status_code=421, reason="Error", content=content))
    with pytest.raises(Exception):
        wf.http_request("https://wildfire.example.com", "POST")

    assert _metric_count("GeneralError") == 1
    total = sum(m["APICallsCount"] for m in wf.EXECUTION_METRICS.get_metric_list())
    assert total == 1


@pytest.mark.parametrize(
    "exception_class, expected_attr",
    [
        ("Timeout", "timeout_error"),
        ("SSLError", "ssl_error"),
        ("ProxyError", "proxy_error"),
        ("ConnectionError", "connection_error"),
    ],
)
def test_http_request_transport_exceptions(mocker, exception_class, expected_attr):
    """
    Given: requests.request raises a transport-level exception.
    When:  Calling http_request.
    Then:  Only the matching counter is incremented and the exception propagates.
    """
    import requests

    import Palo_Alto_Networks_WildFire_v2 as wf

    exc = getattr(requests.exceptions, exception_class)
    mocker.patch("requests.request", side_effect=exc("boom"))
    with pytest.raises(exc):
        wf.http_request("https://wildfire.example.com", "POST")

    assert getattr(wf.EXECUTION_METRICS, expected_attr) == 1
    total = sum(m["APICallsCount"] for m in wf.EXECUTION_METRICS.get_metric_list())
    assert total == 1


def test_http_request_not_found_counts_success(mocker):
    """
    Given: A response whose reason is "Not Found".
    When:  Calling http_request.
    Then:  It is counted as a success (the API call worked) and NotFoundError is raised.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch("requests.request", return_value=_make_response(status_code=404, reason="Not Found"))
    with pytest.raises(NotFoundError):
        wf.http_request("https://wildfire.example.com", "POST")

    assert wf.EXECUTION_METRICS.success == 1
    total = sum(m["APICallsCount"] for m in wf.EXECUTION_METRICS.get_metric_list())
    assert total == 1


@pytest.mark.parametrize(
    "is_supported, num_calls, expected_call_count",
    [
        # Old server without metrics support: never reported.
        (False, 1, 0),
        # Supported server: reported once.
        (True, 1, 1),
        # Supported server, called twice: reported only once.
        (True, 2, 1),
    ],
)
def test_return_metrics_reporting(mocker, is_supported, num_calls, expected_call_count):
    """
    Given: A platform that either supports execution metrics or not.
    When:  Calling return_metrics one or more times.
    Then:  return_results is called only when supported, and at most once.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf
    from CommonServerPython import ExecutionMetrics

    wf.EXECUTION_METRICS.success += 1
    mocker.patch.object(ExecutionMetrics, "is_supported", return_value=is_supported)
    return_results_mock = mocker.patch.object(wf, "return_results")

    for _ in range(num_calls):
        wf.return_metrics()

    assert return_results_mock.call_count == expected_call_count
    if expected_call_count:
        return_results_mock.assert_called_with(wf.EXECUTION_METRICS.metrics)


def test_rollback_success_for_pending(mocker):
    """
    Given: A single success was counted (a poll that turned out to be pending).
    When:  Rolling back the success for a pending poll.
    Then:  The success counter and the recorded metric entry both drop to zero.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    wf.EXECUTION_METRICS.success += 1
    assert _metric_count("Successful") == 1

    wf._rollback_success_for_pending()

    assert wf.EXECUTION_METRICS.success == 0
    assert _metric_count("Successful") == 0


# ---------------------------------------------------------------------------
# OAuth2 (Strata Cloud Manager service account) authentication
# ---------------------------------------------------------------------------

OAUTH_PARAMS = {
    "server": "https://wildfire.example.com/publicapi",
    "client_credentials": {"identifier": "sa@123.iam.panserviceaccount.com", "password": "client-secret"},
    "tsg_id": "123",
}


def _json_response(status_code: int, payload: dict | None = None, text: str = "") -> Response:
    response = Response()
    response.status_code = status_code
    response.reason = "OK" if status_code == 200 else "Error"
    response._content = json.dumps(payload).encode() if payload is not None else text.encode()
    response.headers = {"Content-Type": "application/json"}
    return response


@pytest.fixture
def oauth_context(mocker):
    """An in-memory integration context shared by get/set_integration_context."""
    import Palo_Alto_Networks_WildFire_v2 as wf

    context: dict = {}
    mocker.patch.object(wf, "get_integration_context", side_effect=lambda: context)
    mocker.patch.object(wf, "set_integration_context", side_effect=lambda value: context.update(value))
    return context


@pytest.fixture
def oauth_mode(mocker):
    """Put the module in OAuth2 mode with a client that returns a fixed token, restoring globals afterwards."""
    import Palo_Alto_Networks_WildFire_v2 as wf

    client = wf.WildFireOAuth("client-id", "client-secret", "123")

    def fake_get_access_token(force_refresh=False):
        # A forced refresh generates a new token; otherwise the token comes from the cache.
        client.token_is_new = force_refresh
        return "new" if force_refresh else "cached"

    mocker.patch.object(client, "get_access_token", side_effect=fake_get_access_token)
    mocker.patch.object(wf, "OAUTH_CLIENT", client)
    mocker.patch.object(wf, "URL", "https://wildfire.example.com/publicapi")
    mocker.patch.object(wf, "BODY_DICT", {})
    mocker.patch.object(wf, "PARAMS_DICT", {})
    return client


@pytest.mark.parametrize(
    "params",
    [
        pytest.param({}, id="nothing_configured"),
        pytest.param({"client_credentials": {"identifier": "", "password": ""}, "tsg_id": ""}, id="all_blank"),
        pytest.param({"client_credentials": {"identifier": "null", "password": "****"}, "tsg_id": "<nil>"}, id="ucp_sentinels"),
    ],
)
def test_build_oauth_client_not_configured(params):
    """
    Given: No OAuth2 values, blank values, or placeholder values that mean "not configured".
    When:  Building the OAuth2 client.
    Then:  None is returned, so the legacy API key flow is used.
    """
    from Palo_Alto_Networks_WildFire_v2 import build_oauth_client

    assert build_oauth_client(params) is None


def test_build_oauth_client_fully_configured():
    """
    Given: Client ID, Client Secret and TSG ID, and no Authentication URL.
    When:  Building the OAuth2 client.
    Then:  A client is returned with the default Authentication URL.
    """
    from Palo_Alto_Networks_WildFire_v2 import DEFAULT_AUTH_URL, build_oauth_client

    client = build_oauth_client(OAUTH_PARAMS)

    assert client is not None
    assert client.client_id == "sa@123.iam.panserviceaccount.com"
    assert client.client_secret == "client-secret"
    assert client.tsg_id == "123"
    assert client.auth_url == DEFAULT_AUTH_URL


def test_build_oauth_client_custom_auth_url():
    """
    Given: A custom Authentication URL.
    When:  Building the OAuth2 client.
    Then:  The custom URL is used.
    """
    from Palo_Alto_Networks_WildFire_v2 import build_oauth_client

    client = build_oauth_client({**OAUTH_PARAMS, "auth_url": " https://auth.example.com/token "})

    assert client.auth_url == "https://auth.example.com/token"


@pytest.mark.parametrize(
    "params, missing",
    [
        pytest.param({"tsg_id": "123"}, "Client ID, Client Secret", id="only_tsg"),
        pytest.param({"client_credentials": {"identifier": "id", "password": "secret"}}, "TSG ID", id="no_tsg"),
        pytest.param({"client_credentials": {"identifier": "id"}, "tsg_id": "123"}, "Client Secret", id="no_secret"),
    ],
)
def test_build_oauth_client_partial_configuration(params, missing):
    """
    Given: Only some of the Client ID, Client Secret and TSG ID.
    When:  Building the OAuth2 client.
    Then:  A clear error naming the missing fields is raised.
    """
    from Palo_Alto_Networks_WildFire_v2 import build_oauth_client

    with pytest.raises(DemistoException, match=f"Missing: {missing}"):
        build_oauth_client(params)


def test_generate_access_token_request_and_cache(mocker, oauth_context):
    """
    Given: An OAuth2 client and an empty integration context.
    When:  Requesting an access token.
    Then:  The token endpoint is called with basic auth and the client_credentials grant scoped to the TSG,
           and the token is cached with its expiry and the configuration fingerprint.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf.time, "time", return_value=1000)
    mock_post = mocker.patch.object(
        wf.requests, "post", return_value=_json_response(200, {"access_token": "token-1", "expires_in": 899})
    )
    client = wf.WildFireOAuth("client-id", "client-secret", "123", auth_url="https://auth.example.com/token")

    assert client.get_access_token() == "token-1"

    args, kwargs = mock_post.call_args
    assert args[0] == "https://auth.example.com/token"
    assert kwargs["auth"] == ("client-id", "client-secret")
    assert kwargs["data"] == {"grant_type": "client_credentials", "scope": "tsg_id:123"}
    assert oauth_context[wf.OAUTH_CONTEXT_KEY] == {
        "access_token": "token-1",
        "expires_at": 1899,
        "refresh_at": 1839,
        "fingerprint": client.fingerprint,
    }
    assert client.token_is_new


def test_generate_access_token_default_ttl(mocker, oauth_context):
    """
    Given: A token response without expires_in.
    When:  Requesting an access token.
    Then:  The default 900-second lifetime is used.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf.time, "time", return_value=1000)
    mocker.patch.object(wf.requests, "post", return_value=_json_response(200, {"access_token": "token-1"}))

    wf.WildFireOAuth("client-id", "client-secret", "123").get_access_token()

    assert oauth_context[wf.OAUTH_CONTEXT_KEY]["expires_at"] == 1900


@pytest.mark.parametrize(
    "cached_expires_at, same_config, expect_new_token",
    [
        pytest.param(2000, True, False, id="valid_cached_token_is_reused"),
        pytest.param(1050, True, True, id="token_inside_refresh_window_is_replaced"),
        pytest.param(2000, False, True, id="configuration_change_invalidates_cache"),
    ],
)
def test_access_token_cache(mocker, oauth_context, cached_expires_at, same_config, expect_new_token):
    """
    Given: A cached token that is valid, about to expire, or belongs to another configuration.
    When:  Requesting an access token.
    Then:  The cached token is reused only when it is valid for this configuration.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf.time, "time", return_value=1000)
    mock_post = mocker.patch.object(wf.requests, "post", return_value=_json_response(200, {"access_token": "new-token"}))
    client = wf.WildFireOAuth("client-id", "client-secret", "123")
    oauth_context[wf.OAUTH_CONTEXT_KEY] = {
        "access_token": "cached-token",
        "expires_at": cached_expires_at,
        "fingerprint": client.fingerprint if same_config else "other",
    }

    token = client.get_access_token()

    assert token == ("new-token" if expect_new_token else "cached-token")
    assert mock_post.called == expect_new_token
    assert client.token_is_new == expect_new_token


def test_access_token_force_refresh_ignores_cache(mocker, oauth_context):
    """
    Given: A valid cached token.
    When:  Requesting an access token with force_refresh.
    Then:  A new token is generated.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf.time, "time", return_value=1000)
    mocker.patch.object(wf.requests, "post", return_value=_json_response(200, {"access_token": "new-token"}))
    client = wf.WildFireOAuth("client-id", "client-secret", "123")
    oauth_context[wf.OAUTH_CONTEXT_KEY] = {"access_token": "cached", "expires_at": 5000, "fingerprint": client.fingerprint}

    assert client.get_access_token(force_refresh=True) == "new-token"


@pytest.mark.parametrize(
    "response, error",
    [
        pytest.param(_json_response(401, text="invalid_client"), "Verify the Client ID, Client Secret, and TSG ID", id="401"),
        pytest.param(_json_response(400, text="invalid_scope"), "Verify the Client ID, Client Secret, and TSG ID", id="400"),
        pytest.param(_json_response(500, text="boom"), "status 500", id="500"),
        pytest.param(_json_response(200, text="not json"), "Failed to parse", id="not_json"),
        pytest.param(_json_response(200, {"token_type": "Bearer"}), "does not contain an access token", id="no_token"),
    ],
)
def test_generate_access_token_errors(mocker, oauth_context, response, error):
    """
    Given: A failed or malformed token response.
    When:  Requesting an access token.
    Then:  A DemistoException with a clear message is raised and nothing is cached.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf.requests, "post", return_value=response)

    with pytest.raises(DemistoException, match=error):
        wf.WildFireOAuth("client-id", "client-secret", "123").get_access_token()
    assert wf.OAUTH_CONTEXT_KEY not in oauth_context


def test_generate_access_token_registers_secrets(mocker, oauth_context):
    """
    Given: An OAuth2 client.
    When:  Generating an access token.
    Then:  The client secret and the access token are registered as sensitive log strings.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_sensitive = mocker.patch.object(wf, "add_sensitive_log_strs")
    mocker.patch.object(wf.requests, "post", return_value=_json_response(200, {"access_token": "token-1"}))

    wf.WildFireOAuth("client-id", "client-secret", "123").get_access_token()

    registered = [call.args[0] for call in mock_sensitive.call_args_list]
    assert "client-secret" in registered
    assert "token-1" in registered


@pytest.mark.parametrize(
    "expires_in, expected_buffer",
    [
        pytest.param(900, 60, id="normal_lifetime"),
        pytest.param(120, 60, id="two_minutes"),
        pytest.param(60, 30, id="one_minute"),
        pytest.param(10, 5, id="very_short"),
        pytest.param(0, 0, id="zero"),
    ],
)
def test_token_refresh_buffer(expires_in, expected_buffer):
    """
    Given: Token lifetimes from normal to very short.
    When:  Computing how early the token is replaced.
    Then:  The buffer is 60 seconds, or half the lifetime when that is shorter.
    """
    from Palo_Alto_Networks_WildFire_v2 import token_refresh_buffer

    assert token_refresh_buffer(expires_in) == expected_buffer


def test_short_lived_token_is_cached(mocker, oauth_context):
    """
    Given: The auth server returns a token valid for only 60 seconds.
    When:  A later run asks for a token 20 seconds after it was issued.
    Then:  The cached token is reused instead of requesting a new one on every call.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_time = mocker.patch.object(wf.time, "time", return_value=1000)
    mock_post = mocker.patch.object(
        wf.requests, "post", return_value=_json_response(200, {"access_token": "short", "expires_in": 60})
    )
    wf.WildFireOAuth("client-id", "client-secret", "123").get_access_token()
    assert oauth_context[wf.OAUTH_CONTEXT_KEY]["refresh_at"] == 1030

    mock_time.return_value = 1020
    assert wf.WildFireOAuth("client-id", "client-secret", "123").get_access_token() == "short"
    assert mock_post.call_count == 1


def test_cached_token_without_refresh_at_is_supported(mocker, oauth_context):
    """
    Given: A cached entry that has expires_at but no refresh_at.
    When:  Requesting an access token.
    Then:  The token is reused while it is more than 60 seconds from expiry.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf.time, "time", return_value=1000)
    mock_post = mocker.patch.object(wf.requests, "post")
    client = wf.WildFireOAuth("client-id", "client-secret", "123")
    oauth_context[wf.OAUTH_CONTEXT_KEY] = {"access_token": "cached", "expires_at": 1100, "fingerprint": client.fingerprint}

    assert client.get_access_token() == "cached"
    mock_post.assert_not_called()


def test_access_token_is_kept_in_memory(mocker, oauth_context):
    """
    Given: A valid cached token.
    When:  Requesting a token several times in the same run.
    Then:  The integration context is read only once.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf.time, "time", return_value=1000)
    client = wf.WildFireOAuth("client-id", "client-secret", "123")
    oauth_context[wf.OAUTH_CONTEXT_KEY] = {"access_token": "cached", "refresh_at": 1500, "fingerprint": client.fingerprint}

    for _ in range(3):
        assert client.get_access_token() == "cached"
    assert wf.get_integration_context.call_count == 1


@pytest.mark.parametrize(
    "exception_class, expected_attr",
    [
        ("Timeout", "timeout_error"),
        ("SSLError", "ssl_error"),
        ("ProxyError", "proxy_error"),
        ("ConnectionError", "connection_error"),
        ("InvalidURL", "general_error"),
    ],
)
def test_generate_access_token_transport_exceptions(mocker, oauth_context, exception_class, expected_attr):
    """
    Given: The token request raises a transport-level exception.
    When:  Requesting an access token.
    Then:  A DemistoException is raised and only the matching metric is counted.
    """
    import requests

    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf.requests, "post", side_effect=getattr(requests.exceptions, exception_class)("boom"))

    with pytest.raises(DemistoException, match="Failed to connect to the authentication URL"):
        wf.WildFireOAuth("client-id", "client-secret", "123").get_access_token()
    assert getattr(wf.EXECUTION_METRICS, expected_attr) == 1
    total = sum(m["APICallsCount"] for m in wf.EXECUTION_METRICS.get_metric_list())
    assert total == 1


def test_send_request_legacy_mode_adds_no_header(mocker):
    """
    Given: Legacy API key mode.
    When:  Sending a request.
    Then:  The headers are passed through unchanged.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf, "OAUTH_CLIENT", None)
    mock_request = mocker.patch("requests.request", return_value=_make_response())

    wf.send_request("POST", "https://wildfire.example.com/publicapi/get/verdict", {"a": "b"}, {"apikey": "k"}, None, None)

    assert mock_request.call_args.kwargs["headers"] == {"a": "b"}


def test_send_request_oauth_adds_bearer_header(mocker, oauth_mode):
    """
    Given: OAuth2 mode.
    When:  Sending a request with and without headers.
    Then:  The Bearer header is merged with the given headers.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_request = mocker.patch("requests.request", return_value=_make_response())

    wf.send_request(
        "POST",
        "https://wildfire.example.com/publicapi/get/verdict",
        {"Content-Type": "application/x-www-form-urlencoded"},
        {},
        None,
        None,
    )
    assert mock_request.call_args.kwargs["headers"] == {
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": "Bearer cached",
    }

    wf.send_request(
        "POST", "https://wildfire.example.com/publicapi/submit/link", None, None, None, {"link": (None, "https://example.com")}
    )
    assert mock_request.call_args.kwargs["headers"] == {"Authorization": "Bearer cached"}


def test_send_request_oauth_refreshes_once_on_401(mocker, oauth_mode):
    """
    Given: OAuth2 mode and a first response of 401.
    When:  Sending a file upload request.
    Then:  The token is refreshed, the file is rewound, and the request is retried once with the new token.
    """
    import io

    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_request = mocker.patch("requests.request", side_effect=[_make_response(status_code=401), _make_response()])
    file_obj = io.BytesIO(b"sample")
    file_obj.read()

    result = wf.send_request("POST", "https://wildfire.example.com/publicapi/submit/file", None, {}, None, {"file": file_obj})

    assert result.status_code == 200
    assert mock_request.call_count == 2
    assert mock_request.call_args_list[0].kwargs["headers"]["Authorization"] == "Bearer cached"
    assert mock_request.call_args_list[1].kwargs["headers"]["Authorization"] == "Bearer new"
    assert file_obj.tell() == 0


def test_http_request_oauth_second_401_raises_without_more_retries(mocker, oauth_mode):
    """
    Given: OAuth2 mode and WildFire returning 401 for both the original and the refreshed token.
    When:  Calling http_request.
    Then:  Exactly two requests are sent and the error points at the service account binding.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_request = mocker.patch("requests.request", return_value=_make_response(status_code=401, reason="Invalid API key"))

    with pytest.raises(Exception, match="bound to the service account"):
        wf.http_request("https://wildfire.example.com/publicapi/get/verdict", "POST", body={"hash": "abc"})
    assert mock_request.call_count == 2


VERDICT_XML = b"<wildfire><get-verdict-info><sha256>abc</sha256><verdict>0</verdict></get-verdict-info></wildfire>"
LINK_XML = b"<wildfire><submit-link-info><url>https://example.com</url></submit-link-info></wildfire>"


def _assert_bearer_without_apikey(call):
    kwargs = call.kwargs
    assert kwargs["headers"]["Authorization"] == "Bearer cached"
    for container in (kwargs.get("data"), kwargs.get("params"), kwargs.get("files")):
        assert "apikey" not in (container or {})
        assert "agent" not in (container or {})


def test_oauth_verdict_sends_bearer_without_apikey(mocker, oauth_mode):
    """
    Given: OAuth2 mode.
    When:  Getting a verdict (form body).
    Then:  The Bearer header is sent and no apikey/agent field is sent.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_request = mocker.patch("requests.request", return_value=_make_response(content=VERDICT_XML))

    wf.wildfire_get_verdict(file_hash="abc")

    _assert_bearer_without_apikey(mock_request.call_args)
    assert mock_request.call_args.kwargs["data"] == {"hash": "abc"}


def test_oauth_upload_url_sends_bearer_without_apikey(mocker, oauth_mode):
    """
    Given: OAuth2 mode.
    When:  Submitting a link (multipart body).
    Then:  The Bearer header is sent, and the multipart fields hold only the link.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_request = mocker.patch("requests.request", return_value=_make_response(content=LINK_XML))

    wf.wildfire_upload_url("https://example.com")

    _assert_bearer_without_apikey(mock_request.call_args)
    assert mock_request.call_args.kwargs["files"] == {"link": (None, "https://example.com")}


def test_oauth_get_sample_sends_bearer_without_apikey(mocker, oauth_mode):
    """
    Given: OAuth2 mode.
    When:  Downloading a sample (query params).
    Then:  The Bearer header is sent and the params hold only the hash.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_request = mocker.patch(
        "requests.request",
        return_value=_make_response(content=b"binary", headers={"Content-Type": "application/octet-stream"}),
    )

    wf.wildfire_get_sample("abc")

    _assert_bearer_without_apikey(mock_request.call_args)
    assert mock_request.call_args.kwargs["params"] == {"hash": "abc"}


def test_send_request_oauth_new_token_401_is_not_retried(mocker, oauth_mode):
    """
    Given: OAuth2 mode with a token generated during this run, and WildFire returning 401.
    When:  Sending a request.
    Then:  The 401 is returned without generating another token or retrying.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    oauth_mode.get_access_token.side_effect = None
    oauth_mode.get_access_token.return_value = "fresh"
    oauth_mode.token_is_new = True
    mock_request = mocker.patch("requests.request", return_value=_make_response(status_code=401))

    result = wf.send_request("POST", "https://wildfire.example.com/publicapi/get/verdict", None, {}, None, None)

    assert result.status_code == 401
    assert mock_request.call_count == 1
    oauth_mode.get_access_token.assert_called_once_with(force_refresh=False)


def test_test_module_oauth_unbound_service_account_uses_one_token(mocker, oauth_context):
    """
    Given: OAuth2 mode with valid credentials, but no WildFire API key bound to the service account (WildFire returns 401).
    When:  Running test-module.
    Then:  Exactly one token is generated, the verdict call is not retried, and the error points at the binding.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    client = wf.WildFireOAuth("client-id", "client-secret", "123")
    mocker.patch.object(wf, "OAUTH_CLIENT", client)
    mocker.patch.object(wf, "URL", "https://wildfire.example.com/publicapi")
    mocker.patch.object(wf, "BODY_DICT", {})
    mock_post = mocker.patch.object(wf.requests, "post", return_value=_json_response(200, {"access_token": "token-1"}))
    mock_request = mocker.patch("requests.request", return_value=_make_response(status_code=401, reason="Invalid API key"))

    with pytest.raises(Exception, match="bound to the service account"):
        _test_module()
    assert mock_post.call_count == 1
    assert mock_request.call_count == 1


class _RequestSent(BaseException):
    """Stops a command at its first HTTP request, so only the request is checked."""


def _upload_file_call(wf, mocker, tmp_path):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    mocker.patch.object(demisto, "getFilePath", return_value={"path": str(sample), "name": "sample.exe"})
    wf.wildfire_upload_file("entry-id")


def _get_verdicts_call(wf, mocker, tmp_path):
    hashes = tmp_path / "hashes.txt"
    hashes.write_text("abc")
    wf.wildfire_get_verdicts(str(hashes))


@pytest.mark.parametrize(
    "call",
    [
        pytest.param(_upload_file_call, id="upload_file"),
        pytest.param(lambda wf, mocker, tmp_path: wf.wildfire_upload_file_url("https://example.com/f.exe"), id="upload_file_url"),
        pytest.param(_get_verdicts_call, id="get_verdicts"),
        pytest.param(
            lambda wf, mocker, tmp_path: wf.wildfire_get_webartifacts("https://example.com", "screenshot"), id="webartifacts"
        ),
        pytest.param(lambda wf, mocker, tmp_path: wf.wildfire_get_url_report("https://example.com"), id="url_report"),
        pytest.param(lambda wf, mocker, tmp_path: wf.wildfire_get_file_report("abc", {}), id="file_report"),
    ],
)
def test_oauth_other_endpoints_send_bearer_without_apikey(mocker, oauth_mode, tmp_path, call):
    """
    Given: OAuth2 mode.
    When:  Calling the remaining WildFire endpoints (file upload, file URL upload, verdicts, web artifacts, reports).
    Then:  Each request carries the Bearer header and no apikey/agent field.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mock_request = mocker.patch("requests.request", side_effect=_RequestSent)

    # Some commands wrap any error in their own exception, so only the captured request is checked.
    with pytest.raises(BaseException):  # noqa: B017
        call(wf, mocker, tmp_path)

    mock_request.assert_called_once()
    _assert_bearer_without_apikey(mock_request.call_args)


def test_set_oauth_params_clears_legacy_fields(mocker):
    """
    Given: Legacy apikey/agent fields from an earlier configuration.
    When:  Switching to OAuth2 mode.
    Then:  The apikey and agent are removed, so WildFire does not ignore the Bearer header.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf, "BODY_DICT", {"apikey": "k", "agent": "xdr"})
    mocker.patch.object(wf, "PARAMS_DICT", {"apikey": "k", "agent": "xdr"})
    mocker.patch.object(wf, "TOKEN", "k")
    mocker.patch.object(wf, "AGENT_VALUE", "xdr")
    mocker.patch.object(wf, "OAUTH_CLIENT", None)
    client = wf.WildFireOAuth("client-id", "client-secret", "123")

    wf.set_oauth_params(client)

    assert wf.BODY_DICT == {}
    assert wf.PARAMS_DICT == {}
    assert wf.TOKEN is None
    assert wf.AGENT_VALUE is None
    assert wf.OAUTH_CLIENT is client


def test_main_oauth_mode_skips_legacy_auth(mocker: MockerFixture):
    """
    Given: Client ID, Client Secret and TSG ID, and also a legacy API key.
    When:  Running main().
    Then:  OAuth2 mode is used, and the legacy key and the license token are not used.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "params", return_value={**OAUTH_PARAMS, "credentials": {"password": "legacy-key"}})
    mock_license = mocker.patch.object(demisto, "getLicenseCustomField")
    mock_set_oauth = mocker.patch.object(wf, "set_oauth_params")
    mock_set_http = mocker.patch.object(wf, "set_http_params")
    mocker.patch.object(wf, "test_module", return_value="ok")
    mocker.patch.object(wf, "return_results")

    main()

    mock_set_oauth.assert_called_once()
    assert mock_set_oauth.call_args[0][0].tsg_id == "123"
    mock_set_http.assert_not_called()
    mock_license.assert_not_called()


def test_main_partial_oauth_configuration_returns_error(mocker: MockerFixture):
    """
    Given: Only a TSG ID, with no Client ID and Client Secret.
    When:  Running main().
    Then:  A configuration error is returned and the legacy flow is not used.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "tsg_id": "123"})
    mock_set_http = mocker.patch.object(wf, "set_http_params")
    mock_error = mocker.patch.object(wf, "return_error")

    main()

    assert "Missing: Client ID, Client Secret" in mock_error.call_args[0][0]
    mock_set_http.assert_not_called()


def test_test_module_oauth_validates_credentials_first(mocker, oauth_mode):
    """
    Given: OAuth2 mode.
    When:  Running test-module.
    Then:  A fresh token is requested before the verdict call.
    """
    import Palo_Alto_Networks_WildFire_v2 as wf

    mocker.patch.object(wf, "wildfire_get_verdict", side_effect=NotFoundError("Not Found."))

    assert _test_module() == "ok"
    oauth_mode.get_access_token.assert_called_once_with(force_refresh=True)
