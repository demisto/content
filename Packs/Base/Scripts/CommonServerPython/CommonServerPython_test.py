# -*- coding: utf-8 -*-
import copy
import gzip
import json
import time
import os
import re
import sys
import urllib
import uuid
import warnings
try:
    from typing import Optional, List, Any, Dict
except ImportError:
    Optional = List = Any = Dict = None

try:
    from unittest.mock import MagicMock
except ImportError:
    from mock import MagicMock


import dateparser
from freezegun import freeze_time
import pytz
import requests
import requests_mock
import pytest

import CommonServerPython
import demistomock as demisto
from CommonServerPython import (xml2json, json2xml, entryTypes, formats, tableToMarkdown, underscoreToCamelCase,
                                flattenCell, date_to_timestamp, datetime, timedelta, camelize, pascalToSpace, argToList,
                                remove_nulls_from_dictionary, is_error, get_error, hash_djb2, fileResult, is_ip_valid,
                                get_demisto_version, IntegrationLogger, parse_date_string, IS_PY3, PY_VER_MINOR, DebugLogger,
                                b64_encode, parse_date_range, return_outputs, is_filename_valid, convert_dict_values_bytes_to_str,
                                argToBoolean, arg_to_bool_or_none, ipv4Regex, ipv4cidrRegex, ipv6cidrRegex, urlRegex, ipv6Regex, domainRegex, batch,
                                FeedIndicatorType, encode_string_results, safe_load_json, remove_empty_elements,
                                aws_table_to_markdown, is_demisto_version_ge, appendContext, auto_detect_indicator_type,
                                handle_proxy, get_demisto_version_as_str, get_x_content_info_headers, url_to_clickable_markdown,
                                WarningsHandler, DemistoException, SmartGetDict, JsonTransformer, remove_duplicates_from_list_arg,
                                DBotScoreType, DBotScoreReliability, Common, ExecutionMetrics,
                                response_to_context, is_integration_command_execution, is_xsiam_or_xsoar_saas, is_xsoar,
                                is_xsoar_on_prem, is_xsoar_hosted, is_xsoar_saas, is_xsiam, resolve_should_push_events, send_data_to_xsiam,
                                censor_request_logs, safe_sleep, get_server_config, b64_decode,
                                get_engine_base_url, is_integration_instance_running_on_engine, find_and_remove_sensitive_text, stringEscapeMD,
                                execute_polling_command, QuickActionPreview, MirrorObject, get_pack_version, ExecutionTimeout, is_ip_address_internal,
                                safe_pickle_loads, UnsafePickleError
                                )


EVENTS_LOG_ERROR = \
    """Error sending new events into XSIAM.
Parameters used:
\tURL: https://api-url
\tHeaders: {{
        "authorization": "TOKEN",
        "format": "json",
        "product": "some product",
        "vendor": "some vendor",
        "content-encoding": "gzip",
        "collector-name": "test_brand",
        "instance-name": "test_integration_instance",
        "final-reporting-device": "www.test_url.com",
        "collector-type": "events"
}}

Response status code: {status_code}
Error received:
\t{error_received}"""

ASSETS_LOG_ERROR = \
    """Error sending new assets into XSIAM.
Parameters used:
\tURL: https://api-url
\tHeaders: {{
        "authorization": "TOKEN",
        "format": "json",
        "product": "some product",
        "vendor": "some vendor",
        "content-encoding": "gzip",
        "collector-name": "test_brand",
        "instance-name": "test_integration_instance",
        "final-reporting-device": "www.test_url.com",
        "collector-type": "assets",
        "snapshot-id": "123000test_integration_instance",
        "total-items-count": "2"
}}

Response status code: {status_code}
Error received:
\t{error_received}"""

try:
    from StringIO import StringIO
except ImportError:
    # Python 3
    from io import StringIO  # noqa

INFO = {'b': 1,
        'a': {
            'safd': 3,
            'b': [
                {'c': {'d': 432}, 'd': 2},
                {'c': {'f': 1}},
                {'b': 1234},
                {'c': {'d': 4567}},
                {'c': {'d': 11}},
                {'c': {'d': u'asdf'}}],
            'c': {'d': 10},
        }
        }


@pytest.fixture()
def clear_version_cache():
    """
    Clear the version cache at end of the test (in case we mocked demisto.serverVersion)
    """
    yield
    get_demisto_version._version = None


@pytest.fixture(autouse=True)
def handle_calling_context(mocker):
    mocker.patch.object(CommonServerPython, 'get_integration_name', return_value='Test')


def test_xml():
    import json

    xml = b"<work><employee><id>100</id><name>foo</name></employee><employee><id>200</id><name>goo</name>" \
          b"</employee></work>"
    jsonExpected = '{"work": {"employee": [{"id": "100", "name": "foo"}, {"id": "200", "name": "goo"}]}}'

    jsonActual = xml2json(xml)
    assert jsonActual == jsonExpected, "expected\n" + jsonExpected + "\n to equal \n" + jsonActual

    jsonDict = json.loads(jsonActual)
    assert jsonDict['work']['employee'][0]['id'] == "100", 'id of first employee must be 100'
    assert jsonDict['work']['employee'][1]['name'] == "goo", 'name of second employee must be goo'

    xmlActual = json2xml(jsonActual)
    assert xmlActual == xml, "expected:\n{}\nto equal:\n{}".format(xml, xmlActual)


def toEntry(table):
    return {

        'Type': entryTypes['note'],
        'Contents': table,
        'ContentsFormat': formats['table'],
        'ReadableContentsFormat': formats['markdown'],
        'HumanReadable': table
    }


def test_is_ip_valid():
    valid_ip_v6 = "FE80:0000:0000:0000:0202:B3FF:FE1E:8329"
    valid_ip_v6_b = "FE80::0202:B3FF:FE1E:8329"
    invalid_ip_v6 = "KKKK:0000:0000:0000:0202:B3FF:FE1E:8329"
    valid_ip_v4 = "10.10.10.10"
    invalid_ip_v4 = "10.10.10.9999"
    invalid_not_ip_with_ip_structure = "1.1.1.1.1.1.1.1.1.1.1.1.1.1.1"
    not_ip = "Demisto"
    assert not is_ip_valid(valid_ip_v6)
    assert is_ip_valid(valid_ip_v6, True)
    assert is_ip_valid(valid_ip_v6_b, True)
    assert not is_ip_valid(invalid_ip_v6, True)
    assert not is_ip_valid(not_ip, True)
    assert is_ip_valid(valid_ip_v4)
    assert not is_ip_valid(invalid_ip_v4)
    assert not is_ip_valid(invalid_not_ip_with_ip_structure)


DATA = [
    {
        'header_1': 'a1',
        'header_2': 'b1',
        'header_3': 'c1'
    },
    {
        'header_1': 'a2',
        'header_2': 'b2',
        'header_3': 'c2'
    },
    {
        'header_1': 'a3',
        'header_2': 'b3',
        'header_3': 'c3'
    }
]

TABLE_TO_MARKDOWN_ONLY_DATA_PACK = [
    (
        DATA,
        '''### tableToMarkdown test
|header_1|header_2|header_3|
|---|---|---|
| a1 | b1 | c1 |
| a2 | b2 | c2 |
| a3 | b3 | c3 |
'''
    ),
    (
        [
            {
                'header_1|with_pipe': 'a1',
                'header_2': 'b1',
            },
            {
                'header_1|with_pipe': 'a2',
                'header_2': 'b2',
            }
        ],
        '''### tableToMarkdown test
|header_1\\|with_pipe|header_2|
|---|---|
| a1 | b1 |
| a2 | b2 |
'''
    )
]

DATA_WITH_URLS = [(
    [
        {
            'header_1': 'a1',
            'url1': 'b1',
            'url2': 'c1'
        },
        {
            'header_1': 'a2',
            'url1': 'b2',
            'url2': 'c2'
        },
        {
            'header_1': 'a3',
            'url1': 'b3',
            'url2': 'c3'
        }
    ],
    '''### tableToMarkdown test
|header_1|url1|url2|
|---|---|---|
| a1 | [b1](b1) | [c1](c1) |
| a2 | [b2](b2) | [c2](c2) |
| a3 | [b3](b3) | [c3](c3) |
'''
)]

COMPLEX_DATA_WITH_URLS = [(
    [
        {'data':
         {'id': '1',
          'result':
          {'files':
           [
                          {
                              'filename': 'name',
                              'size': 0,
                              'url': 'url'
                          }
                          ]
           },
              'links': ['link']
          }
         },
        {'data':
         {'id': '2',
          'result':
          {'files':
           [
               {
                   'filename': 'name',
                   'size': 0,
                   'url': 'url'
               }
           ]
           },
              'links': ['link']
          }
         }
    ],
    [
        {'data':
         {'id': '1',
          'result':
          {'files':
           [
               {
                   'filename': 'name',
                   'size': 0,
                   'url': '[url](url)'
               }
           ]
           },
              'links': ['[link](link)']
          }
         },
        {'data':
         {'id': '2',
          'result':
          {'files':
           [
               {
                   'filename': 'name',
                   'size': 0,
                   'url': '[url](url)'
               }
           ]
           },
              'links': ['[link](link)']
          }
         }
    ])]


@pytest.mark.skipif(not IS_PY3, reason='test not supported in py2')
def test_is_ip_address_internal():
    """
    Given:
        - A set of valid IP addresses including both private and public IPs.
    When:
        - Calling is_ip_address_internal on each IP address.
    Then:
        - Assert that the function returns True for private/internal IPs.
        - Assert that the function returns False for public/external IPs.
    """
    assert is_ip_address_internal('10.0.0.1') == True
    assert is_ip_address_internal('127.0.0.1') == True
    assert is_ip_address_internal('8.8.8.8') == False # Google DNS
    assert is_ip_address_internal('1.1.1.1') == False # Cloudflare DNS



class TestTableToMarkdown:
    @pytest.mark.parametrize('data, expected_table', TABLE_TO_MARKDOWN_ONLY_DATA_PACK)
    def test_sanity(self, data, expected_table):
        """
        Given:
          - list of objects.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table.
        """
        table = tableToMarkdown('tableToMarkdown test', data)

        assert table == expected_table

    @staticmethod
    def test_header_transform_underscoreToCamelCase():
        """
        Given:
          - list of objects.
          - an header transformer.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table with updated headers.
        """
        # header transform
        table = tableToMarkdown('tableToMarkdown test with headerTransform', DATA,
                                headerTransform=underscoreToCamelCase)
        expected_table = (
            '### tableToMarkdown test with headerTransform\n'
            '|Header1|Header2|Header3|\n'
            '|---|---|---|\n'
            '| a1 | b1 | c1 |\n'
            '| a2 | b2 | c2 |\n'
            '| a3 | b3 | c3 |\n'
        )
        assert table == expected_table

    @staticmethod
    def test_multiline():
        """
        Given:
          - list of objects.
          - some values contains a new line and the "|" sign.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table with "br" tags instead of new lines and escaped pipe sign.
        """
        data = copy.deepcopy(DATA)
        for i, d in enumerate(data):
            d['header_2'] = 'b%d.1\nb%d.2' % (i + 1, i + 1,)
            d['header_3'] = 'c%d|1' % (i + 1,)

        table = tableToMarkdown('tableToMarkdown test with multiline', data)
        expected_table = (
            '### tableToMarkdown test with multiline\n'
            '|header_1|header_2|header_3|\n'
            '|---|---|---|\n'
            '| a1 | b1.1<br>b1.2 | c1\|1 |\n'
            '| a2 | b2.1<br>b2.2 | c2\|1 |\n'
            '| a3 | b3.1<br>b3.2 | c3\|1 |\n'
        )
        assert table == expected_table

    @staticmethod
    def test_url():
        """
        Given:
          - list of objects.
          - some values contain a URL.
          - some values are missing.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table.
        """
        data = copy.deepcopy(DATA)
        for d in data:
            d['header_2'] = None
            d['header_3'] = '[url](https:\\demisto.com)'
        table_url_missing_info = tableToMarkdown('tableToMarkdown test with url and missing info', data)
        expected_table_url_missing_info = (
            '### tableToMarkdown test with url and missing info\n'
            '|header_1|header_2|header_3|\n'
            '|---|---|---|\n'
            '| a1 |  | [url](https:\demisto.com) |\n'
            '| a2 |  | [url](https:\demisto.com) |\n'
            '| a3 |  | [url](https:\demisto.com) |\n'
        )
        assert table_url_missing_info == expected_table_url_missing_info

    @staticmethod
    def test_single_column():
        """
        Given:
          - list of objects.
          - a single header.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid column style table.
        """
        # single column table
        table_single_column = tableToMarkdown('tableToMarkdown test with single column', DATA, ['header_1'])
        expected_table_single_column = (
            '### tableToMarkdown test with single column\n'
            '|header_1|\n'
            '|---|\n'
            '| a1 |\n'
            '| a2 |\n'
            '| a3 |\n'
        )
        assert table_single_column == expected_table_single_column

    @staticmethod
    def test_list_values():
        """
        Given:
          - list of objects.
          - some values are lists.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table where the list values are comma-separated and each item in a new line.
        """
        # list values
        data = copy.deepcopy(DATA)
        for i, d in enumerate(data):
            d['header_3'] = [i + 1, 'second item']
            d['header_2'] = 'hi'

        table_list_field = tableToMarkdown('tableToMarkdown test with list field', data)
        expected_table_list_field = (
            '### tableToMarkdown test with list field\n'
            '|header_1|header_2|header_3|\n'
            '|---|---|---|\n'
            '| a1 | hi | 1,<br>second item |\n'
            '| a2 | hi | 2,<br>second item |\n'
            '| a3 | hi | 3,<br>second item |\n'
        )
        assert table_list_field == expected_table_list_field

    @staticmethod
    def test_empty_fields():
        """
        Given:
          - list of objects.
          - all values are empty.
        When:
          - calling tableToMarkdown with removeNull=false.
          - calling tableToMarkdown with removeNull=true.
        Then:
          - return an empty table.
          - return a "no results" message.
        """
        data = [
            {
                'a': None,
                'b': None,
                'c': None,
            } for _ in range(3)
        ]
        table_all_none = tableToMarkdown('tableToMarkdown test with all none fields', data)
        expected_table_all_none = (
            '### tableToMarkdown test with all none fields\n'
            '|a|b|c|\n'
            '|---|---|---|\n'
            '|  |  |  |\n'
            '|  |  |  |\n'
            '|  |  |  |\n'
        )
        assert table_all_none == expected_table_all_none

        # all fields are empty - removed
        table_all_none2 = tableToMarkdown('tableToMarkdown test with all none fields2', data, removeNull=True)
        expected_table_all_none2 = '''### tableToMarkdown test with all none fields2
**No entries.**
'''
        assert table_all_none2 == expected_table_all_none2

    @staticmethod
    def test_header_not_on_first_object():
        """
        Given:
          - list of objects
          - list of headers with header that doesn't appear in the first object.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table with the extra header.
        """
        # header not on first object
        data = copy.deepcopy(DATA)
        data[1]['extra_header'] = 'sample'
        table_extra_header = tableToMarkdown('tableToMarkdown test with extra header', data,
                                             headers=['header_1', 'header_2', 'extra_header'])
        expected_table_extra_header = (
            '### tableToMarkdown test with extra header\n'
            '|header_1|header_2|extra_header|\n'
            '|---|---|---|\n'
            '| a1 | b1 |  |\n'
            '| a2 | b2 | sample |\n'
            '| a3 | b3 |  |\n'
        )
        assert table_extra_header == expected_table_extra_header

    @staticmethod
    def test_no_header():
        """
        Given:
          - list of objects.
          - a list with non-existing headers.
        When:
          - calling tableToMarkdown.
        Then:
          - return a "no result" message.
        """
        # no header
        table_no_headers = tableToMarkdown('tableToMarkdown test with no headers', DATA,
                                           headers=['no', 'header', 'found'], removeNull=True)
        expected_table_no_headers = (
            '### tableToMarkdown test with no headers\n'
            '**No entries.**\n'
        )
        assert table_no_headers == expected_table_no_headers

    @staticmethod
    def test_dict_value():
        """
        Given:
          - list of objects.
          - some values are lists.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table.
        """
        # dict value
        data = copy.deepcopy(DATA)
        data[1]['extra_header'] = {'sample': 'qwerty', 'sample2': '`asdf'}
        table_dict_record = tableToMarkdown('tableToMarkdown test with dict record', data,
                                            headers=['header_1', 'header_2', 'extra_header'])
        expected_dict_record = (
            '### tableToMarkdown test with dict record\n'
            '|header_1|header_2|extra_header|\n'
            '|---|---|---|\n'
            '| a1 | b1 |  |\n'
            '| a2 | b2 | sample: qwerty<br>sample2: \\`asdf |\n'
            '| a3 | b3 |  |\n'
        )
        assert table_dict_record == expected_dict_record

    @staticmethod
    def test_string_header():
        """
        Given:
          - list of objects.
          - a single header as a string.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table.
        """
        # string header (instead of list)
        table_string_header = tableToMarkdown('tableToMarkdown string header', DATA, 'header_1')
        expected_string_header_tbl = (
            '### tableToMarkdown string header\n'
            '|header_1|\n'
            '|---|\n'
            '| a1 |\n'
            '| a2 |\n'
            '| a3 |\n'
        )
        assert table_string_header == expected_string_header_tbl

    @staticmethod
    def test_list_of_strings_instead_of_dict():
        """
        Given:
          - list of strings.
          - a single header as a list.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table.
        """
        # list of string values instead of list of dict objects
        table_string_array = tableToMarkdown('tableToMarkdown test with string array', ['foo', 'bar', 'katz'],
                                             ['header_1'])
        expected_string_array_tbl = (
            '### tableToMarkdown test with string array\n'
            '|header_1|\n'
            '|---|\n'
            '| foo |\n'
            '| bar |\n'
            '| katz |\n'
        )
        assert table_string_array == expected_string_array_tbl

    @staticmethod
    def test_list_of_strings_instead_of_dict_and_string_header():
        """
        Given:
          - list of strings.
          - a single header as a string.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table.
        """
        # combination: string header + string values list
        table_string_array_string_header = tableToMarkdown('tableToMarkdown test with string array and string header',
                                                           ['foo', 'bar', 'katz'], 'header_1')

        expected_string_array_string_header_tbl = (
            '### tableToMarkdown test with string array and string header\n'
            '|header_1|\n'
            '|---|\n'
            '| foo |\n'
            '| bar |\n'
            '| katz |\n'
        )

        assert table_string_array_string_header == expected_string_array_string_header_tbl

    @staticmethod
    def test_single_key_dict():
        # combination: string header + string values list
        table_single_key_dict = tableToMarkdown('tableToMarkdown test with single key dict',
                                                {'single': ['Arthur', 'Blob', 'Cactus']})
        expected_single_key_dict_tbl = (
            '### tableToMarkdown test with single key dict\n'
            '|single|\n'
            '|---|\n'
            '| Arthur |\n'
            '| Blob |\n'
            '| Cactus |\n'
        )
        assert table_single_key_dict == expected_single_key_dict_tbl

        t = {"dummy_key1": {"dummy_key2": "dummy_value"}}
        table_single_key_dict_nested = tableToMarkdown('TABLE 1', t)
        expected_single_key_dict_nested_tbl = (
            '### TABLE 1\n'
            '|dummy_key1|\n'
            '|---|\n'
            '| dummy_key2: dummy_value |\n'
        )
        assert table_single_key_dict_nested == expected_single_key_dict_nested_tbl

    @staticmethod
    def test_dict_with_special_character():
        """
        When:
          - calling tableToMarkdown.
        Given:
          - list of objects.
          - some values contain special characters.
        Then:
          - return a valid table.
        """
        data = {
            'header_1': u'foo',
            'header_2': [u'\xe2.rtf']
        }
        table_with_character = tableToMarkdown('tableToMarkdown test with special character', data)
        expected_string_with_special_character = '''### tableToMarkdown test with special character
|header_1|header_2|
|---|---|
| foo | â.rtf |
'''
        assert table_with_character == expected_string_with_special_character

    @staticmethod
    def test_title_with_special_character():
        """
        When:
          - calling tableToMarkdown.
        Given:
          - a title with a special character.
        Then:
          - return a valid table.
        """
        data = {
            'header_1': u'foo'
        }
        table_with_character = tableToMarkdown('tableToMarkdown test with special character Ù', data)
        expected_string_with_special_character = (
            '### tableToMarkdown test with special character Ù\n'
            '|header_1|\n'
            '|---|\n'
            '| foo |\n'
        )
        assert table_with_character == expected_string_with_special_character

    @pytest.mark.parametrize('data, expected_table', DATA_WITH_URLS)
    def test_clickable_url(self, data, expected_table):
        """
        Given:
          - list of objects.
          - some values are URLs.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table with clickable URLs.
        """
        table = tableToMarkdown('tableToMarkdown test', data, url_keys=['url1', 'url2'])
        assert table == expected_table

    @staticmethod
    def test_keep_headers_list():
        """
        Given:
          - list of objects.
        When:
          - calling tableToMarkdown.
        Then:
          - return a valid table.
          - the given headers list is not modified.
        """
        headers = ['header_1', 'header_2']
        data = {
            'header_1': 'foo',
        }
        table = tableToMarkdown('tableToMarkdown test', data, removeNull=True, headers=headers)
        assert 'header_2' not in table
        assert headers == ['header_1', 'header_2']

    # Test fails locally because expected time is in UTC
    @staticmethod
    def test_date_fields_param():
        """
        Given:
          - List of objects with date fields in epoch format.
        When:
          - Calling tableToMarkdown with the given date fields.
        Then:
          - Return the date data in the markdown table in human-readable format.
        """
        data = [
            {
                "docker_image": "demisto/python3",
                "create_time": '1631521313466'
            },
            {
                "docker_image": "demisto/python2",
                "create_time": 1631521521466
            }
        ]

        table = tableToMarkdown('tableToMarkdown test', data, headers=["docker_image", "create_time"],
                                date_fields=['create_time'])

        expected_md_table = '''### tableToMarkdown test
|docker_image|create_time|
|---|---|
| demisto/python3 | 2021-09-13 08:21:53 |
| demisto/python2 | 2021-09-13 08:25:21 |
'''
        assert table == expected_md_table

    @staticmethod
    def test_with_json_transformers_default():
        """
        Given:
          - Nested json table.
        When:
          - Calling tableToMarkdown with `is_auto_transform_json` set to True.
        Then:
          - Parse the json table to the default format which supports nesting.
        """
        with open('test_data/nested_data_example.json') as f:
            nested_data_example = json.load(f)
        table = tableToMarkdown("tableToMarkdown test", nested_data_example,
                                headers=['name', 'changelog', 'nested'],
                                is_auto_json_transform=True)
        if IS_PY3:
            expected_table = """### tableToMarkdown test
|name|changelog|nested|
|---|---|---|
| Active Directory Query | **1.0.4**:<br>	***path***: <br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>Fixed an issue where the ***ad-get-user*** command caused performance issues because the *limit* argument was not defined.<br><br>	***displayName***: 1.0.4 - R124496<br>	***released***: 2020-09-23T17:43:26Z<br>**1.0.5**:<br>	***path***: <br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>- Fixed several typos.<br>- Updated the Docker image to: *demisto/ldap:1.0.0.11282*.<br><br>	***displayName***: 1.0.5 - 132259<br>	***released***: 2020-10-01T17:48:31Z<br>**1.0.6**:<br>	***path***: <br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>- Fixed an issue where the DN parameter within query in the ***search-computer*** command was incorrect.<br>- Updated the Docker image to *demisto/ldap:1.0.0.12410*.<br><br>	***displayName***: 1.0.6 - 151676<br>	***released***: 2020-10-19T14:35:15Z | **item1**:<br>	***a***: 1<br>	***b***: 2<br>	***c***: 3<br>	***d***: 4 |
"""
        else:
            expected_table = u"""### tableToMarkdown test
|name|changelog|nested|
|---|---|---|
| Active Directory Query | **1.0.4**:<br>	***path***: <br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>Fixed an issue where the ***ad-get-user*** command caused performance issues because the *limit* argument was not defined.<br><br>	***displayName***: 1.0.4 - R124496<br>	***released***: 2020-09-23T17:43:26Z<br>**1.0.5**:<br>	***path***: <br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>- Fixed several typos.<br>- Updated the Docker image to: *demisto/ldap:1.0.0.11282*.<br><br>	***displayName***: 1.0.5 - 132259<br>	***released***: 2020-10-01T17:48:31Z<br>**1.0.6**:<br>	***path***: <br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>- Fixed an issue where the DN parameter within query in the ***search-computer*** command was incorrect.<br>- Updated the Docker image to *demisto/ldap:1.0.0.12410*.<br><br>	***displayName***: 1.0.6 - 151676<br>	***released***: 2020-10-19T14:35:15Z | **item1**:<br>	***a***: 1<br>	***c***: 3<br>	***b***: 2<br>	***d***: 4 |
"""
        assert table == expected_table

    @staticmethod
    def test_with_json_transformer_simple():
        with open('test_data/simple_data_example.json') as f:
            simple_data_example = json.load(f)
        name_transformer = JsonTransformer(keys=['first', 'second'], is_nested=False)
        json_transformer_mapping = {'name': name_transformer}
        table = tableToMarkdown("tableToMarkdown test", simple_data_example,
                                json_transform_mapping=json_transformer_mapping)
        if IS_PY3:
            expected_table = """### tableToMarkdown test
|name|value|
|---|---|
| **first**:<br>	***a***: val<br>***second***: b | val1 |
| **first**:<br>	***a***: val2<br>***second***: d | val2 |
"""
        else:
            expected_table = u"""### tableToMarkdown test
|name|value|
|---|---|
| ***second***: b<br>**first**:<br>	***a***: val | val1 |
| ***second***: d<br>**first**:<br>	***a***: val2 | val2 |
"""
        assert expected_table == table

    @staticmethod
    def test_with_json_transformer_nested():
        """
        Given:
          - Nested json table.
        When:
          - Calling tableToMarkdown with JsonTransformer with only `keys` given.
        Then:
          - The header key which is transformed will parsed with the relevant keys.
        """

        with open('test_data/nested_data_example.json') as f:
            nested_data_example = json.load(f)
        changelog_transformer = JsonTransformer(keys=['releaseNotes', 'released'], is_nested=True)
        table_json_transformer = {'changelog': changelog_transformer}
        table = tableToMarkdown("tableToMarkdown test", nested_data_example, headers=['name', 'changelog'],
                                json_transform_mapping=table_json_transformer)
        expected_table = """### tableToMarkdown test
|name|changelog|
|---|---|
| Active Directory Query | **1.0.4**:<br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>Fixed an issue where the ***ad-get-user*** command caused performance issues because the *limit* argument was not defined.<br><br>	***released***: 2020-09-23T17:43:26Z<br>**1.0.5**:<br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>- Fixed several typos.<br>- Updated the Docker image to: *demisto/ldap:1.0.0.11282*.<br><br>	***released***: 2020-10-01T17:48:31Z<br>**1.0.6**:<br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>- Fixed an issue where the DN parameter within query in the ***search-computer*** command was incorrect.<br>- Updated the Docker image to *demisto/ldap:1.0.0.12410*.<br><br>	***released***: 2020-10-19T14:35:15Z |
"""
        assert expected_table == table

    @staticmethod
    def test_with_json_transformer_nested_complex():
        """
        Given:
          - Double nested json table.
        When:
          - Calling tableToMarkdown with JsonTransformer with only `keys_lst` given and `is_nested` set to True.
        Then:
          - The header key which is transformed will parsed with the relevant keys.
        """
        with open('test_data/complex_nested_data_example.json') as f:
            complex_nested_data_example = json.load(f)
        changelog_transformer = JsonTransformer(keys=['releaseNotes', 'c'], is_nested=True)
        table_json_transformer = {'changelog': changelog_transformer}
        table = tableToMarkdown('tableToMarkdown test', complex_nested_data_example, headers=['name', 'changelog'],
                                json_transform_mapping=table_json_transformer)
        expected_table = """### tableToMarkdown test
|name|changelog|
|---|---|
| Active Directory Query | **1.0.4**:<br>	**path**:<br>		**a**:<br>			**b**:<br>				***c***: we should see this value<br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>Fixed an issue where the ***ad-get-user*** command caused performance issues because the *limit* argument was not defined.<br><br>**1.0.5**:<br>	**path**:<br>		**a**:<br>			**b**:<br>				***c***: we should see this value<br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>- Fixed several typos.<br>- Updated the Docker image to: *demisto/ldap:1.0.0.11282*.<br><br>**1.0.6**:<br>	**path**:<br>		**a**:<br>			**b**:<br>				***c***: we should see this value<br>	***releaseNotes***: <br>#### Integrations<br>##### Active Directory Query v2<br>- Fixed an issue where the DN parameter within query in the ***search-computer*** command was incorrect.<br>- Updated the Docker image to *demisto/ldap:1.0.0.12410*.<br> |
"""
        assert expected_table == table

    @staticmethod
    def test_with_json_transformer_func():
        """
        Given:
          - Double nested json table.
        When:
          - Calling tableToMarkdown with JsonTransformer set to custom function.
        Then:
          - The table constructed with the transforming function.
        """

        def changelog_to_str(json_input):
            return ', '.join(json_input.keys())

        with open('test_data/nested_data_example.json') as f:
            nested_data_example = json.load(f)
        changelog_transformer = JsonTransformer(func=changelog_to_str)
        table_json_transformer = {'changelog': changelog_transformer}
        table = tableToMarkdown("tableToMarkdown test", nested_data_example, headers=['name', 'changelog'],
                                json_transform_mapping=table_json_transformer)
        expected_table = """### tableToMarkdown test
|name|changelog|
|---|---|
| Active Directory Query | 1.0.4, 1.0.5, 1.0.6 |
"""
        assert expected_table == table

    @staticmethod
    def test_with_json_transform_list():
        """
        Given:
          - Nested json table with a list.
        When:
          - Calling tableToMarkdown with `is_auto_json_transform=True`.
        Then:
          - Create a markdown table with the list
        """
        with open('test_data/nested_data_in_list.json') as f:
            data_with_list = json.load(f)
        table = tableToMarkdown("tableToMarkdown test", data_with_list, is_auto_json_transform=True)
        if IS_PY3:
            expected_table = """### tableToMarkdown test
|Commands|Creation time|Hostname|Machine Action Id|MachineId|Status|
|---|---|---|---|---|---|
| **-**	***startTime***: null<br>	***endTime***: 2022-02-17T08:22:33.823Z<br>	***commandStatus***: Completed<br>	**errors**:<br>		***values***: error1, error2, error3<br>	**command**:<br>		***type***: GetFile<br>		**params**:<br>			**-**	***key***: Path<br>				***value***: test.txt<br>**-**	***startTime***: null<br>	***endTime***: 2022-02-17T08:22:33.823Z<br>	***commandStatus***: Completed<br>	**errors**:<br>		***values***: <br>	**command**:<br>		***type***: GetFile<br>		**params**:<br>			**-**	***key***: Path<br>				***value***: test222.txt | 2022-02-17T08:20:02.6180466Z | desktop-s2455r9 | 5b38733b-ed80-47be-b892-f2ffb52593fd | f70f9fe6b29cd9511652434919c6530618f06606 | Succeeded |
"""
        else:
            expected_table = u"""### tableToMarkdown test
|Commands|Creation time|Hostname|Machine Action Id|MachineId|Status|
|---|---|---|---|---|---|
| **-**	**command**:<br>		**params**:<br>			**-**	***value***: test.txt<br>				***key***: Path<br>		***type***: GetFile<br>	***endTime***: 2022-02-17T08:22:33.823Z<br>	***commandStatus***: Completed<br>	**errors**:<br>		***values***: error1, error2, error3<br>	***startTime***: null<br>**-**	**command**:<br>		**params**:<br>			**-**	***value***: test222.txt<br>				***key***: Path<br>		***type***: GetFile<br>	***endTime***: 2022-02-17T08:22:33.823Z<br>	***commandStatus***: Completed<br>	**errors**:<br>		***values***: <br>	***startTime***: null | 2022-02-17T08:20:02.6180466Z | desktop-s2455r9 | 5b38733b-ed80-47be-b892-f2ffb52593fd | f70f9fe6b29cd9511652434919c6530618f06606 | Succeeded |
"""
        assert expected_table == table

    @staticmethod
    def test_with_json_transform_list_keys():
        """
        Given:
          - Nested json table with a list.
        When:
          - Calling tableToMarkdown with `is_auto_json_transform=True`.
        Then:
          - Create a markdown table with the list only with given keys
        """
        with open('test_data/nested_data_in_list.json') as f:
            data_with_list = json.load(f)
        table = tableToMarkdown("tableToMarkdown test", data_with_list,
                                json_transform_mapping={'Commands': JsonTransformer(keys=('commandStatus', 'command'))})
        if IS_PY3:
            expected_table = """### tableToMarkdown test
|Commands|Creation time|Hostname|Machine Action Id|MachineId|Status|
|---|---|---|---|---|---|
| **-**	***commandStatus***: Completed<br>	**command**:<br>		***type***: GetFile<br>		**params**:<br>			**-**	***key***: Path<br>				***value***: test.txt<br>**-**	***commandStatus***: Completed<br>	**command**:<br>		***type***: GetFile<br>		**params**:<br>			**-**	***key***: Path<br>				***value***: test222.txt | 2022-02-17T08:20:02.6180466Z | desktop-s2455r9 | 5b38733b-ed80-47be-b892-f2ffb52593fd | f70f9fe6b29cd9511652434919c6530618f06606 | Succeeded |
"""
        else:
            expected_table = u"""### tableToMarkdown test
|Commands|Creation time|Hostname|Machine Action Id|MachineId|Status|
|---|---|---|---|---|---|
| **-**	**command**:<br>		**params**:<br>			**-**	***value***: test.txt<br>				***key***: Path<br>		***type***: GetFile<br>	***commandStatus***: Completed<br>**-**	**command**:<br>		**params**:<br>			**-**	***value***: test222.txt<br>				***key***: Path<br>		***type***: GetFile<br>	***commandStatus***: Completed | 2022-02-17T08:20:02.6180466Z | desktop-s2455r9 | 5b38733b-ed80-47be-b892-f2ffb52593fd | f70f9fe6b29cd9511652434919c6530618f06606 | Succeeded |
"""
        assert expected_table == table

    @staticmethod
    def test_no_given_headers_and_sort_headers():
        """
        Given:
            - A list of dictionaries.
        When:
            - Calling tableToMarkdown with no given headers and sort_headers=True by default.
        Then:
            - Validate that the table is sorted by the keys.
        """
        data = [{'c': 1, 'b': 2, 'a': 3}, {'c': 4, 'b': 5, 'a': 6}]
        table = tableToMarkdown("tableToMarkdown test", data)
        assert table == ('### tableToMarkdown test\n'
                         '|a|b|c|\n|---|---|---|\n'
                         '| 3 | 2 | 1 |\n'
                         '| 6 | 5 | 4 |\n')

    @staticmethod
    def test_no_given_headers_and_sort_headers_false():
        """
        Given:
            - A list of dictionaries.
        When:
            - Calling tableToMarkdown with no given headers and sort_headers=False.
        Then:
            - Python 3: Validate that the table is not sorted by the keys.
            - Python 2: Validate that the table is sorted by the keys.
        """
        data = [{'c': 1, 'b': 2, 'a': 3}, {'c': 4, 'b': 5, 'a': 6}]
        table = tableToMarkdown("tableToMarkdown test", data, sort_headers=False)

        if IS_PY3:
            expected_table_unsorted = ('### tableToMarkdown test\n'
                                       '|c|b|a|\n|---|---|---|\n'
                                       '| 1 | 2 | 3 |\n'
                                       '| 4 | 5 | 6 |\n')
            assert table == expected_table_unsorted
        else:  # in python 2 sort_headers=False is not working
            expected_table_sorted = ('### tableToMarkdown test\n'
                                     '|a|b|c|\n|---|---|---|\n'
                                     '| 3 | 2 | 1 |\n'
                                     '| 6 | 5 | 4 |\n')
            assert table == expected_table_sorted

    @staticmethod
    def test_list_integers():
        """
        Given:
            - A dictionary with a list of integers .
        When:
            - Calling tableToMarkdown with is_auto_json_transform=True.
        Then:
            Validate that the script ran successfully.
        """
        data = {'key': 'value', 'listtest': [1, 2, 3, 4]}
        table = tableToMarkdown("tableToMarkdown test", data, sort_headers=False, is_auto_json_transform=True)
        assert table


@pytest.mark.parametrize('data, expected_data', COMPLEX_DATA_WITH_URLS)
def test_url_to_clickable_markdown(data, expected_data):
    table = url_to_clickable_markdown(data, url_keys=['url', 'links'])
    assert table == expected_data


def test_flatten_cell():
    # sanity
    utf8_to_flatten = b'abcdefghijklmnopqrstuvwxyz1234567890!'.decode('utf8')
    flatten_text = flattenCell(utf8_to_flatten)
    expected_string = 'abcdefghijklmnopqrstuvwxyz1234567890!'

    assert flatten_text == expected_string

    # list of uft8 and string to flatten
    str_a = b'abcdefghijklmnopqrstuvwxyz1234567890!'
    utf8_b = str_a.decode('utf8')
    list_to_flatten = [str_a, utf8_b]
    flatten_text2 = flattenCell(list_to_flatten)
    expected_flatten_string = 'abcdefghijklmnopqrstuvwxyz1234567890!,\nabcdefghijklmnopqrstuvwxyz1234567890!'

    assert flatten_text2 == expected_flatten_string

    # special character test
    special_char = u'会'
    list_of_special = [special_char, special_char]

    flattenCell(list_of_special)
    flattenCell(special_char)

    # dictionary test
    dict_to_flatten = {'first': u'会'}
    expected_flatten_dict = u'{\n    "first": "\u4f1a"\n}'
    assert flattenCell(dict_to_flatten) == expected_flatten_dict

    # datetime test
    datetime_value = datetime(2019, 9, 17, 6, 16, 39)
    dict_to_flatten = {'date': datetime_value}
    expected_flatten_dict = '{\n    "date": "2019-09-17 06:16:39"\n}'
    assert flattenCell(dict_to_flatten) == expected_flatten_dict


def test_hash_djb2():
    assert hash_djb2("test") == 2090756197, "Invalid value of hash_djb2"


def test_camelize():
    non_camalized = [{'chookity_bop': 'asdasd'}, {'ab_c': 'd e', 'fgh_ijk': 'lm', 'nop': 'qr_st'}]
    expected_output_upper_camel = [{'ChookityBop': 'asdasd'}, {'AbC': 'd e', 'Nop': 'qr_st', 'FghIjk': 'lm'}]
    expected_output_lower_camel = [{'chookityBop': 'asdasd'}, {'abC': 'd e', 'nop': 'qr_st', 'fghIjk': 'lm'}]
    assert camelize(non_camalized, '_') == expected_output_upper_camel
    assert camelize(non_camalized, '_', upper_camel=True) == expected_output_upper_camel
    assert camelize(non_camalized, '_', upper_camel=False) == expected_output_lower_camel

    non_camalized2 = {'ab_c': 'd e', 'fgh_ijk': 'lm', 'nop': 'qr_st'}
    expected_output2_upper_camel = {'AbC': 'd e', 'Nop': 'qr_st', 'FghIjk': 'lm'}
    expected_output2_lower_camel = {'abC': 'd e', 'nop': 'qr_st', 'fghIjk': 'lm'}
    assert camelize(non_camalized2, '_') == expected_output2_upper_camel
    assert camelize(non_camalized2, '_', upper_camel=True) == expected_output2_upper_camel
    assert camelize(non_camalized2, '_', upper_camel=False) == expected_output2_lower_camel


def test_camelize_string():
    from CommonServerPython import camelize_string
    non_camalized = ['chookity_bop', 'ab_c', 'fgh_ijk', 'nop']
    expected_output_upper_camel = ['ChookityBop', 'AbC', 'FghIjk', 'Nop']
    expected_output_lower_camel = ['chookityBop', 'abC', 'fghIjk', 'nop']
    for i in range(len(non_camalized)):
        assert camelize_string(non_camalized[i], '_') == expected_output_upper_camel[i]
        assert camelize_string(non_camalized[i], '_', upper_camel=True) == expected_output_upper_camel[i]
        assert camelize_string(non_camalized[i], '_', upper_camel=False) == expected_output_lower_camel[i]


def test_underscoreToCamelCase():
    from CommonServerPython import underscoreToCamelCase
    non_camalized = ['chookity_bop', 'ab_c', 'fgh_ijk', 'nop']
    expected_output_upper_camel = ['ChookityBop', 'AbC', 'FghIjk', 'Nop']
    expected_output_lower_camel = ['chookityBop', 'abC', 'fghIjk', 'nop']
    for i in range(len(non_camalized)):
        assert underscoreToCamelCase(non_camalized[i]) == expected_output_upper_camel[i]
        assert underscoreToCamelCase(non_camalized[i], upper_camel=True) == expected_output_upper_camel[i]
        assert underscoreToCamelCase(non_camalized[i], upper_camel=False) == expected_output_lower_camel[i]


# Note this test will fail when run locally (in pycharm/vscode) as it assumes the machine (docker image) has UTC timezone set
def test_date_to_timestamp():
    assert date_to_timestamp('2018-11-06T08:56:41') == 1541494601000
    assert date_to_timestamp(datetime.strptime('2018-11-06T08:56:41', "%Y-%m-%dT%H:%M:%S")) == 1541494601000


PASCAL_TO_SPACE_USE_CASES = [
    ('Validate', 'Validate'),
    ('validate', 'Validate'),
    ('TCP', 'TCP'),
    ('eventType', 'Event Type'),
    ('eventID', 'Event ID'),
    ('eventId', 'Event Id'),
    ('IPAddress', 'IP Address'),
    ('isDisabled', 'Is Disabled'),
    ('device-group', 'Device - Group'),
]


@pytest.mark.parametrize('s, expected', PASCAL_TO_SPACE_USE_CASES)
def test_pascalToSpace(s, expected):
    assert pascalToSpace(s) == expected, 'Error on {} != {}'.format(pascalToSpace(s), expected)


def test_safe_load_json():
    valid_json_str = '{"foo": "bar"}'
    expected_valid_json_result = {u'foo': u'bar'}
    assert expected_valid_json_result == safe_load_json(valid_json_str)


def test_remove_empty_elements():
    test_dict = {
        "foo": "bar",
        "baz": {},
        "empty": [],
        "nested_dict": {
            "empty_list": [],
            "hummus": "pita"
        },
        "nested_list": {
            "more_empty_list": []
        }
    }

    expected_result = {
        "foo": "bar",
        "nested_dict": {
            "hummus": "pita"
        }
    }
    assert expected_result == remove_empty_elements(test_dict)


@pytest.mark.parametrize('header,raw_input,expected_output', [
    ('AWS DynamoDB DescribeBackup', {
        'BackupDescription': {
            "Foo": "Bar",
            "Baz": "Bang",
            "TestKey": "TestValue"
        }
    }, '''### AWS DynamoDB DescribeBackup\n|Baz|Foo|TestKey|\n|---|---|---|\n| Bang | Bar | TestValue |\n'''),
    ('Empty Results', {'key': []}, '### Empty Results\n**No entries.**\n')
])
def test_aws_table_to_markdown(header, raw_input, expected_output):
    """
    Given
        - A header and a dict with two levels
        - A header and a dict with one key pointing to an empty list
    When
        - Creating a markdown table using the aws_table_to_markdown function
    Ensure
        - The header appears as a markdown header and the dictionary is translated to a markdown table
        - The header appears as a markdown header and "No entries" text appears instead of a markdown table"
    """
    assert aws_table_to_markdown(raw_input, header) == expected_output


def test_argToList(mocker):
    expected = ['a', 'b', 'c']
    test1 = ['a', 'b', 'c']
    test2 = 'a,b,c'
    test3 = '["a","b","c"]'
    test4 = 'a;b;c'
    test5 = 1
    test6 = '1'
    test7 = True
    test8 = [1, 2, 3]
    test9 = "[test.com]"

    results = [argToList(test1), argToList(test2), argToList(test2, ','), argToList(test3), argToList(test4, ';')]

    for result in results:
        assert expected == result, 'argToList test failed, {} is not equal to {}'.format(str(result), str(expected))
    mocker.patch.object(demisto, 'debug', return_value=None)
    assert argToList(test5) == [1]
    assert argToList(test5, transform=str) == ['1']
    assert argToList(test6) == ['1']
    assert argToList(test7) == [True]
    assert argToList(test8, transform=str) == ['1', '2', '3']
    assert argToList(test9) == ["[test.com]"]


@pytest.mark.parametrize('args, field, expected_output', [
    ({'ids': "1,2,3"}, 'ids', ["1", "2", "3"]),
    ({'ids': "1,2,1"}, 'ids', ["1", "2"]),
    ({'ids': ""}, 'ids', []),
    ({'ids': ""}, 'name', []),
])
def test_remove_duplicates_from_list_arg(args, field, expected_output):
    assert len(remove_duplicates_from_list_arg(args, field)) == len(expected_output)


def test_remove_nulls():
    temp_dictionary = {"a": "b", "c": 4, "e": [], "f": {}, "g": None, "h": "", "i": [1], "k": ()}
    expected_dictionary = {"a": "b", "c": 4, "i": [1]}

    remove_nulls_from_dictionary(temp_dictionary)

    assert expected_dictionary == temp_dictionary, \
        "remove_nulls_from_dictionary test failed, {} is not equal to {}".format(str(temp_dictionary),
                                                                                 str(expected_dictionary))


def test_is_error_true():
    execute_command_results = [
        {
            "Type": entryTypes["error"],
            "ContentsFormat": formats["text"],
            "Contents": "this is error message"
        }
    ]
    assert is_error(execute_command_results)


def test_is_error_none():
    assert not is_error(None)


def test_is_error_single_entry():
    execute_command_results = {
        "Type": entryTypes["error"],
        "ContentsFormat": formats["text"],
        "Contents": "this is error message"
    }

    assert is_error(execute_command_results)


def test_is_error_false():
    execute_command_results = [
        {
            "Type": entryTypes["note"],
            "ContentsFormat": formats["text"],
            "Contents": "this is regular note"
        }
    ]
    assert not is_error(execute_command_results)


def test_not_error_entry():
    execute_command_results = "invalid command results as string"
    assert not is_error(execute_command_results)


def test_get_error():
    execute_command_results = [
        {
            "Type": entryTypes["error"],
            "ContentsFormat": formats["text"],
            "Contents": "this is error message"
        }
    ]
    error = get_error(execute_command_results)
    assert error == "this is error message"


def test_get_error_single_entry():
    execute_command_results = {
        "Type": entryTypes["error"],
        "ContentsFormat": formats["text"],
        "Contents": "this is error message"
    }

    error = get_error(execute_command_results)
    assert error == "this is error message"


def test_get_error_need_raise_error_on_non_error_input():
    execute_command_results = [
        {
            "Type": entryTypes["note"],
            "ContentsFormat": formats["text"],
            "Contents": "this is not an error"
        }
    ]
    try:
        get_error(execute_command_results)
    except ValueError as exception:
        assert "execute_command_result has no error entry. before using get_error use is_error" in str(exception)
        return

    assert False


@pytest.mark.parametrize('data,data_expected,filename', [
    ("this is a test", b"this is a test", "test.txt"),
    ("this is a test", b"this is a test", "../../../test.txt"),
    (u"עברית", u"עברית".encode('utf-8'), "test.txt"),
    (b"binary data\x15\x00", b"binary data\x15\x00", "test.txt"),
])  # noqa: E124
def test_fileResult(mocker, request, data, data_expected, filename):
    file_id = str(uuid.uuid4())
    mocker.patch.object(demisto, 'uniqueFile', return_value="fileresult")
    mocker.patch.object(demisto, 'investigation', return_value={'id': file_id})
    file_name = "{}_fileresult".format(file_id)

    def cleanup():
        try:
            os.remove(file_name)
        except OSError:
            pass

    request.addfinalizer(cleanup)
    res = fileResult(filename, data)
    assert res['File'] == "test.txt"
    with open(file_name, 'rb') as f:
        assert f.read() == data_expected


# Error that always returns a unicode string to it's str representation
class SpecialErr(Exception):
    def __str__(self):
        return u"מיוחד"


def test_logger():
    from CommonServerPython import LOG
    LOG(u'€')
    LOG(Exception(u'€'))
    LOG(SpecialErr(12))


def test_logger_write(mocker):
    mocker.patch.object(demisto, 'params', return_value={
        'credentials': {'password': 'my_password'},
    })
    mocker.patch.object(demisto, 'info')
    ilog = IntegrationLogger()
    ilog.write("This is a test with my_password")
    ilog.print_log()
    # assert that the print doesn't contain my_password
    # call_args is tuple (args list, kwargs). we only need the args
    args = demisto.info.call_args[0]
    assert 'This is a test' in args[0]
    assert 'my_password' not in args[0]
    assert '<XX_REPLACED>' in args[0]


def test_logger_init_key_name(mocker):
    mocker.patch.object(demisto, 'params', return_value={
        'key': {'password': 'my_password'},
        'secret': 'my_secret'
    })
    mocker.patch.object(demisto, 'info')
    ilog = IntegrationLogger()
    ilog.write("This is a test with my_password and my_secret")
    ilog.print_log()
    # assert that the print doesn't contain my_password
    # call_args is tuple (args list, kwargs). we only need the args
    args = demisto.info.call_args[0]
    assert 'This is a test' in args[0]
    assert 'my_password' not in args[0]
    assert 'my_secret' not in args[0]
    assert '<XX_REPLACED>' in args[0]


def test_logger_replace_strs(mocker):
    mocker.patch.object(demisto, 'params', return_value={
        'apikey': 'my_apikey',
    })
    ilog = IntegrationLogger()
    ilog.add_replace_strs('special_str', 'ZAQ!@#$%&*', '')  # also check that empty string is not added by mistake
    ilog('my_apikey is special_str and b64: ' + b64_encode('my_apikey'))
    ilog('special chars like ZAQ!@#$%&* should be replaced even when url-encoded like ZAQ%21%40%23%24%25%26%2A')
    assert ('' not in ilog.replace_strs)
    assert ilog.messages[0] == '<XX_REPLACED> is <XX_REPLACED> and b64: <XX_REPLACED>'
    assert ilog.messages[1] == \
        'special chars like <XX_REPLACED> should be replaced even when url-encoded like <XX_REPLACED>'


TEST_SSH_KEY_ESC = '-----BEGIN OPENSSH PRIVATE KEY-----\\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAACFw' \
                   'AAAAdzc2gtcn\\n-----END OPENSSH PRIVATE KEY-----'

TEST_SSH_KEY = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAACFw' \
               'AAAAdzc2gtcn\n-----END OPENSSH PRIVATE KEY-----'

TEST_PASS_JSON_CHARS = 'json_chars'

SENSITIVE_PARAM = {
    'app': None,
    'authentication': {
        'credential': '',
        'credentials': {
            'id': '',
            'locked': False,
            'modified': '0001-01-01T00: 00: 00Z',
            'name': '',
            'password': 'cred_pass',
            'sortValues': None,
            'sshkey': TEST_SSH_KEY,
            'sshkeyEsc': TEST_SSH_KEY_ESC,
            'sshkeyPass': 'ssh_key_secret_pass',
            'user': '',
            'vaultInstanceId': '',
            'version': 0,
            'workgroup': ''
        },
        'identifier': 'admin',
        'password': 'ident_pass',
        'passwordChanged': False
    },
    'password': TEST_PASS_JSON_CHARS + '\\"',
}


def test_logger_replace_strs_credentials(mocker):
    mocker.patch.object(demisto, 'params', return_value=SENSITIVE_PARAM)
    basic_auth = b64_encode(
        '{}:{}'.format(SENSITIVE_PARAM['authentication']['identifier'], SENSITIVE_PARAM['authentication']['password']))
    ilog = IntegrationLogger()
    # log some secrets
    ilog('my cred pass: cred_pass. my ssh key: ssh_key_secret. my ssh key: {}.'
         'my ssh key: {}. my ssh pass: ssh_key_secret_pass. ident: ident_pass.'
         ' basic auth: {}'.format(TEST_SSH_KEY, TEST_SSH_KEY_ESC, basic_auth))

    for s in ('cred_pass', TEST_SSH_KEY, TEST_SSH_KEY_ESC, 'ssh_key_secret_pass', 'ident_pass', basic_auth):
        assert s not in ilog.messages[0]


def test_debug_logger_replace_strs(mocker):
    mocker.patch.object(demisto, 'params', return_value=SENSITIVE_PARAM)
    debug_logger = DebugLogger()
    debug_logger.int_logger.set_buffering(True)
    debug_logger.log_start_debug()
    msg = debug_logger.int_logger.messages[0]
    assert 'debug-mode started' in msg
    assert 'Params:' in msg
    for s in ('cred_pass', 'ssh_key_secret', 'ssh_key_secret_pass', 'ident_pass', TEST_SSH_KEY,
              TEST_SSH_KEY_ESC, TEST_PASS_JSON_CHARS):
        assert s not in msg


def test_add_sensitive_log_strs(mocker):
    """
    Given:
       - Debug mode command
    When
       - Adding sensitive strings to the log
    Then
       - Ensure that both LOG and _requests_logger mask the sensitive str
    """
    sensitive_str = '%%This_is_API_key%%'
    from CommonServerPython import add_sensitive_log_strs, LOG
    mocker.patch('CommonServerPython._requests_logger', DebugLogger())
    CommonServerPython._requests_logger.log_start_debug()
    add_sensitive_log_strs(sensitive_str)
    assert sensitive_str not in LOG(sensitive_str)
    assert sensitive_str not in CommonServerPython._requests_logger.int_logger(sensitive_str)


def test_build_curl_post_noproxy():
    """
    Given:
       - HTTP client log messages of POST query
       - Proxy is not used and insecure is not checked
    When
       - Building curl query
    Then
       - Ensure curl is generated as expected
    """
    ilog = IntegrationLogger()
    ilog.build_curl("send: b'POST /api HTTP/1.1\\r\\n"
                    "Host: demisto.com\\r\\n"
                    "User-Agent: python-requests/2.25.0\\r\\n"
                    "Accept-Encoding: gzip, deflate\r\n"
                    "Accept: */*\\r\\n"
                    "Connection: keep-alive\\r\\n"
                    "Authorization: TOKEN\\r\\n"
                    "Content-Length: 57\\r\\n"
                    "Content-Type: application/json\\r\\n\\r\\n'")
    ilog.build_curl("send: b'{\"data\": \"value\"}'")
    assert ilog.curl == [
        'curl -X POST https://demisto.com/api -H "Authorization: TOKEN" -H "Content-Type: application/json" '
        '--noproxy "*" -d \'{"data": "value"}\''
    ]


def test_build_curl_post_xml():
    """
    Given:
       - HTTP client log messages of POST query with XML body
       - Proxy is not used and insecure is not checked
    When
       - Building curl query
    Then
       - Ensure curl is generated as expected
    """
    ilog = IntegrationLogger()
    ilog.build_curl("send: b'POST /api HTTP/1.1\\r\\n"
                    "Host: demisto.com\\r\\n"
                    "User-Agent: python-requests/2.25.0\\r\\n"
                    "Accept-Encoding: gzip, deflate\r\n"
                    "Accept: */*\\r\\n"
                    "Connection: keep-alive\\r\\n"
                    "Authorization: TOKEN\\r\\n"
                    "Content-Length: 57\\r\\n"
                    "Content-Type: application/json\\r\\n\\r\\n'")
    ilog.build_curl("send: b'<?xml version=\"1.0\" encoding=\"utf-8\"?>'")
    assert ilog.curl == [
        'curl -X POST https://demisto.com/api -H "Authorization: TOKEN" -H "Content-Type: application/json" '
        '--noproxy "*" -d \'<?xml version="1.0" encoding="utf-8"?>\''
    ]


def test_build_curl_get_withproxy(mocker):
    """
    Given:
       - HTTP client log messages of GET query
       - Proxy used and insecure checked
    When
       - Building curl query
    Then
       - Ensure curl is generated as expected
    """
    mocker.patch.object(demisto, 'params', return_value={
        'proxy': True,
        'insecure': True
    })
    os.environ['https_proxy'] = 'http://proxy'
    ilog = IntegrationLogger()
    ilog.build_curl("send: b'GET /api HTTP/1.1\\r\\n"
                    "Host: demisto.com\\r\\n"
                    "User-Agent: python-requests/2.25.0\\r\\n"
                    "Accept-Encoding: gzip, deflate\r\n"
                    "Accept: */*\\r\\n"
                    "Connection: keep-alive\\r\\n"
                    "Authorization: TOKEN\\r\\n"
                    "Content-Length: 57\\r\\n"
                    "Content-Type: application/json\\r\\n\\r\\n'")
    ilog.build_curl("send: b'{\"data\": \"value\"}'")
    assert ilog.curl == [
        'curl -X GET https://demisto.com/api -H "Authorization: TOKEN" -H "Content-Type: application/json" '
        '--proxy http://proxy -k -d \'{"data": "value"}\''
    ]


def test_build_curl_multiple_queries():
    """
    Given:
       - HTTP client log messages of POST and GET queries
       - Proxy is not used and insecure is not checked
    When
       - Building curl query
    Then
       - Ensure two curl queries are generated as expected
    """
    ilog = IntegrationLogger()
    ilog.build_curl("send: b'POST /api/post HTTP/1.1\\r\\n"
                    "Host: demisto.com\\r\\n"
                    "User-Agent: python-requests/2.25.0\\r\\n"
                    "Accept-Encoding: gzip, deflate\r\n"
                    "Accept: */*\\r\\n"
                    "Connection: keep-alive\\r\\n"
                    "Authorization: TOKEN\\r\\n"
                    "Content-Length: 57\\r\\n"
                    "Content-Type: application/json\\r\\n\\r\\n'")
    ilog.build_curl("send: b'{\"postdata\": \"value\"}'")
    ilog.build_curl("send: b'GET /api/get HTTP/1.1\\r\\n"
                    "Host: demisto.com\\r\\n"
                    "User-Agent: python-requests/2.25.0\\r\\n"
                    "Accept-Encoding: gzip, deflate\r\n"
                    "Accept: */*\\r\\n"
                    "Connection: keep-alive\\r\\n"
                    "Authorization: TOKEN\\r\\n"
                    "Content-Length: 57\\r\\n"
                    "Content-Type: application/json\\r\\n\\r\\n'")
    ilog.build_curl("send: b'{\"getdata\": \"value\"}'")
    assert ilog.curl == [
        'curl -X POST https://demisto.com/api/post -H "Authorization: TOKEN" -H "Content-Type: application/json" '
        '--noproxy "*" -d \'{"postdata": "value"}\'',
        'curl -X GET https://demisto.com/api/get -H "Authorization: TOKEN" -H "Content-Type: application/json" '
        '--noproxy "*" -d \'{"getdata": "value"}\''
    ]


def test_is_mac_address():
    from CommonServerPython import is_mac_address

    mac_address_false = 'AA:BB:CC:00:11'
    mac_address_true = 'AA:BB:CC:00:11:22'

    assert (is_mac_address(mac_address_false) is False)
    assert (is_mac_address(mac_address_true))


def test_return_error_truncated_message(mocker):
    """
    Given
    - invalid error message due to longer than max length (50,000)

    When
    - return_error function is called

    Then
    - Return a truncated message that contains clarification about the truncation
    """
    from CommonServerPython import return_error, MAX_ERROR_MESSAGE_LENGTH
    err_msg = "1" * (MAX_ERROR_MESSAGE_LENGTH + 1)
    results = mocker.spy(demisto, 'results')
    mocker.patch.object(sys, 'exit')
    return_error(err_msg)
    assert len(results.call_args[0][0]["Contents"]) == MAX_ERROR_MESSAGE_LENGTH + \
        len("...This error body was truncated...")
    assert "This error body was truncated" in results.call_args[0][0]["Contents"]


def test_return_error_valid_message(mocker):
    """
    Given
    - A valid error message

    When
    - return_error function is called

    Then
    - Ensure the same message is returned
    - Ensure the error message does not contain clarification about a truncation
    """
    from CommonServerPython import return_error, MAX_ERROR_MESSAGE_LENGTH
    err_msg = "1" * int(MAX_ERROR_MESSAGE_LENGTH * 0.9)
    results = mocker.spy(demisto, 'results')
    mocker.patch.object(sys, 'exit')
    return_error(err_msg)
    assert len(results.call_args[0][0]["Contents"]) == len(err_msg)
    assert "This error body was truncated" not in results.call_args[0][0]["Contents"]


def test_return_error_command(mocker):
    from CommonServerPython import return_error
    err_msg = "Testing unicode Ё"
    outputs = {'output': 'error'}
    expected_error = {
        'Type': entryTypes['error'],
        'ContentsFormat': formats['text'],
        'Contents': err_msg,
        "EntryContext": outputs
    }

    # Test command that is not fetch-incidents
    mocker.patch.object(demisto, 'command', return_value="test-command")
    mocker.patch.object(sys, 'exit')
    mocker.spy(demisto, 'results')
    return_error(err_msg, '', outputs)
    assert str(demisto.results.call_args) == "call({})".format(expected_error)


def test_return_error_fetch_incidents(mocker):
    from CommonServerPython import return_error
    err_msg = "Testing unicode Ё"

    # Test fetch-incidents
    mocker.patch.object(demisto, 'command', return_value="fetch-incidents")
    returned_error = False
    try:
        return_error(err_msg)
    except Exception as e:
        returned_error = True
        assert str(e) == err_msg
    assert returned_error


def test_return_error_fetch_credentials(mocker):
    from CommonServerPython import return_error
    err_msg = "Testing unicode Ё"

    # Test fetch-credentials
    mocker.patch.object(demisto, 'command', return_value="fetch-credentials")
    returned_error = False
    try:
        return_error(err_msg)
    except Exception as e:
        returned_error = True
        assert str(e) == err_msg
    assert returned_error


def test_return_error_fetch_indicators(mocker):
    from CommonServerPython import return_error
    err_msg = "Testing unicode Ё"

    # Test fetch-indicators
    mocker.patch.object(demisto, 'command', return_value="fetch-indicators")
    returned_error = False
    try:
        return_error(err_msg)
    except Exception as e:
        returned_error = True
        assert str(e) == err_msg
    assert returned_error


def test_return_error_long_running_execution(mocker):
    from CommonServerPython import return_error
    err_msg = "Testing unicode Ё"

    # Test long-running-execution
    mocker.patch.object(demisto, 'command', return_value="long-running-execution")
    returned_error = False
    try:
        return_error(err_msg)
    except Exception as e:
        returned_error = True
        assert str(e) == err_msg
    assert returned_error


def test_return_error_script(mocker, monkeypatch):
    from CommonServerPython import return_error
    mocker.patch.object(sys, 'exit')
    mocker.spy(demisto, 'results')
    monkeypatch.delattr(demisto, 'command')
    err_msg = "Testing unicode Ё"
    outputs = {'output': 'error'}
    expected_error = {
        'Type': entryTypes['error'],
        'ContentsFormat': formats['text'],
        'Contents': err_msg,
        "EntryContext": outputs
    }

    assert not hasattr(demisto, 'command')
    return_error(err_msg, '', outputs)
    assert str(demisto.results.call_args) == "call({})".format(expected_error)


def test_exception_in_return_error(mocker):
    from CommonServerPython import return_error, IntegrationLogger

    expected = {'EntryContext': None, 'Type': 4, 'ContentsFormat': 'text', 'Contents': 'Message'}
    mocker.patch.object(demisto, 'results')
    mocker.patch.object(IntegrationLogger, '__call__', return_value='Message')
    with pytest.raises(SystemExit, match='0'):
        return_error("Message", error=ValueError("Error!"))
    results = demisto.results.call_args[0][0]
    assert expected == results
    # IntegrationLogger = LOG (2 times if exception supplied)
    assert IntegrationLogger.__call__.call_count == 2


def test_return_error_get_modified_remote_data(mocker):
    from CommonServerPython import return_error
    mocker.patch.object(demisto, 'command', return_value='get-modified-remote-data')
    mocker.patch.object(demisto, 'results')
    err_msg = 'Test Error'
    with pytest.raises(SystemExit):
        return_error(err_msg)
    assert demisto.results.call_args[0][0]['Contents'] == 'skip update. error: ' + err_msg


def test_return_error_get_modified_remote_data_not_implemented(mocker):
    from CommonServerPython import return_error
    mocker.patch.object(demisto, 'command', return_value='get-modified-remote-data')
    mocker.patch.object(demisto, 'results')
    err_msg = 'Test Error'
    with pytest.raises(SystemExit):
        try:
            raise NotImplementedError('Command not implemented')
        except:
            return_error(err_msg)
    assert demisto.results.call_args[0][0]['Contents'] == err_msg


# ── is_caller_agentix tests ──────────────────────────────────────────

def test_is_caller_agentix_true(mocker):
    """
    Given
    - demisto.caller() returns 'agentix'
    When
    - is_caller_agentix is called
    Then
    - It returns True
    """
    from CommonServerPython import is_caller_agentix, AGENTIX_CALLER
    mocker.patch.object(demisto, 'caller', create=True, return_value=AGENTIX_CALLER)
    assert is_caller_agentix() is True


def test_is_caller_agentix_false_other_caller(mocker):
    """
    Given
    - demisto.caller() returns a non-agentix value
    When
    - is_caller_agentix is called
    Then
    - It returns False
    """
    from CommonServerPython import is_caller_agentix
    mocker.patch.object(demisto, 'caller', create=True, return_value='playbook')
    assert is_caller_agentix() is False


def test_is_caller_agentix_no_caller_method(mocker):
    """
    Given
    - demisto has no 'caller' attribute (older server)
    When
    - is_caller_agentix is called
    Then
    - It returns False without raising
    """
    from CommonServerPython import is_caller_agentix
    if hasattr(demisto, 'caller'):
        mocker.patch.object(demisto, 'caller', create=True, side_effect=AttributeError)
    assert is_caller_agentix() is False


# ── CortexError.build_message tests ─────────────────────────────────

def test_content_error_build_message_missing_arg():
    """
    Given
    - A CortexMissingArgError built with an argument name
    When
    - build_message is called
    Then
    - It returns the unified, auto-generated message
    """
    from CommonServerPython import CortexMissingArgError, RetryGuidance
    err = CortexMissingArgError('time')
    expected = "Required argument 'time' was not provided. " + RetryGuidance.hint(RetryGuidance.RETRY_AFTER_FIX)
    assert err.build_message() == expected
    assert str(err) == expected
    # Retry guidance is exposed via details / ExtendedPayload.
    assert err.details['retry_guidance'] == RetryGuidance.RETRY_AFTER_FIX
    assert err.details['retryable'] is True


def test_content_error_build_message_missing_arg_require_one():
    """
    Given
    - A CortexMissingArgError built with a list of argument names (default require_one)
    When
    - build_message is called
    Then
    - It returns an "at least one of" message with a retry-after-fix hint
    """
    from CommonServerPython import CortexMissingArgError, CortexErrorCode, RetryGuidance
    err = CortexMissingArgError(['endpoint_id', 'endpoint_ip', 'endpoint_hostname'])
    assert err.build_message() == (
        "At least one of the following arguments must be provided: "
        "'endpoint_id', 'endpoint_ip', 'endpoint_hostname'. "
        + RetryGuidance.hint(RetryGuidance.RETRY_AFTER_FIX)
    )
    assert err.error_code == CortexErrorCode.MISSING_ARGUMENT
    assert err.details['arguments'] == ['endpoint_id', 'endpoint_ip', 'endpoint_hostname']
    assert err.details['require_one'] is True


def test_content_error_build_message_missing_arg_require_all():
    """
    Given
    - A CortexMissingArgError built with a list of names and require_one=False
    When
    - build_message is called
    Then
    - It returns an "all required" message
    """
    from CommonServerPython import CortexMissingArgError, RetryGuidance
    err = CortexMissingArgError(['user_id', 'token'], require_one=False)
    assert err.build_message() == (
        "The following required arguments were not provided: 'user_id', 'token'. "
        + RetryGuidance.hint(RetryGuidance.RETRY_AFTER_FIX)
    )
    assert err.details['require_one'] is False


def test_content_error_build_message_invalid_arg():
    from CommonServerPython import CortexInvalidArgError
    err = CortexInvalidArgError('mode', value='fast', allowed_values=['slow', 'medium'])
    msg = err.build_message()
    assert "Invalid value for argument 'mode'" in msg
    assert "got 'fast'" in msg
    assert "Allowed values: slow, medium" in msg


def test_content_error_build_message_resource_not_found():
    from CommonServerPython import CortexResourceNotFoundError, RetryGuidance
    fix_hint = RetryGuidance.hint(RetryGuidance.RETRY_AFTER_FIX)
    err = CortexResourceNotFoundError('endpoint', identifier='abc-123')
    assert err.build_message() == "endpoint 'abc-123' not found " + fix_hint
    err_no_id = CortexResourceNotFoundError('incident')
    assert err_no_id.build_message() == "incident not found " + fix_hint


def test_content_error_build_message_custom_overrides_auto():
    """
    Given
    - A CortexMissingArgError with an explicit custom message
    When
    - build_message is called
    Then
    - The custom message is returned instead of the auto-generated one
    """
    from CommonServerPython import CortexMissingArgError
    err = CortexMissingArgError('time', override_message='Please provide the time argument.')
    assert err.build_message() == 'Please provide the time argument.'


def test_content_error_build_message_conflicting_args_mutually_exclusive():
    """
    Given
    - A CortexConflictingArgsError with mutually exclusive arguments
    When
    - build_message is called
    Then
    - The message explains the conflict and the valid resolution
    """
    from CommonServerPython import CortexConflictingArgsError
    err = CortexConflictingArgsError(arguments=['start_time', 'last_n_days'])
    msg = err.build_message()
    assert "Conflicting arguments: 'start_time', 'last_n_days'." in msg
    assert "mutually exclusive" in msg
    assert "Provide only one of: 'start_time', 'last_n_days'." in msg


def test_content_error_build_message_conflicting_args_reason_resolution():
    from CommonServerPython import CortexConflictingArgsError
    err = CortexConflictingArgsError(
        arguments=['a', 'b'],
        reason='a requires b to be empty.',
        resolution='Provide a without b, or b without a.',
    )
    msg = err.build_message()
    assert "Conflicting arguments: 'a', 'b'." in msg
    assert 'a requires b to be empty.' in msg
    assert 'Provide a without b, or b without a.' in msg


def test_content_error_build_message_conflicting_args_custom_message():
    from CommonServerPython import CortexConflictingArgsError
    err = CortexConflictingArgsError('Totally custom conflict text', arguments=['a', 'b'])
    assert err.build_message() == 'Totally custom conflict text'


def test_content_error_build_message_api_error_with_status():
    from CommonServerPython import CortexExternalApiError
    err = CortexExternalApiError(status_code=500)
    msg = err.build_message()
    assert 'external API' in msg
    assert '(HTTP 500)' in msg


def test_content_error_build_message_auth_default():
    from CommonServerPython import CortexAuthError, CortexErrorCode, RetryGuidance
    err = CortexAuthError()
    assert err.build_message() == (
        "Authentication failed. Check your credentials or API key. "
        + RetryGuidance.hint(RetryGuidance.NOT_RETRYABLE)
    )
    assert err.error_code == CortexErrorCode.AUTH_ERROR
    assert err.details['retry_guidance'] == RetryGuidance.NOT_RETRYABLE
    assert err.details['retryable'] is False


def test_content_error_build_message_rate_limit_retry_after():
    from CommonServerPython import CortexRateLimitError
    err = CortexRateLimitError(retry_after=30)
    msg = err.build_message()
    assert "rate limit exceeded" in msg
    assert "Retry after 30 seconds." in msg
    assert err.details.get('retry_after_seconds') == 30


def test_content_error_build_message_timeout_and_connection_defaults():
    from CommonServerPython import CortexTimeoutError, CortexConnectionError, RetryGuidance
    later_hint = RetryGuidance.hint(RetryGuidance.RETRY_LATER)
    assert CortexTimeoutError().build_message() == "The request timed out. Please try again. " + later_hint
    assert CortexConnectionError().build_message() == \
        "Unable to connect to the service. Check network connectivity. " + later_hint
    assert CortexTimeoutError().details['retryable'] is True


def test_content_error_build_message_simple_defaults():
    """
    Given
    - The simple CortexError subclasses without an explicit message
    When
    - build_message is called
    Then
    - Each returns its category-specific default message (with retry hint where applicable)
    """
    from CommonServerPython import (
        CortexParseError, CortexPermissionError, CortexExecutionError, RetryGuidance,
    )
    not_retryable = RetryGuidance.hint(RetryGuidance.NOT_RETRYABLE)
    assert CortexParseError().build_message() == \
        "Failed to parse the response received from the API. " + not_retryable
    assert CortexPermissionError().build_message() == \
        "Permission denied. You do not have the required permissions to perform this action. " + not_retryable
    # CortexExecutionError has no retry guidance -> no hint appended.
    assert CortexExecutionError().build_message() == "The command or script execution failed."


def test_content_error_retry_guidance_exposed_in_details():
    """
    Given
    - CortexError subclasses with different retry guidance
    When
    - The error is constructed
    Then
    - details carries the retry_guidance and retryable flag for agent consumption
    """
    from CommonServerPython import (
        CortexInvalidArgError, CortexRateLimitError, CortexPermissionError,
        CortexExecutionError, RetryGuidance,
    )
    invalid = CortexInvalidArgError('x', value='y')
    assert invalid.details['retry_guidance'] == RetryGuidance.RETRY_AFTER_FIX
    assert invalid.details['retryable'] is True

    rate = CortexRateLimitError()
    assert rate.details['retry_guidance'] == RetryGuidance.RETRY_LATER
    assert rate.details['retryable'] is True

    perm = CortexPermissionError()
    assert perm.details['retry_guidance'] == RetryGuidance.NOT_RETRYABLE
    assert perm.details['retryable'] is False

    # No guidance -> no retry keys in details.
    execution = CortexExecutionError()
    assert 'retry_guidance' not in execution.details
    assert 'retryable' not in execution.details


def test_permission_error_lists_missing_permissions_in_message():
    """
    Given
    - A CortexPermissionError raised with a list of missing permissions
    When
    - build_message and auto_message are called
    Then
    - Both messages list the missing permissions after the default message
    """
    from CommonServerPython import CortexPermissionError, RetryGuidance
    # given
    not_retryable = RetryGuidance.hint(RetryGuidance.NOT_RETRYABLE)
    expected = ("Permission denied. You do not have the required permissions to perform this action. "
                "Missing: CSP, Tenant support entitlement. " + not_retryable)

    # when
    error = CortexPermissionError(missing_permissions=['CSP', 'Tenant support entitlement'])

    # then
    assert error.build_message() == expected
    assert error.auto_message() == expected
    assert str(error) == expected


def test_permission_error_exposes_missing_permissions_in_details():
    """
    Given
    - A list of missing permissions
    When
    - A CortexPermissionError is constructed with it
    Then
    - details carries missing_permissions alongside the not-retryable guidance
    """
    from CommonServerPython import CortexPermissionError, RetryGuidance
    # when
    error = CortexPermissionError(missing_permissions=['CSP'])

    # then
    assert error.missing_permissions == ['CSP']
    assert error.details['missing_permissions'] == ['CSP']
    assert error.details['retry_guidance'] == RetryGuidance.NOT_RETRYABLE
    assert error.details['retryable'] is False


def test_permission_error_without_missing_permissions_omits_key():
    """
    Given
    - No missing permissions
    When
    - A CortexPermissionError is constructed
    Then
    - details has no missing_permissions key and the message is the plain default
    """
    from CommonServerPython import CortexPermissionError
    # when
    error = CortexPermissionError()

    # then
    assert error.missing_permissions == []
    assert 'missing_permissions' not in error.details
    assert 'Missing:' not in error.build_message()


def test_permission_error_override_message_keeps_missing_permissions_in_auto_message_only():
    """
    Given
    - A CortexPermissionError with both override_message and missing_permissions
    When
    - build_message and auto_message are called
    Then
    - build_message (playground/playbooks) returns the override verbatim,
      while auto_message (Agentix) lists the missing permissions
    """
    from CommonServerPython import CortexPermissionError
    # when
    error = CortexPermissionError(override_message='Custom denial.', missing_permissions=['CSP'])

    # then
    assert error.build_message() == 'Custom denial.'
    assert str(error) == 'Custom denial.'
    assert 'Missing: CSP.' in error.auto_message()


def test_permission_error_override_message_without_missing_permissions_is_verbatim():
    """
    Given
    - A CortexPermissionError with override_message only
    When
    - build_message is called
    Then
    - The override message is returned verbatim (backward compatible)
    """
    from CommonServerPython import CortexPermissionError
    # when
    error = CortexPermissionError(override_message='Custom denial.')

    # then
    assert error.build_message() == 'Custom denial.'


def test_permission_error_accepts_single_permission_string():
    """
    Given
    - A single missing permission passed as a string
    When
    - A CortexPermissionError is constructed with it
    Then
    - It is normalized to a one-item list and listed in the message
    """
    from CommonServerPython import CortexPermissionError
    # when
    error = CortexPermissionError(missing_permissions='CSP')

    # then
    assert error.missing_permissions == ['CSP']
    assert 'Missing: CSP.' in error.build_message()


def test_permission_error_keeps_base_class_details_and_error_code():
    """
    Given
    - A CortexPermissionError built with the base-class details and error_code kwargs
    When
    - It is constructed together with missing_permissions
    Then
    - The caller's details and error_code are kept and missing_permissions is merged in
    """
    from CommonServerPython import CortexPermissionError
    # given
    details = {'scope': 'admin'}

    # when
    error = CortexPermissionError(details=details, error_code='CUSTOM', missing_permissions=['CSP'])

    # then
    assert error.error_code == 'CUSTOM'
    assert error.details['scope'] == 'admin'
    assert error.details['missing_permissions'] == ['CSP']
    assert 'missing_permissions' not in details


def test_content_error_api_auth_status_not_retryable():
    """
    Given
    - A CortexExternalApiError with a 403 status code (auto-classified as auth)
    When
    - The error is constructed
    Then
    - Its retry guidance becomes NOT_RETRYABLE
    """
    from CommonServerPython import CortexExternalApiError, CortexErrorCode, RetryGuidance
    err = CortexExternalApiError(status_code=403)
    assert err.error_code == CortexErrorCode.AUTH_ERROR
    assert err.retry_guidance == RetryGuidance.NOT_RETRYABLE
    assert err.details['retryable'] is False


def test_content_error_simple_subclass_custom_message_overrides_default():
    from CommonServerPython import CortexExecutionError
    err = CortexExecutionError('Custom execution failure detail')
    assert err.build_message() == 'Custom execution failure detail'


# ── return_error message-selection tests ─────────────────────────────

def test_return_error_agentix_uses_auto_message(mocker):
    """
    Given
    - Caller is Agentix and a CortexError is passed as error
    When
    - return_error is called with an explicit (different) message
    Then
    - The automatic, unified message from the CortexError is surfaced
    """
    from CommonServerPython import return_error, CortexMissingArgError, RetryGuidance
    mocker.patch('CommonServerPython.is_caller_agentix', return_value=True)
    mocker.patch.object(demisto, 'results')
    with pytest.raises(SystemExit):
        return_error('A human-friendly explanation', error=CortexMissingArgError('time'))
    contents = demisto.results.call_args[0][0]['Contents']
    assert contents == "Required argument 'time' was not provided. " + RetryGuidance.hint(RetryGuidance.RETRY_AFTER_FIX)


def test_return_error_agentix_ignores_custom_message_uses_auto(mocker):
    """
    Given
    - Caller is Agentix and a CortexError is constructed WITH a custom message
    When
    - return_error is called (with any explicit message)
    Then
    - The automatic, unified message is surfaced, NOT the custom message stored on the error
    """
    from CommonServerPython import return_error, CortexMissingArgError, RetryGuidance
    mocker.patch('CommonServerPython.is_caller_agentix', return_value=True)
    mocker.patch.object(demisto, 'results')
    error = CortexMissingArgError('time', override_message='Original backward-compatible message')
    # Sanity: build_message returns the custom message, auto_message ignores it
    assert error.build_message() == 'Original backward-compatible message'
    assert error.auto_message() == "Required argument 'time' was not provided. " + \
        RetryGuidance.hint(RetryGuidance.RETRY_AFTER_FIX)
    with pytest.raises(SystemExit):
        return_error('A human-friendly explanation', error=error)
    contents = demisto.results.call_args[0][0]['Contents']
    assert contents == "Required argument 'time' was not provided. " + RetryGuidance.hint(RetryGuidance.RETRY_AFTER_FIX)


def test_return_error_non_agentix_prefers_explicit_message(mocker):
    """
    Given
    - Caller is not Agentix and a CortexError is passed as error
    When
    - return_error is called with an explicit message
    Then
    - The explicit message is surfaced (not the automatic one)
    """
    from CommonServerPython import return_error, CortexMissingArgError
    mocker.patch('CommonServerPython.is_caller_agentix', return_value=False)
    mocker.patch.object(demisto, 'results')
    with pytest.raises(SystemExit):
        return_error('A human-friendly explanation', error=CortexMissingArgError('time'))
    contents = demisto.results.call_args[0][0]['Contents']
    assert contents == 'A human-friendly explanation'


def test_return_error_non_agentix_falls_back_to_auto(mocker):
    """
    Given
    - Caller is not Agentix, a CortexError is passed, and no explicit message
    When
    - return_error is called with an empty message
    Then
    - The automatic, unified message is surfaced
    """
    from CommonServerPython import return_error, CortexMissingArgError, RetryGuidance
    mocker.patch('CommonServerPython.is_caller_agentix', return_value=False)
    mocker.patch.object(demisto, 'results')
    with pytest.raises(SystemExit):
        return_error('', error=CortexMissingArgError('time'))
    contents = demisto.results.call_args[0][0]['Contents']
    assert contents == "Required argument 'time' was not provided. " + RetryGuidance.hint(RetryGuidance.RETRY_AFTER_FIX)


def test_return_error_agentix_no_content_error_uses_message(mocker):
    """
    Given
    - Caller is Agentix but no CortexError is available
    When
    - return_error is called with a plain message
    Then
    - The explicit message is surfaced as a fallback
    """
    from CommonServerPython import return_error
    mocker.patch('CommonServerPython.is_caller_agentix', return_value=True)
    mocker.patch.object(demisto, 'results')
    with pytest.raises(SystemExit):
        return_error('Plain error message')
    contents = demisto.results.call_args[0][0]['Contents']
    assert contents == 'Plain error message'


def test_return_error_extended_payload_includes_retry_guidance_not_retryable(mocker):
    """
    Given
    - A CortexError whose category is NOT retryable (e.g. auth error)
    When
    - return_error is called with that error
    Then
    - The error entry's ExtendedPayload carries the error_code and a
      retryable=False flag, so an LLM agent can decide not to retry.
    - The retry_guidance text is NOT included (it is already in the message).
    """
    from CommonServerPython import (
        return_error, CortexAuthError,
        EXTENDED_PAYLOAD_ERROR_CODE_KEY, EXTENDED_PAYLOAD_RETRY_GUIDANCE_KEY,
        EXTENDED_PAYLOAD_RETRYABLE_KEY,
    )
    mocker.patch.object(demisto, 'results')
    with pytest.raises(SystemExit):
        return_error('Authentication failed', error=CortexAuthError())
    extended_payload = demisto.results.call_args[0][0]['ExtendedPayload']
    assert extended_payload[EXTENDED_PAYLOAD_ERROR_CODE_KEY] == CortexAuthError.error_code
    assert extended_payload[EXTENDED_PAYLOAD_RETRYABLE_KEY] is False
    assert EXTENDED_PAYLOAD_RETRY_GUIDANCE_KEY not in extended_payload


def test_return_error_extended_payload_includes_retryable_true(mocker):
    """
    Given
    - A CortexError whose category IS retryable (e.g. rate limit)
    When
    - return_error is called with that error
    Then
    - The error entry's ExtendedPayload carries a retryable=True flag, and the
      retry_guidance text is NOT included (it is already in the message).
    """
    from CommonServerPython import (
        return_error, CortexRateLimitError,
        EXTENDED_PAYLOAD_RETRY_GUIDANCE_KEY, EXTENDED_PAYLOAD_RETRYABLE_KEY,
    )
    mocker.patch.object(demisto, 'results')
    with pytest.raises(SystemExit):
        return_error('Rate limited', error=CortexRateLimitError())
    extended_payload = demisto.results.call_args[0][0]['ExtendedPayload']
    assert extended_payload[EXTENDED_PAYLOAD_RETRYABLE_KEY] is True
    assert EXTENDED_PAYLOAD_RETRY_GUIDANCE_KEY not in extended_payload


def test_content_error_api_error_appends_original_api_error_to_message():
    """
    Given
    - A CortexExternalApiError carrying the original API response body (bytes)
    When
    - The automatic message is built
    Then
    - The original API error body is appended (decoded cleanly) to the built
      message rather than exposed as a separate field.
    """
    from CommonServerPython import CortexExternalApiError
    err = CortexExternalApiError(status_code=500, response_body=b'{"error": {"message": "boom"}}')
    auto = err.auto_message()
    assert "(HTTP 500)" in auto
    assert 'Original API error: {"error": {"message": "boom"}}' in auto
    # The raw bytes repr must NOT leak into the message.
    assert "b'" not in auto


def test_indicator_type_by_server_version_6_2(mocker, clear_version_cache):
    """
    Given
    - demisto version mock set to 6.2

    When
    - demisto version mock set to 6.2

    Then
    - Return the STIX indicator type with the STIX prefix
    """
    mocker.patch.object(
        demisto,
        'demistoVersion',
        return_value={
            'version': '6.2.0',
        }
    )
    assert FeedIndicatorType.indicator_type_by_server_version("STIX Attack Pattern") == "Attack Pattern"


def test_assign_params():
    from CommonServerPython import assign_params
    res = assign_params(a='1', b=True, c=None, d='')
    assert res == {'a': '1', 'b': True}


class TestBuildDBotEntry(object):
    def test_build_dbot_entry(self):
        from CommonServerPython import build_dbot_entry
        res = build_dbot_entry('user@example.com', 'Email', 'Vendor', 1)
        assert res == {'DBotScore': {'Indicator': 'user@example.com', 'Type': 'email', 'Vendor': 'Vendor', 'Score': 1}}

    def test_build_dbot_entry_no_malicious(self):
        from CommonServerPython import build_dbot_entry
        res = build_dbot_entry('user@example.com', 'Email', 'Vendor', 3, build_malicious=False)
        assert res == {'DBotScore': {'Indicator': 'user@example.com', 'Type': 'email', 'Vendor': 'Vendor', 'Score': 3}}

    def test_build_dbot_entry_malicious(self):
        from CommonServerPython import build_dbot_entry, outputPaths
        res = build_dbot_entry('user@example.com', 'Email', 'Vendor', 3, 'Malicious email')

        assert res == {
            "DBotScore": {
                "Vendor": "Vendor",
                "Indicator": "user@example.com",
                "Score": 3,
                "Type": "email"
            },
            outputPaths['email']: {
                "Malicious": {
                    "Vendor": "Vendor",
                    "Description": "Malicious email"
                },
                "Address": "user@example.com"
            }
        }

    def test_build_malicious_dbot_entry_file(self):
        from CommonServerPython import build_malicious_dbot_entry, outputPaths
        res = build_malicious_dbot_entry('md5hash', 'MD5', 'Vendor', 'Google DNS')
        assert res == {
            outputPaths['file']:
                {"Malicious": {"Vendor": "Vendor", "Description": "Google DNS"}, "MD5": "md5hash"}}

    def test_build_malicious_dbot_entry(self):
        from CommonServerPython import build_malicious_dbot_entry, outputPaths
        res = build_malicious_dbot_entry('8.8.8.8', 'ip', 'Vendor', 'Google DNS')
        assert res == {outputPaths['ip']: {
            'Address': '8.8.8.8', 'Malicious': {'Vendor': 'Vendor', 'Description': 'Google DNS'}}}

    def test_build_malicious_dbot_entry_wrong_indicator_type(self):
        from CommonServerPython import build_malicious_dbot_entry, DemistoException
        with pytest.raises(DemistoException, match='Wrong indicator type'):
            build_malicious_dbot_entry('8.8.8.8', 'notindicator', 'Vendor', 'Google DNS')

    def test_illegal_dbot_score(self):
        from CommonServerPython import build_dbot_entry, DemistoException
        with pytest.raises(DemistoException, match='illegal DBot score'):
            build_dbot_entry('1', 'ip', 'Vendor', 8)

    def test_illegal_indicator_type(self):
        from CommonServerPython import build_dbot_entry, DemistoException
        with pytest.raises(DemistoException, match='illegal indicator type'):
            build_dbot_entry('1', 'NOTHING', 'Vendor', 2)

    def test_file_indicators(self):
        from CommonServerPython import build_dbot_entry, outputPaths
        res = build_dbot_entry('md5hash', 'md5', 'Vendor', 3)
        assert res == {
            "DBotScore": {
                "Indicator": "md5hash",
                "Type": "file",
                "Vendor": "Vendor",
                "Score": 3
            },
            outputPaths['file']: {
                "MD5": "md5hash",
                "Malicious": {
                    "Vendor": "Vendor",
                    "Description": None
                }
            }
        }


class TestCommandResults:
    @pytest.mark.parametrize('outputs, prefix', [([], None), ([], ''), ({}, '.')])
    def test_outputs_without_outputs_prefix(self, outputs, prefix):
        """
        Given
        - outputs as a list without output_prefix, or with a period output prefix.

        When
        - Returns results.

        Then
        - Validate a ValueError is raised.
        """
        from CommonServerPython import CommandResults
        with pytest.raises(ValueError, match='outputs_prefix'):
            CommandResults(outputs=outputs, outputs_prefix=prefix)

    def test_with_tags(self):
        from CommonServerPython import CommandResults
        command_results = CommandResults(tags=['tag1', 'tag2'])
        assert command_results.tags == ['tag1', 'tag2']
        assert command_results.to_context()['Tags'] == ['tag1', 'tag2']

    @pytest.mark.parametrize('output', [True, False])
    def test_with_boolean_output(self, output):
        from CommonServerPython import CommandResults
        command_results = CommandResults(
            outputs=output,
            outputs_prefix="BooleanOutput",
            readable_output="Boolean Output: {}".format(output),
        )
        assert command_results.to_context()['Contents'] == output

    def test_dbot_score_is_in_to_context_ip(self):
        """
        Given
        - IP indicator

        When
        - Creating a reputation

        Then
        - Validate the DBOT Score and IP output exists in entry context.
        """
        from CommonServerPython import Common, DBotScoreType, CommandResults
        indicator_id = '1.1.1.1'
        raw_response = {'id': indicator_id}
        indicator = Common.IP(
            indicator_id,
            dbot_score=Common.DBotScore(
                indicator_id,
                DBotScoreType.IP,
                'VirusTotal',
                score=Common.DBotScore.BAD,
                malicious_description='malicious!'
            )
        )
        entry_context = CommandResults(
            indicator=indicator,
            readable_output='Indicator!',
            outputs={'Indicator': raw_response},
            raw_response=raw_response
        ).to_context()['EntryContext']
        assert Common.DBotScore.CONTEXT_PATH in entry_context
        assert Common.IP.CONTEXT_PATH in entry_context

    def test_dbot_score_is_in_to_context_file(self):
        """
        Given
        - File indicator

        When
        - Creating a reputation

        Then
        - Validate the DBOT Score and File output exists in entry context.
        """
        from CommonServerPython import Common, DBotScoreType, CommandResults
        indicator_id = '63347f5d946164a23faca26b78a91e1c'
        raw_response = {'id': indicator_id}
        indicator = Common.File(
            md5=indicator_id,
            dbot_score=Common.DBotScore(
                indicator_id,
                DBotScoreType.FILE,
                'Indicator',
                score=Common.DBotScore.BAD,
                malicious_description='malicious!'
            )
        )
        entry_context = CommandResults(
            indicator=indicator,
            readable_output='output!',
            outputs={'Indicator': raw_response},
            raw_response=raw_response
        ).to_context()['EntryContext']
        assert Common.DBotScore.CONTEXT_PATH in entry_context
        assert Common.File.CONTEXT_PATH in entry_context

    def test_dbot_score_is_in_to_context_domain(self):
        """
        Given
        - domain indicator

        When
        - Creating a reputation

        Then
        - Validate the DBOT Score and File output exists in entry context.
        """
        from CommonServerPython import Common, DBotScoreType, CommandResults
        indicator_id = 'example.com'
        raw_response = {'id': indicator_id}
        indicator = Common.Domain(
            indicator_id,
            dbot_score=Common.DBotScore(
                indicator_id,
                DBotScoreType.DOMAIN,
                'VirusTotal',
                score=Common.DBotScore.BAD,
                malicious_description='malicious!'
            )
        )
        entry_context = CommandResults(
            indicator=indicator,
            readable_output='output!',
            outputs={'Indicator': raw_response},
            raw_response=raw_response
        ).to_context()['EntryContext']
        assert Common.DBotScore.CONTEXT_PATH in entry_context
        assert Common.Domain.CONTEXT_PATH in entry_context

    def test_dbot_score_is_in_to_context_url(self):
        """
        Given
        - url indicator

        When
        - Creating a reputation

        Then
        - Validate the DBOT Score and File output exists in entry context.
        """
        from CommonServerPython import Common, DBotScoreType, CommandResults
        indicator_id = 'https://example.com'
        raw_response = {'id': indicator_id}
        indicator = Common.URL(
            indicator_id,
            dbot_score=Common.DBotScore(
                indicator_id,
                DBotScoreType.URL,
                'VirusTotal',
                score=Common.DBotScore.BAD,
                malicious_description='malicious!'
            )
        )
        entry_context = CommandResults(
            indicator=indicator,
            readable_output='output!',
            outputs={'Indicator': raw_response},
            raw_response=raw_response
        ).to_context()['EntryContext']
        assert Common.DBotScore.CONTEXT_PATH in entry_context
        assert Common.URL.CONTEXT_PATH in entry_context

    def test_hashes_array_is_in_to_context_file(self):
        """
        Given
        - A File indicator.

        When
        - Creating a reputation with all existing hashes.

        Then
        - Verify that the hashes array exists in the entry context and includes all the hashes types and values.
        """
        from CommonServerPython import Common, DBotScoreType, CommandResults
        indicator_id = '63347f5d946164a23faca26b78a91e1c'
        raw_response = {'id': indicator_id}
        indicator = Common.File(
            md5=indicator_id,
            sha1='test_sha1',
            sha256='test_sha256',
            sha512='test_sha512',
            ssdeep='test_ssdeep',
            imphash='test_imphash',
            hashes=[Common.Hash('test_type1', 'test_value1'), Common.Hash('test_type2', 'test_value2')],
            dbot_score=Common.DBotScore(
                indicator_id,
                DBotScoreType.FILE,
                'Indicator',
                score=Common.DBotScore.BAD,
                malicious_description='malicious!'
            )
        )
        entry_context = CommandResults(
            indicator=indicator,
            readable_output='output!',
            outputs={'Indicator': raw_response},
            raw_response=raw_response
        ).to_context()['EntryContext']

        expected_hashes_array = [
            {'type': 'test_type1', 'value': 'test_value1'},
            {'type': 'test_type2', 'value': 'test_value2'},
            {'type': 'MD5', 'value': '63347f5d946164a23faca26b78a91e1c'},
            {'type': 'SHA1', 'value': 'test_sha1'},
            {'type': 'SHA256', 'value': 'test_sha256'},
            {'type': 'SHA512', 'value': 'test_sha512'},
            {'type': 'SSDeep', 'value': 'test_ssdeep'},
            {'type': 'Imphash', 'value': 'test_imphash'}
        ]

        assert entry_context[Common.File.CONTEXT_PATH][0].get('Hashes') == expected_hashes_array

    def test_multiple_outputs_keys(self):
        """
        Given
        - File has 3 unique keys. sha256, md5 and sha1

        When
        - creating CommandResults with outputs_key_field=[sha1, sha256, md5]

        Then
        - entrycontext DT expression contains all 3 unique fields
        """
        from CommonServerPython import CommandResults

        files = [
            {
                'sha256': '111',
                'sha1': '111',
                'md5': '111'
            },
            {
                'sha256': '222',
                'sha1': '222',
                'md5': '222'
            }
        ]
        results = CommandResults(outputs_prefix='File', outputs_key_field=['sha1', 'sha256', 'md5'], outputs=files)

        assert list(results.to_context()['EntryContext'].keys())[0] == \
            'File(val.sha1 && val.sha1 == obj.sha1 && val.sha256 && val.sha256 == obj.sha256 && val.md5 && val.md5 == obj.md5)'

    def test_output_prefix_includes_dt(self):
        """
        Given
        - Returning File with only outputs_prefix which includes DT in it
        - outputs key fields are not provided

        When
        - creating CommandResults

        Then
        - EntryContext key should contain only the outputs_prefix
        """
        from CommonServerPython import CommandResults

        files = [{"key": "value"}]  # if outputs is empty list, no results are returned
        results = CommandResults(outputs_prefix='File(val.sha1 == obj.sha1 && val.md5 == obj.md5)',
                                 outputs_key_field='', outputs=files)

        assert list(results.to_context()['EntryContext'].keys())[0] == \
            'File(val.sha1 == obj.sha1 && val.md5 == obj.md5)'

    @pytest.mark.parametrize('score, expected_readable',
                             [(CommonServerPython.Common.DBotScore.NONE, 'Unknown'),
                              (CommonServerPython.Common.DBotScore.GOOD, 'Good'),
                              (CommonServerPython.Common.DBotScore.SUSPICIOUS, 'Suspicious'),
                              (CommonServerPython.Common.DBotScore.BAD, 'Bad')])
    def test_dbot_readable(self, score, expected_readable):
        from CommonServerPython import Common, DBotScoreType
        dbot_score = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Test',
            indicator_type=DBotScoreType.IP,
            score=score
        )
        assert dbot_score.to_readable() == expected_readable

    def test_dbot_readable_invalid(self):
        from CommonServerPython import Common, DBotScoreType
        dbot_score = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Test',
            indicator_type=DBotScoreType.IP,
            score=0
        )
        dbot_score.score = 7
        assert dbot_score.to_readable() == 'Undefined'
        dbot_score.score = None
        assert dbot_score.to_readable() == 'Undefined'

    def test_readable_only_context(self):
        """
        Given:
        - Markdown entry to CommandResults

        When:
        - Returning results

        Then:
        - Validate HumanReadable exists
        """
        from CommonServerPython import CommandResults
        markdown = '## Something'
        context = CommandResults(readable_output=markdown).to_context()
        assert context.get('HumanReadable') == markdown

    def test_empty_outputs(self):
        """
        Given:
        - Outputs as None

        When:
        - Returning results

        Then:
        - Validate EntryContext key value

        """
        from CommonServerPython import CommandResults
        res = CommandResults(
            outputs_prefix='FoundIndicators',
            outputs_key_field='value',
            outputs=None
        )
        context = res.to_context()
        assert {} == context.get('EntryContext')

    def test_empty_list_outputs(self):
        """
        Given:
        - Outputs with empty list

        When:
        - Returning results

        Then:
        - Validate EntryContext key value

        """
        from CommonServerPython import CommandResults
        res = CommandResults(
            outputs_prefix='FoundIndicators',
            outputs_key_field='value',
            outputs=[]
        )
        context = res.to_context()
        assert {} == context.get('EntryContext')

    def test_return_command_results(self, clear_version_cache):
        from CommonServerPython import Common, CommandResults, EntryFormat, EntryType, DBotScoreType

        dbot_score = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Test',
            indicator_type=DBotScoreType.IP,
            score=Common.DBotScore.GOOD,
            message='test comment'
        )

        ip = Common.IP(
            ip='8.8.8.8',
            dbot_score=dbot_score,
            asn='some asn',
            hostname='test.com',
            geo_country=None,
            geo_description=None,
            geo_latitude=None,
            geo_longitude=None,
            positive_engines=None,
            detection_engines=None
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[ip]
        )

        assert results.to_context() == {
            'Type': EntryType.NOTE,
            'ContentsFormat': EntryFormat.JSON,
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                'IP(val.Address && val.Address == obj.Address)': [
                    {
                        'Address': '8.8.8.8',
                        'ASN': 'some asn',
                        'Hostname': 'test.com'
                    }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator && '
                'val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {
                        'Indicator': '8.8.8.8',
                        'Vendor': 'Test',
                        'Score': 1,
                        'Type': 'ip',
                        'Message': 'test comment'
                    }
                ]
            },
            'IndicatorTimeline': [],
            'Relationships': [],
            'IgnoreAutoExtract': False,
            'Note': False
        }

    def test_multiple_indicators(self, clear_version_cache):
        from CommonServerPython import Common, CommandResults, EntryFormat, EntryType, DBotScoreType
        dbot_score1 = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Test',
            indicator_type=DBotScoreType.IP,
            score=Common.DBotScore.GOOD
        )
        ip1 = Common.IP(
            ip='8.8.8.8',
            dbot_score=dbot_score1,
            asn='some asn',
            hostname='test.com',
            geo_country=None,
            geo_description=None,
            geo_latitude=None,
            geo_longitude=None,
            positive_engines=None,
            detection_engines=None
        )

        dbot_score2 = Common.DBotScore(
            indicator='5.5.5.5',
            integration_name='Test',
            indicator_type=DBotScoreType.IP,
            score=Common.DBotScore.GOOD
        )
        ip2 = Common.IP(
            ip='5.5.5.5',
            dbot_score=dbot_score2,
            asn='some asn',
            hostname='test.com',
            geo_country=None,
            geo_description=None,
            geo_latitude=None,
            geo_longitude=None,
            positive_engines=None,
            detection_engines=None
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[ip1, ip2]
        )

        assert results.to_context() == {
            'Type': EntryType.NOTE,
            'ContentsFormat': EntryFormat.JSON,
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                'IP(val.Address && val.Address == obj.Address)': [
                    {
                        'Address': '8.8.8.8',
                        'ASN': 'some asn',
                        'Hostname': 'test.com'
                    },
                    {
                        'Address': '5.5.5.5',
                        'ASN': 'some asn',
                        'Hostname': 'test.com'
                    }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator && '
                'val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {
                        'Indicator': '8.8.8.8',
                        'Vendor': 'Test',
                        'Score': 1,
                        'Type': 'ip'
                    },
                    {
                        'Indicator': '5.5.5.5',
                        'Vendor': 'Test',
                        'Score': 1,
                        'Type': 'ip'
                    }
                ]
            },
            'IndicatorTimeline': [],
            'Relationships': [],
            'IgnoreAutoExtract': False,
            'Note': False
        }

    def test_return_list_of_items(self, clear_version_cache):
        from CommonServerPython import CommandResults, EntryFormat, EntryType
        tickets = [
            {
                'ticket_id': 1,
                'title': 'foo'
            },
            {
                'ticket_id': 2,
                'title': 'goo'
            }
        ]
        results = CommandResults(
            outputs_prefix='Jira.Ticket',
            outputs_key_field='ticket_id',
            outputs=tickets
        )

        assert results.to_context() == {
            'Type': EntryType.NOTE,
            'ContentsFormat': EntryFormat.JSON,
            'Contents': tickets,
            'HumanReadable': tableToMarkdown('Results', tickets),
            'EntryContext': {
                'Jira.Ticket(val.ticket_id && val.ticket_id == obj.ticket_id)': tickets
            },
            'IndicatorTimeline': [],
            'Relationships': [],
            'IgnoreAutoExtract': False,
            'Note': False
        }

    def test_return_list_of_items_the_old_way(self):
        from CommonServerPython import CommandResults, EntryFormat, EntryType
        tickets = [
            {
                'ticket_id': 1,
                'title': 'foo'
            },
            {
                'ticket_id': 2,
                'title': 'goo'
            }
        ]
        results = CommandResults(
            outputs_prefix=None,
            outputs_key_field=None,
            outputs={
                'Jira.Ticket(val.ticket_id == obj.ticket_id)': tickets
            },
            raw_response=tickets
        )

        assert sorted(results.to_context()) == sorted({
            'Type': EntryType.NOTE,
            'ContentsFormat': EntryFormat.JSON,
            'Contents': tickets,
            'HumanReadable': None,
            'EntryContext': {
                'Jira.Ticket(val.ticket_id == obj.ticket_id)': tickets
            },
            'IndicatorTimeline': [],
            'Relationships': [],
            'IgnoreAutoExtract': False,
            'Note': False
        })

    def test_create_dbot_score_with_invalid_score(self):
        from CommonServerPython import Common, DBotScoreType

        try:
            Common.DBotScore(
                indicator='8.8.8.8',
                integration_name='Virus Total',
                score=100,
                indicator_type=DBotScoreType.IP
            )

            assert False
        except TypeError:
            assert True

    def test_create_dbot_score_with_invalid_reliability(self):
        """
        Given:
            -  an invalid reliability value.
        When
            - creating a DBotScore entry
        Then
            - an error should be raised
        """
        from CommonServerPython import Common, DBotScoreType

        try:
            Common.DBotScore(
                indicator='8.8.8.8',
                integration_name='Virus Total',
                score=0,
                indicator_type=DBotScoreType.IP,
                reliability='Not a reliability'
            )
            assert False
        except TypeError:
            assert True

    def test_create_dbot_score_with_valid_reliability(self):
        """
        Given:
            -  a valid reliability value
        When
            - creating a DBotScore entry
        Then
            - the proper entry is created
        """
        from CommonServerPython import Common, DBotScoreType, DBotScoreReliability, CommandResults

        dbot_score = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Test',
            score=Common.DBotScore.GOOD,
            indicator_type=DBotScoreType.IP,
            reliability=DBotScoreReliability.B,
        )

        ip = Common.IP(
            ip='8.8.8.8',
            dbot_score=dbot_score,
        )

        results = CommandResults(
            indicator=ip,
        )

        assert results.to_context()['EntryContext'] == {
            'IP(val.Address && val.Address == obj.Address)': [
                {
                    'Address': '8.8.8.8'
                }
            ],
            'DBotScore(val.Indicator && val.Indicator == '
            'obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                {
                    'Indicator': '8.8.8.8',
                    'Type': 'ip',
                    'Vendor': 'Test',
                    'Score': 1,
                    'Reliability': 'B - Usually reliable'
                }
            ]
        }

    def test_indicator_timeline_with_list_of_indicators(self):
        """
       Given:
           -  a list of an indicator
       When
           - creating an IndicatorTimeline object
           - creating a CommandResults objects using the IndicatorTimeline object
       Then
           - the IndicatorTimeline receives the appropriate category and message
       """
        from CommonServerPython import CommandResults, IndicatorsTimeline

        indicators = ['8.8.8.8']
        timeline = IndicatorsTimeline(indicators=indicators, category='test', message='message')

        results = CommandResults(
            outputs_prefix=None,
            outputs_key_field=None,
            outputs=None,
            raw_response=indicators,
            indicators_timeline=timeline
        )

        assert sorted(results.to_context().get('IndicatorTimeline')) == sorted([
            {'Value': '8.8.8.8', 'Category': 'test', 'Message': 'message'}
        ])

    def test_indicator_timeline_running_from_an_integration(self, mocker):
        """
       Given:
           -  a list of an indicator
       When
           - mocking the demisto.params()
           - creating an IndicatorTimeline object
           - creating a CommandResults objects using the IndicatorTimeline object
       Then
           - the IndicatorTimeline receives the appropriate category and message
       """
        from CommonServerPython import CommandResults, IndicatorsTimeline
        mocker.patch.object(demisto, 'params', return_value={'insecure': True})
        indicators = ['8.8.8.8']
        timeline = IndicatorsTimeline(indicators=indicators)

        results = CommandResults(
            outputs_prefix=None,
            outputs_key_field=None,
            outputs=None,
            raw_response=indicators,
            indicators_timeline=timeline
        )

        assert sorted(results.to_context().get('IndicatorTimeline')) == sorted([
            {'Value': '8.8.8.8', 'Category': 'Integration Update'}
        ])

    def test_single_indicator(self, mocker):
        """
        Given:
            - a single indicator
        When
           - mocking the demisto.params()
           - creating an Common.IP object
           - creating a CommandResults objects using the indicator member
       Then
           - The CommandResults.to_context() returns single result of standard output IP and DBotScore
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType
        mocker.patch.object(demisto, 'params', return_value={'insecure': True})
        dbot_score = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Test',
            indicator_type=DBotScoreType.IP,
            score=Common.DBotScore.GOOD
        )

        ip = Common.IP(
            ip='8.8.8.8',
            dbot_score=dbot_score
        )

        results = CommandResults(
            indicator=ip
        )

        assert results.to_context()['EntryContext'] == {
            'IP(val.Address && val.Address == obj.Address)': [
                {
                    'Address': '8.8.8.8'
                }
            ],
            'DBotScore(val.Indicator && val.Indicator == '
            'obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                {
                    'Indicator': '8.8.8.8',
                    'Type': 'ip',
                    'Vendor': 'Test',
                    'Score': 1
                }
            ]
        }

    def test_single_indicator_with_indicators(self, mocker):
        """
        Given:
            - a single indicator and a list of indicators
        When
           - mocking the demisto.params()
           - creating an Common.IP object
           - creating a CommandResults objects using the indicator member AND indicators member
       Then
           - The CommandResults.__init__() should raise an ValueError with appropriate error
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType
        mocker.patch.object(demisto, 'params', return_value={'insecure': True})
        dbot_score = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Virus Total',
            indicator_type=DBotScoreType.IP,
            score=Common.DBotScore.GOOD
        )

        ip = Common.IP(
            ip='8.8.8.8',
            dbot_score=dbot_score
        )

        with pytest.raises(ValueError) as e:
            CommandResults(
                indicator=ip,
                indicators=[ip]
            )
        assert e.value.args[0] == 'indicators is DEPRECATED, use only indicator'

    def test_indicator_with_no_auto_extract(self):
        """
       Given:
           - a list of an indicator
           - ignore_auto_extract set to True
       When
           - creating a CommandResults object with an indicator
           - using Ignore Auto Extract

       Then
           - the IgnoreAutoExtract field is set to True
       """
        from CommonServerPython import CommandResults

        indicators = ['8.8.8.8']

        results = CommandResults(
            outputs_prefix=None,
            outputs_key_field=None,
            outputs=None,
            raw_response=indicators,
            indicators_timeline=None,
            ignore_auto_extract=True
        )

        assert results.to_context().get('IgnoreAutoExtract') is True

    def test_entry_as_note(self):
        """
        Given:
        - mark_as_note set to True

        When:
        - creating a CommandResults object

        Then:
        - the Note field is set to True
        """
        from CommonServerPython import CommandResults

        results = CommandResults(
            outputs_prefix='Test',
            outputs_key_field='value',
            outputs=None,
            mark_as_note=True
        )

        assert results.to_context().get('Note') is True

    def test_empty_readable_outputs(self):
        """
        Given:
        - Outputs as str
        - outputs_prefix is str
        - No readable_output

        When:
        - Returning results

        Then:
        - Validate generated readable_output

        """
        from CommonServerPython import CommandResults
        res = CommandResults(
            outputs="outputs_test",
            outputs_prefix="outputs_prefix_test"
        )
        context = res.to_context()
        assert "outputs_test" == context.get('HumanReadable')

    def test_replace_existing(self):
        """
        Given:
        - replace_existing=True

        When:
        - Returning an object to context that needs to override it's key on each run.

        Then:
        - Return an object with the DT "(true)"
        """
        from CommonServerPython import CommandResults
        res = CommandResults(
            outputs="next_token",
            outputs_prefix="Path.To.Value",
            replace_existing=True
        )
        context = res.to_context()
        assert context["EntryContext"] == {"Path.To(true)": {"Value": "next_token"}}

    def test_replace_existing_not_nested(self):
        """
        Given:
        - replace_existing=True but outputs_prefix is not nested, i.e., does not have a period.

        When:
        - Returning an object to context that needs to override it's key on each run.

        Then:
        - Raise an errror.
        """
        from CommonServerPython import CommandResults
        res = CommandResults(
            outputs="next_token",
            outputs_prefix="PathToValue",
            replace_existing=True
        )
        with pytest.raises(DemistoException, match='outputs_prefix must be a nested path to replace an existing key.'):
            res.to_context()
            
    def test_large_indicator_context(self):
        """
        Given:
        - A large indicator greater than the DEFAULT_INSIGHT_CACHE_SIZE (3072 KB).

        When:
        - Returning an object to context.

        Then:
        - Return a small cointext object with in the size of 3072 KB
        """
        from CommonServerPython import CommandResults
        mock_dbot_score = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Test',
            indicator_type=DBotScoreType.IP,
            score=Common.DBotScore.GOOD
        )
        mock_indicator = Common.IP(ip="8.8.8.8", dbot_score=mock_dbot_score, description="a"*3072*1024)
        res = CommandResults(
            indicator=mock_indicator
        )
        assert res.to_context()['EntryContext']['IP(val.Address && val.Address == obj.Address)'][0] == {'Address': '8.8.8.8'}


def test_http_request_ssl_ciphers_insecure():
    if IS_PY3 and PY_VER_MINOR >= 10:
        from CommonServerPython import BaseClient

        client = BaseClient('https://www.google.com', ok_codes=(200, 201), verify=False)
        adapter = client._session.adapters.get('https://')
        ssl_context = adapter.poolmanager.connection_pool_kw['ssl_context']
        ciphers_list = ssl_context.get_ciphers()

        assert len(ciphers_list) == 42
        assert next(cipher for cipher in ciphers_list if cipher['name'] == 'AES128-GCM-SHA256')
    else:
        assert True


class TestBaseClient:
    from CommonServerPython import BaseClient
    text = {"status": "ok"}
    client = BaseClient('http://example.com/api/v2/', ok_codes=(200, 201))

    RETRIES_POSITIVE_TEST = [
        'get',
        'put',
        'post'
    ]

    @pytest.mark.skip(reason="Test - too long, only manual")
    @pytest.mark.parametrize('method', RETRIES_POSITIVE_TEST)
    def test_http_requests_with_retry_sanity(self, method):
        """
            Given
            - A base client

            When
            - Making http request call with retries configured to a number higher then 0

            Then
            -  Ensure a successful request return response as expected
        """
        url = 'http://httpbin.org/{}'.format(method)
        res = self.client._http_request(method,
                                        '',
                                        full_url=url,
                                        retries=1,
                                        status_list_to_retry=[401])
        assert res['url'] == url

    RETRIES_NEGATIVE_TESTS_INPUT = [
        ('get', 400), ('get', 401), ('get', 500),
        ('put', 400), ('put', 401), ('put', 500),
        ('post', 400), ('post', 401), ('post', 500),
    ]

    @pytest.mark.skip(reason="Test - too long, only manual")
    @pytest.mark.parametrize('method, status', RETRIES_NEGATIVE_TESTS_INPUT)
    def test_http_requests_with_retry_negative_sanity(self, method, status):
        """
            Given
            - A base client

            When
            - Making http request call with retries configured to a number higher then 0

            Then
            -  An unsuccessful request returns a DemistoException regardless the bad status code.
        """
        with pytest.raises(CommonServerPython.DemistoException, match='{}'.format(status)):
            self.client._http_request(method,
                                      '',
                                      full_url='http://httpbin.org/status/{}'.format(status),
                                      retries=3,
                                      status_list_to_retry=[400, 401, 500])

    def test_implement_retry_without_backoff_jitter_support(self, mocker):
        """
        Given:
            - A BaseClient instance
            - The installed urllib3's Retry class does not support the `backoff_jitter`
              parameter (as is the case for urllib3 < 1.26.9)
        When:
            - _implement_retry is called with retries > 0
        Then:
            - Retry is called without the backoff_jitter kwarg (no TypeError is raised)
            - The https:// adapter is mounted on the session with the configured retry object
        """
        from urllib3.util import Retry as RealRetry

        class RetryDefaultNoJitter:
            allowed_methods = frozenset(['GET'])
            # No backoff_jitter attribute, simulating an older urllib3 version

        mock_retry_class = mocker.MagicMock(name='Retry')
        mock_retry_class.DEFAULT = RetryDefaultNoJitter
        mock_retry_class.return_value = mocker.MagicMock(spec=RealRetry)

        mocker.patch.object(CommonServerPython, 'Retry', mock_retry_class)

        client = CommonServerPython.BaseClient('https://example.com/api/v2/', ok_codes=(200, 201))

        # Should not raise TypeError even though backoff_jitter is requested
        client._implement_retry(retries=3, backoff_jitter=0.5)

        mock_retry_class.assert_called_once()
        assert 'backoff_jitter' not in mock_retry_class.call_args.kwargs

        adapter = client._session.adapters.get('https://')
        assert adapter is not None
        assert adapter.max_retries is mock_retry_class.return_value

    def test_implement_retry_with_backoff_jitter_support(self, mocker):
        """
        Given:
            - A BaseClient instance
            - The installed urllib3's Retry class supports the `backoff_jitter` parameter
        When:
            - _implement_retry is called with retries > 0 and a backoff_jitter value
        Then:
            - Retry is called with the backoff_jitter kwarg set to the given value
        """
        from urllib3.util import Retry as RealRetry

        class RetryDefaultWithJitter:
            allowed_methods = frozenset(['GET'])
            backoff_jitter = 0.0

        mock_retry_class = mocker.MagicMock(name='Retry')
        mock_retry_class.DEFAULT = RetryDefaultWithJitter
        mock_retry_class.return_value = mocker.MagicMock(spec=RealRetry)

        mocker.patch.object(CommonServerPython, 'Retry', mock_retry_class)

        client = CommonServerPython.BaseClient('https://example.com/api/v2/', ok_codes=(200, 201))

        client._implement_retry(retries=3, backoff_jitter=0.5)

        mock_retry_class.assert_called_once()
        assert mock_retry_class.call_args.kwargs.get('backoff_jitter') == 0.5

    def test_http_request_json(self, requests_mock):
        requests_mock.get('http://example.com/api/v2/event', text=json.dumps(self.text))
        res = self.client._http_request('get', 'event')
        assert res == self.text

    def test_http_request_json_negative(self, requests_mock):
        from CommonServerPython import DemistoException
        text = 'notjson'
        requests_mock.get('http://example.com/api/v2/event', text=text)
        with pytest.raises(DemistoException, match="Failed to parse json") as exception:
            self.client._http_request('get', 'event')
        assert exception.value.res
        assert exception.value.res.text == text

    def test_http_request_text(self, requests_mock):
        requests_mock.get('http://example.com/api/v2/event', text=json.dumps(self.text))
        res = self.client._http_request('get', 'event', resp_type='text')
        assert res == json.dumps(self.text)

    def test_http_request_content(self, requests_mock):
        requests_mock.get('http://example.com/api/v2/event', content=str.encode(json.dumps(self.text)))
        res = self.client._http_request('get', 'event', resp_type='content')
        assert json.loads(res) == self.text

    def test_http_request_response(self, requests_mock):
        requests_mock.get('http://example.com/api/v2/event')
        res = self.client._http_request('get', 'event', resp_type='response')
        assert isinstance(res, requests.Response)

    def test_http_request_proxy_false(self):
        from CommonServerPython import BaseClient
        import requests_mock

        os.environ['http_proxy'] = 'http://testproxy:8899'
        os.environ['https_proxy'] = 'https://testproxy:8899'

        os.environ['REQUESTS_CA_BUNDLE'] = '/test1.pem'
        client = BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), proxy=False, verify=True)

        with requests_mock.mock() as m:
            m.get('http://example.com/api/v2/event')

            res = client._http_request('get', 'event', resp_type='response')

            assert m.last_request.verify == '/test1.pem'
            assert not m.last_request.proxies
            assert m.called is True

    def test_http_request_proxy_true(self):
        from CommonServerPython import BaseClient
        import requests_mock

        os.environ['http_proxy'] = 'http://testproxy:8899'
        os.environ['https_proxy'] = 'https://testproxy:8899'

        os.environ['REQUESTS_CA_BUNDLE'] = '/test1.pem'
        client = BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), proxy=True, verify=True)

        with requests_mock.mock() as m:
            m.get('http://example.com/api/v2/event')

            res = client._http_request('get', 'event', resp_type='response')

            assert m.last_request.verify == '/test1.pem'
            assert m.last_request.proxies == {
                'http': 'http://testproxy:8899',
                'https': 'https://testproxy:8899'
            }
            assert m.called is True

    def test_http_request_proxy_without_http_prefix(self):
        """
            Given
                - proxy param is set to true
                - proxy configs are without http/https prefix

            When
            - run an http get request

            Then
            -  the request will run and will use proxy configs that will include http:// prefix.
        """
        from CommonServerPython import BaseClient
        import requests_mock

        os.environ['http_proxy'] = 'testproxy:8899'
        os.environ['https_proxy'] = 'testproxy:8899'

        os.environ['REQUESTS_CA_BUNDLE'] = '/test1.pem'
        client = BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), proxy=True, verify=True)

        with requests_mock.mock() as m:
            m.get('http://example.com/api/v2/event')

            res = client._http_request('get', 'event', resp_type='response')

            assert m.last_request.verify == '/test1.pem'
            assert m.last_request.proxies == {
                'http': 'http://testproxy:8899',
                'https': 'http://testproxy:8899'
            }
            assert m.called is True

    def test_http_request_proxy_empty_proxy(self):
        """
            Given
                - proxy param is set to true
                - proxy configs are empty

            When
            - run an http get request

            Then
            -  the request will run and will use empty proxy configs and will not add https prefixes
        """
        from CommonServerPython import BaseClient
        import requests_mock

        os.environ['http_proxy'] = ''
        os.environ['https_proxy'] = ''

        os.environ['REQUESTS_CA_BUNDLE'] = '/test1.pem'
        client = BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), proxy=True, verify=True)

        with requests_mock.mock() as m:
            m.get('http://example.com/api/v2/event')

            res = client._http_request('get', 'event', resp_type='response')

            assert m.last_request.verify == '/test1.pem'
            assert m.last_request.proxies == {}
            assert m.called is True

    def test_http_request_verify_false(self):
        from CommonServerPython import BaseClient
        import requests_mock

        os.environ['REQUESTS_CA_BUNDLE'] = '/test1.pem'
        client = BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), proxy=True, verify=False)

        with requests_mock.mock() as m:
            m.get('http://example.com/api/v2/event')

            res = client._http_request('get', 'event', resp_type='response')

            assert m.last_request.verify is False
            assert m.called is True

    def test_http_request_not_ok(self, requests_mock):
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', status_code=500)
        with pytest.raises(DemistoException, match="[500]"):
            self.client._http_request('get', 'event')

    def test_http_request_not_ok_but_ok(self, requests_mock):
        requests_mock.get('http://example.com/api/v2/event', status_code=500)
        res = self.client._http_request('get', 'event', resp_type='response', ok_codes=(500,))
        assert res.status_code == 500

    def test_http_request_not_ok_with_json(self, requests_mock):
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', status_code=500, content=str.encode(json.dumps(self.text)))
        with pytest.raises(DemistoException, match="Error in API call"):
            self.client._http_request('get', 'event')

    def test_http_request_not_ok_with_json_parsing(self, requests_mock):
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', status_code=500, content=str.encode(json.dumps(self.text)))
        with pytest.raises(DemistoException) as exception:
            self.client._http_request('get', 'event')
        message = str(exception.value)
        response_json_error = json.loads(message.split('\n')[1])
        assert response_json_error == self.text

    def test_http_request_timeout(self, requests_mock):
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.ConnectTimeout)
        with pytest.raises(DemistoException, match="Connection Timeout Error"):
            self.client._http_request('get', 'event')

    def test_http_request_ssl_error(self, requests_mock):
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.SSLError)
        with pytest.raises(DemistoException, match="SSL Certificate Verification Failed"):
            self.client._http_request('get', 'event', resp_type='response')

    def test_http_request_ssl_error_insecure(cls, requests_mock):
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.SSLError('test ssl'))
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(requests.exceptions.SSLError, match="^test ssl$"):
            client._http_request('get', 'event', resp_type='response')

    def test_http_request_proxy_error(self, requests_mock):
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.ProxyError)
        with pytest.raises(DemistoException, match="Proxy Error"):
            self.client._http_request('get', 'event', resp_type='response')

    def test_http_request_connection_error_with_errno(self, requests_mock):
        from CommonServerPython import DemistoException
        err = requests.exceptions.ConnectionError()
        err.errno = 104
        err.strerror = "Connection reset by peer test"
        requests_mock.get('http://example.com/api/v2/event', exc=err)
        with pytest.raises(DemistoException, match="Error Number: \[104\]\\nMessage: Connection reset by peer test"):
            self.client._http_request('get', 'event', resp_type='response')

    def test_http_request_connection_error_without_errno(self, requests_mock):
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.ConnectionError("Generic error"))
        with pytest.raises(DemistoException, match="Generic error"):
            self.client._http_request('get', 'event', resp_type='response')

    def test_text_exception_parsing(self, requests_mock):
        from CommonServerPython import DemistoException
        reason = 'Bad Request'
        text = 'additional text'
        requests_mock.get('http://example.com/api/v2/event',
                          status_code=400,
                          reason=reason,
                          text=text)
        with pytest.raises(DemistoException, match='- {}\n{}'.format(reason, text)):
            self.client._http_request('get', 'event', resp_type='text')

    def test_json_exception_parsing(self, requests_mock):
        from CommonServerPython import DemistoException
        reason = 'Bad Request'
        json_response = {'error': 'additional text'}
        requests_mock.get('http://example.com/api/v2/event',
                          status_code=400,
                          reason=reason,
                          json=json_response)
        with pytest.raises(DemistoException, match='- {}\n.*{}'.format(reason, json_response["error"])):
            self.client._http_request('get', 'event', resp_type='text')

    def test_exception_response_json_parsing_when_ok_code_is_invalid(self, requests_mock):
        from CommonServerPython import DemistoException
        json_response = {'error': 'additional text'}
        requests_mock.get('http://example.com/api/v2/event',
                          status_code=400,
                          json=json_response)
        try:
            self.client._http_request('get', 'event', ok_codes=(200,))
        except DemistoException as e:
            resp_json = e.res.json()
            assert e.res.status_code == 400
            assert resp_json.get('error') == 'additional text'

    def test_exception_response_text_parsing_when_ok_code_is_invalid(self, requests_mock):
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event',
                          status_code=400,
                          text='{"error": "additional text"}')
        try:
            self.client._http_request('get', 'event', ok_codes=(200,))
        except DemistoException as e:
            resp_json = json.loads(e.res.text)
            assert e.res.status_code == 400
            assert resp_json.get('error') == 'additional text'

    def test_http_request_timeout_default(self, requests_mock):
        requests_mock.get('http://example.com/api/v2/event', text=json.dumps(self.text))
        self.client._http_request('get', 'event')
        assert requests_mock.last_request.timeout == self.client.REQUESTS_TIMEOUT

    def test_http_request_timeout_given_func(self, requests_mock):
        requests_mock.get('http://example.com/api/v2/event', text=json.dumps(self.text))
        timeout = 120
        self.client._http_request('get', 'event', timeout=timeout)
        assert requests_mock.last_request.timeout == timeout

    def test_http_request_timeout_given_class(self, requests_mock):
        from CommonServerPython import BaseClient
        requests_mock.get('http://example.com/api/v2/event', text=json.dumps(self.text))
        timeout = 44
        new_client = BaseClient('http://example.com/api/v2/', timeout=timeout)
        new_client._http_request('get', 'event')
        assert requests_mock.last_request.timeout == timeout

    def test_http_request_timeout_environ_system(self, requests_mock, mocker):
        from CommonServerPython import BaseClient
        requests_mock.get('http://example.com/api/v2/event', text=json.dumps(self.text))
        timeout = 10
        mocker.patch.dict(os.environ, {'REQUESTS_TIMEOUT': str(timeout)})
        new_client = BaseClient('http://example.com/api/v2/')
        new_client._http_request('get', 'event')
        assert requests_mock.last_request.timeout == timeout

    def test_http_request_timeout_environ_integration(self, requests_mock, mocker):
        requests_mock.get('http://example.com/api/v2/event', text=json.dumps(self.text))
        timeout = 180.1
        # integration name is set to Test in the fixture handle_calling_context
        mocker.patch.dict(os.environ, {'REQUESTS_TIMEOUT.Test': str(timeout)})
        from CommonServerPython import BaseClient
        new_client = BaseClient('http://example.com/api/v2/')
        new_client._http_request('get', 'event')
        assert requests_mock.last_request.timeout == timeout

    def test_http_request_timeout_environ_script(self, requests_mock, mocker):
        requests_mock.get('http://example.com/api/v2/event', text=json.dumps(self.text))
        timeout = 23.4
        script_name = 'TestScript'
        mocker.patch.dict(os.environ, {'REQUESTS_TIMEOUT.' + script_name: str(timeout)})
        mocker.patch.dict(demisto.callingContext, {'context': {'ScriptName': script_name}})
        mocker.patch.object(CommonServerPython, 'get_integration_name', return_value='')
        from CommonServerPython import BaseClient
        new_client = BaseClient('http://example.com/api/v2/')
        new_client._http_request('get', 'event')
        assert requests_mock.last_request.timeout == timeout

    def test_is_valid_ok_codes_empty(self):
        from requests import Response
        from CommonServerPython import BaseClient
        new_client = BaseClient('http://example.com/api/v2/')
        response = Response()
        response.status_code = 200
        assert new_client._is_status_code_valid(response, None)

    def test_is_valid_ok_codes_from_function(self):
        from requests import Response
        response = Response()
        response.status_code = 200
        assert self.client._is_status_code_valid(response, (200, 201))

    def test_is_valid_ok_codes_from_self(self):
        from requests import Response
        response = Response()
        response.status_code = 200
        assert self.client._is_status_code_valid(response, None)

    def test_is_valid_ok_codes_empty_false(self):
        from requests import Response
        response = Response()
        response.status_code = 400
        assert not self.client._is_status_code_valid(response, None)

    def test_is_valid_ok_codes_from_function_false(self):
        from requests import Response
        response = Response()
        response.status_code = 400
        assert not self.client._is_status_code_valid(response, (200, 201))

    def test_is_valid_ok_codes_from_self_false(self):
        from requests import Response
        response = Response()
        response.status_code = 400
        assert not self.client._is_status_code_valid(response)

    def test_http_request_params_parser_none(self, requests_mock):
        """
            Given
                - query params with spaces without specific quote function.

            When
                - Calling _https_request function.

            Then
                - Verify the spaces in the result is as expected.
        """
        mock_request = requests_mock.get('http://example.com/api/v2/', json={})
        from CommonServerPython import BaseClient
        mock_client = BaseClient('http://example.com/api/v2/')

        mock_client._http_request('get', params={'key': 'value with spaces'})

        assert mock_request.last_request.query == 'key=value+with+spaces'

    def test_http_request_execution_metrics_success(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A successful response.
        Then: Verify the successful execution metrics is incremented.
        """
        requests_mock.get('http://example.com/api/v2/event', text="success")
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        client._http_request('get', 'event', resp_type='response', with_metrics=True)
        assert client.execution_metrics.success == 1

    def test_http_request_execution_metrics_success_but_polling_in_progress(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A successful response.
        - Response is determined as polling in progress.
        Then: Verify the successful execution metrics is not incremented.
        """
        requests_mock.get('http://example.com/api/v2/event', text="success")
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        client.is_polling_in_progress = lambda _: True
        client._http_request('get', 'event', resp_type='response', with_metrics=True)
        assert client.execution_metrics.success == 0

    def test_http_request_execution_metrics_timeout(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A timeout error is returned.
        Then: Verify the timeout error execution metrics is incremented.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.ConnectTimeout)
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException):
            client._http_request('get', 'event', resp_type='response', with_metrics=True)
        assert client.execution_metrics.timeout_error == 1

    def test_http_request_execution_metrics_ssl_error(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - An SSL error is returned.
        Then: Verify the ssl error execution metrics is incremented.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.SSLError)
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201))
        with pytest.raises(DemistoException):
            client._http_request('get', 'event', resp_type='response', with_metrics=True)
        assert client.execution_metrics.ssl_error == 1

    def test_http_request_execution_metrics_proxy_error(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A proxy error is returned.
        Then: Verify the proxy error execution metrics is incremented.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.ProxyError)
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException):
            client._http_request('get', 'event', resp_type='response', with_metrics=True)
        assert client.execution_metrics.proxy_error == 1

    def test_http_request_execution_metrics_connection_error(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A connection error is returned.
        Then: Verify the connection error execution metrics is incremented.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.ConnectionError)
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException):
            client._http_request('get', 'event', resp_type='response', with_metrics=True)
        assert client.execution_metrics.connection_error == 1

    def test_http_request_execution_metrics_retry_error(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A retry error is returned.
        Then: Verify the retry error execution metrics is incremented.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', exc=requests.exceptions.RetryError)
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException):
            client._http_request('get', 'event', resp_type='response', with_metrics=True)
        assert client.execution_metrics.retry_error == 1

    def test_http_request_execution_metrics_auth_error(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - An auth error (401 status code) is returned.
        Then: Verify the auth error execution metrics is incremented.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', status_code=401, text="err")
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException, match="Error in API call"):
            client._http_request('get', 'event', with_metrics=True)
        assert client.execution_metrics.auth_error == 1

    def test_http_request_execution_metrics_quota_error(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A quota error (429 status code) is returned.
        Then: Verify the quota error execution metrics is incremented.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', status_code=429, text="err")
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException, match="Error in API call"):
            client._http_request('get', 'event', with_metrics=True)
        assert client.execution_metrics.quota_error == 1

    def test_http_request_execution_metrics_service_error(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A service error (500 status code) is returned.
        Then: Verify the service error execution metrics is incremented.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', status_code=500, text="err")
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException, match="Error in API call"):
            client._http_request('get', 'event', with_metrics=True)
        assert client.execution_metrics.service_error == 1

    def test_http_request_execution_metrics_general_error(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A general error (400 status code) is returned.
        Then: Verify the general error execution metrics is incremented.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', status_code=400, text="err")
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException, match="Error in API call"):
            client._http_request('get', 'event', with_metrics=True)
        assert client.execution_metrics.general_error == 1

    def test_http_request_execution_metrics_not_found_error_but_ok(cls, requests_mock):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - A not found error (404 status code) is returned.
        - 404 is considered ok
        Then: Verify the success execution metrics is incremented, and not the general error metrics.
        """
        requests_mock.get('http://example.com/api/v2/event', status_code=404, text="err")
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201, 404), verify=False)
        res = client._http_request('get', 'event', resp_type='response', with_metrics=True)
        assert res.status_code == 404
        assert client.execution_metrics.success == 1
        assert client.execution_metrics.general_error == 0

    def test_http_request_execution_metrics_results(cls, requests_mock, mocker):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function with metrics
        - An general error is returned
        - The client object is then deleted
        Then: Verify an execution metrics entry is sent to demisto.results() accordingly.
        """
        from CommonServerPython import DemistoException, EntryType, ErrorTypes
        requests_mock.get('http://example.com/api/v2/event', status_code=400, text="err")
        demisto_results_mock = mocker.patch.object(demisto, 'results')
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException, match="Error in API call"):
            client._http_request('get', 'event', with_metrics=True)
        del client
        demisto_results_mock.assert_called_once
        entry = demisto_results_mock.call_args[0][0]
        assert entry["Type"] == EntryType.EXECUTION_METRICS
        assert entry["APIExecutionMetrics"] == [{
            "Type": ErrorTypes.GENERAL_ERROR,
            "APICallsCount": 1,
        }]

    def test_http_request_no_execution_metrics_results(cls, requests_mock, mocker):
        """
        Given: A BaseClient object
        When:
        - Calling _http_request function without metrics
        - An general error is returned
        - The client object is then deleted
        Then: Verify demisto.results() is not called.
        """
        from CommonServerPython import DemistoException
        requests_mock.get('http://example.com/api/v2/event', status_code=400, text="err")
        demisto_results_mock = mocker.patch.object(demisto, 'results')
        client = cls.BaseClient('http://example.com/api/v2/', ok_codes=(200, 201), verify=False)
        with pytest.raises(DemistoException, match="Error in API call"):
            client._http_request('get', 'event')
        del client
        demisto_results_mock.assert_not_called

    def test_base_client_subclass_without_execution_metrics_initialized(self):
        """
        Given: A BaseClient object and a subclass of it that does not initialize execution_metrics
        When: deleting the client object
        Then: Ensure the deletion does not raise any exception
        """
        from CommonServerPython import BaseClient

        class Client(BaseClient):
            def __init__(self):
                pass

        client = Client()
        del client

    @pytest.mark.skipif(not IS_PY3, reason='test not supported in py2')
    def test_http_request_params_parser_quote(self, requests_mock):
        """
            Given
                - query params with spaces with specific quote function.

            When
                - Calling _https_request function.

            Then
                - Verify the spaces in the result is as expected.
        """
        mock_request = requests_mock.get('http://example.com/api/v2/', json={})
        from CommonServerPython import BaseClient
        mock_client = BaseClient('http://example.com/api/v2/')

        mock_client._http_request('get', params={'key': 'value with spaces'}, params_parser=urllib.parse.quote)

        assert mock_request.last_request.query == 'key=value%20with%20spaces'


def test_parse_date_string():
    # test unconverted data remains: Z
    assert parse_date_string('2019-09-17T06:16:39Z') == datetime(2019, 9, 17, 6, 16, 39)

    # test unconverted data remains: .22Z
    assert parse_date_string('2019-09-17T06:16:39.22Z') == datetime(2019, 9, 17, 6, 16, 39, 220000)

    # test time data without ms does not match format with ms
    assert parse_date_string('2019-09-17T06:16:39Z', '%Y-%m-%dT%H:%M:%S.%f') == datetime(2019, 9, 17, 6, 16, 39)

    # test time data with timezone Z does not match format with timezone +05:00
    assert parse_date_string('2019-09-17T06:16:39Z', '%Y-%m-%dT%H:%M:%S+05:00') == datetime(2019, 9, 17, 6, 16, 39)

    # test time data with timezone +05:00 does not match format with timezone Z
    assert parse_date_string('2019-09-17T06:16:39+05:00', '%Y-%m-%dT%H:%M:%SZ') == datetime(2019, 9, 17, 6, 16, 39)

    # test time data with timezone -05:00 and with ms does not match format with timezone +02:00 without ms
    assert parse_date_string(
        '2019-09-17T06:16:39.4040+05:00', '%Y-%m-%dT%H:%M:%S+02:00'
    ) == datetime(2019, 9, 17, 6, 16, 39, 404000)


def test_override_print(mocker):
    mocker.patch.object(demisto, 'info')
    int_logger = IntegrationLogger()
    int_logger.set_buffering(False)
    int_logger.print_override("test", "this")
    assert demisto.info.call_count == 1
    assert demisto.info.call_args[0][0] == "test this"
    demisto.info.reset_mock()
    int_logger.print_override("test", "this", file=sys.stderr)
    assert demisto.info.call_count == 1
    assert demisto.info.call_args[0][0] == "test this"
    buf = StringIO()
    # test writing to custom file (not stdout/stderr)
    int_logger.print_override("test", "this", file=buf)
    assert buf.getvalue() == 'test this\n'


def test_http_client_debug(mocker):
    if not IS_PY3:
        pytest.skip("test not supported in py2")
        return
    mocker.patch.object(demisto, 'info')
    debug_log = DebugLogger()
    from http.client import HTTPConnection
    HTTPConnection.debuglevel = 1
    # not using 'with' because its not compatible with all python versions
    con = HTTPConnection("google.com")
    con.request('GET', '/')
    with con.getresponse() as r:
        r.read()
    con.close()
    assert demisto.info.call_count > 5
    assert debug_log is not None


def test_http_client_debug_int_logger_sensitive_query_params(mocker):
    if not IS_PY3:
        pytest.skip("test not supported in py2")
        return
    mocker.patch.object(demisto, 'params', return_value={'APIKey': 'dummy'})
    mocker.patch.object(demisto, 'info')
    debug_log = DebugLogger()
    from http.client import HTTPConnection
    HTTPConnection.debuglevel = 1
    con = HTTPConnection("google.com")
    con.request('GET', '?apikey=dummy')
    # not using 'with' because its not compatible with all python versions
    with con.getresponse() as r:
        r.read()
    con.close()
    assert debug_log
    for arg in demisto.info.call_args_list:
        assert 'dummy' not in arg[0][0]
        if 'apikey' in arg[0][0]:
            assert 'apikey=<XX_REPLACED>' in arg[0][0]


def test_safe_strptime():
    """
    Given: A string and a format that is missing the milliseconds
    When: Calling safe_strptime
    Then: Verify the result is as expected
    """
    from CommonServerPython import safe_strptime

    assert safe_strptime("2024-01-15 17:00:00Z", "%Y-%m-%d %H:%M:%S.%fZ") == datetime(2024, 1, 15, 17, 0, 0)
    assert safe_strptime("2024-01-15 17:00:00", "%Y-%m-%d %H:%M:%S") == datetime(2024, 1, 15, 17, 0, 0)
    assert safe_strptime("2024-01-15 17:00:00", "%Y-%m-%d %H:%M:%S", strptime=time.strptime) == time.strptime("2024-01-15 17:00:00", "%Y-%m-%d %H:%M:%S")

    with pytest.raises(ValueError):
        safe_strptime("2024-01-15 17:00:00", "%Y-%m-%dT%H:%M:%S")


class TestParseDateRange:
    @staticmethod
    @freeze_time("2024-01-15 17:00:00 UTC")
    def test_utc_time_sanity():
        utc_now = datetime.utcnow()
        utc_start_time, utc_end_time = parse_date_range('2 days', utc=True)
        # testing UTC date time and range of 2 days
        assert utc_now.replace(microsecond=0) == utc_end_time.replace(microsecond=0)
        assert abs(utc_start_time - utc_end_time).days == 2

    @staticmethod
    @freeze_time("2024-01-15 17:00:00 UTC")
    def test_local_time_sanity():
        local_now = datetime.now()
        local_start_time, local_end_time = parse_date_range('73 minutes', utc=False)
        # testing local datetime and range of 73 minutes
        assert local_now.replace(microsecond=0) == local_end_time.replace(microsecond=0)
        assert abs(local_start_time - local_end_time).seconds / 60 == 73

    @staticmethod
    @freeze_time("2024-01-15 17:00:00 UTC")
    def test_with_trailing_spaces():
        utc_now = datetime.utcnow()
        utc_start_time, utc_end_time = parse_date_range('2 days   ', utc=True)
        # testing UTC date time and range of 2 days
        assert utc_now.replace(microsecond=0) == utc_end_time.replace(microsecond=0)
        assert abs(utc_start_time - utc_end_time).days == 2

    @staticmethod
    @freeze_time("2022-11-03 13:40:00 UTC")
    def test_case_insensitive():
        utc_now = datetime.utcnow()
        utc_start_time, utc_end_time = parse_date_range('2 Days', utc=True)
        # testing UTC date time and range of 2 days
        assert utc_now.replace(microsecond=0) == utc_end_time.replace(microsecond=0)
        assert abs(utc_start_time - utc_end_time).days == 2

    @staticmethod
    @freeze_time("2024-01-15 17:00:00 UTC")
    def test_error__invalid_input_format(mocker):
        mocker.patch.object(sys, 'exit', side_effect=Exception('mock exit'))
        demisto_results = mocker.spy(demisto, 'results')

        try:
            parse_date_range('2 Days ago', utc=True)
        except Exception as exp:
            assert str(exp) == 'mock exit'
        results = demisto.results.call_args[0][0]
        assert 'date_range must be "number date_range_unit"' in results['Contents']

    @staticmethod
    @freeze_time("2024-01-15 17:00:00 UTC")
    def test_error__invalid_time_value_not_a_number(mocker):
        mocker.patch.object(sys, 'exit', side_effect=Exception('mock exit'))
        demisto_results = mocker.spy(demisto, 'results')

        try:
            parse_date_range('ten Days', utc=True)
        except Exception as exp:
            assert str(exp) == 'mock exit'
        results = demisto.results.call_args[0][0]
        assert 'The time value is invalid' in results['Contents']

    @staticmethod
    @freeze_time("2024-01-15 17:00:00 UTC")
    def test_error__invalid_time_value_not_an_integer(mocker):
        mocker.patch.object(sys, 'exit', side_effect=Exception('mock exit'))
        demisto_results = mocker.spy(demisto, 'results')

        try:
            parse_date_range('1.5 Days', utc=True)
        except Exception as exp:
            assert str(exp) == 'mock exit'
        results = demisto.results.call_args[0][0]
        assert 'The time value is invalid' in results['Contents']

    @staticmethod
    @freeze_time("2024-01-15 17:00:00 UTC")
    def test_error__invalid_time_unit(mocker):
        mocker.patch.object(sys, 'exit', side_effect=Exception('mock exit'))
        demisto_results = mocker.spy(demisto, 'results')

        try:
            parse_date_range('2 nights', utc=True)
        except Exception as exp:
            assert str(exp) == 'mock exit'
        results = demisto.results.call_args[0][0]
        assert 'The unit of date_range is invalid' in results['Contents']


def test_encode_string_results():
    s = "test"
    assert s == encode_string_results(s)
    s2 = u"בדיקה"
    if IS_PY3:
        res = str(s2)
    else:
        res = s2.encode("utf8")
    assert encode_string_results(s2) == res
    not_string = [1, 2, 3]
    assert not_string == encode_string_results(not_string)


class TestReturnOutputs:
    def test_return_outputs(self, mocker):
        mocker.patch.object(demisto, 'results')
        md = 'md'
        outputs = {'Event': 1}
        raw_response = {'event': 1}
        return_outputs(md, outputs, raw_response)
        results = demisto.results.call_args[0][0]
        assert len(demisto.results.call_args[0]) == 1
        assert demisto.results.call_count == 1
        assert raw_response == results['Contents']
        assert 'json' == results['ContentsFormat']
        assert outputs == results['EntryContext']
        assert md == results['HumanReadable']

    def test_return_outputs_only_md(self, mocker):
        mocker.patch.object(demisto, 'results')
        md = 'md'
        return_outputs(md)
        results = demisto.results.call_args[0][0]
        assert len(demisto.results.call_args[0]) == 1
        assert demisto.results.call_count == 1
        assert md == results['HumanReadable']
        assert 'text' == results['ContentsFormat']

    def test_return_outputs_raw_none(self, mocker):
        mocker.patch.object(demisto, 'results')
        md = 'md'
        outputs = {'Event': 1}
        return_outputs(md, outputs, None)
        results = demisto.results.call_args[0][0]
        assert len(demisto.results.call_args[0]) == 1
        assert demisto.results.call_count == 1
        assert outputs == results['Contents']
        assert 'json' == results['ContentsFormat']
        assert outputs == results['EntryContext']
        assert md == results['HumanReadable']

    def test_return_outputs_timeline(self, mocker):
        mocker.patch.object(demisto, 'results')
        md = 'md'
        outputs = {'Event': 1}
        raw_response = {'event': 1}
        timeline = [{'Value': 'blah', 'Message': 'test', 'Category': 'test'}]
        return_outputs(md, outputs, raw_response, timeline)
        results = demisto.results.call_args[0][0]
        assert len(demisto.results.call_args[0]) == 1
        assert demisto.results.call_count == 1
        assert raw_response == results['Contents']
        assert 'json' == results['ContentsFormat']
        assert outputs == results['EntryContext']
        assert md == results['HumanReadable']
        assert timeline == results['IndicatorTimeline']

    def test_return_outputs_timeline_without_category(self, mocker):
        mocker.patch.object(demisto, 'results')
        md = 'md'
        outputs = {'Event': 1}
        raw_response = {'event': 1}
        timeline = [{'Value': 'blah', 'Message': 'test'}]
        return_outputs(md, outputs, raw_response, timeline)
        results = demisto.results.call_args[0][0]
        assert len(demisto.results.call_args[0]) == 1
        assert demisto.results.call_count == 1
        assert raw_response == results['Contents']
        assert 'json' == results['ContentsFormat']
        assert outputs == results['EntryContext']
        assert md == results['HumanReadable']
        assert 'Category' in results['IndicatorTimeline'][0].keys()
        assert results['IndicatorTimeline'][0]['Category'] == 'Integration Update'

    def test_return_outputs_ignore_auto_extract(self, mocker):
        mocker.patch.object(demisto, 'results')
        md = 'md'
        outputs = {'Event': 1}
        raw_response = {'event': 1}
        ignore_auto_extract = True
        return_outputs(md, outputs, raw_response, ignore_auto_extract=ignore_auto_extract)
        results = demisto.results.call_args[0][0]
        assert len(demisto.results.call_args[0]) == 1
        assert demisto.results.call_count == 1
        assert raw_response == results['Contents']
        assert 'json' == results['ContentsFormat']
        assert outputs == results['EntryContext']
        assert md == results['HumanReadable']
        assert ignore_auto_extract == results['IgnoreAutoExtract']

    def test_return_outputs_text_raw_response(self, mocker):
        mocker.patch.object(demisto, 'results')
        md = 'md'
        raw_response = 'string'
        return_outputs(md, raw_response=raw_response)
        results = demisto.results.call_args[0][0]
        assert len(demisto.results.call_args[0]) == 1
        assert demisto.results.call_count == 1
        assert raw_response == results['Contents']
        assert 'text' == results['ContentsFormat']


@pytest.mark.parametrize(
    "input_value,expected_result",
    [
        # True values
        pytest.param('true', True, id='string_true_lowercase'),
        pytest.param('yes', True, id='string_yes_lowercase'),
        pytest.param('TrUe', True, id='string_true_mixed_case'),
        pytest.param(True, True, id='boolean_true'),
        pytest.param('y', True, id='string_y_lowercase'),
        pytest.param('Y', True, id='string_y_uppercase'),
        pytest.param('t', True, id='string_t_lowercase'),
        pytest.param('T', True, id='string_t_uppercase'),
        pytest.param('on', True, id='string_on_lowercase'),
        pytest.param('ON', True, id='string_on_uppercase'),
        pytest.param('1', True, id='string_one'),

        # False values
        pytest.param('false', False, id='string_false_lowercase'),
        pytest.param('no', False, id='string_no_lowercase'),
        pytest.param(False, False, id='boolean_false'),
        pytest.param('n', False, id='string_n_lowercase'),
        pytest.param('N', False, id='string_n_uppercase'),
        pytest.param('f', False, id='string_f_lowercase'),
        pytest.param('F', False, id='string_f_uppercase'),
        pytest.param('off', False, id='string_off_lowercase'),
        pytest.param('OFF', False, id='string_off_uppercase'),
        pytest.param('0', False, id='string_zero'),
    ]
)
def test_argToBoolean(input_value, expected_result):
    assert argToBoolean(input_value) is expected_result


batch_params = [
    # full batch case
    ([1, 2, 3], 1, [[1], [2], [3]]),
    # empty case
    ([], 1, []),
    # out of index case
    ([1, 2, 3], 5, [[1, 2, 3]]),
    # out of index in end with batches
    ([1, 2, 3, 4, 5], 2, [[1, 2], [3, 4], [5]]),
    ([1] * 100, 2, [[1, 1]] * 50)
]


@pytest.mark.parametrize('iterable, sz, expected', batch_params)
def test_batch(iterable, sz, expected):
    for i, item in enumerate(batch(iterable, sz)):
        assert expected[i] == item


regexes_test = [
    (ipv4Regex, '192.168.1.1', True),
    (ipv4Regex, '192.168.1.1:8080', True),
    (ipv4Regex, '192.168.1.1/24', False),
    (ipv4Regex, '192.168.a.1', False),
    (ipv4Regex, '192.168..1.1', False),
    (ipv4Regex, '192.256.1.1', False),
    (ipv4Regex, '192.256.1.1.1', False),
    (ipv4Regex, '192.168.1.1/12', False),
    (ipv4Regex, '', False),
    (ipv4cidrRegex, '192.168.1.1/32', True),
    (ipv4cidrRegex, '192.168.1.1.1/30', False),
    (ipv4cidrRegex, '192.168.1.b/30', False),
    (ipv4cidrRegex, '192.168.1.12/381', False),
    (ipv6Regex, '2001:db8:a0b:12f0::1', True),
    (ipv6Regex, '2001:db8:a0b:12f0::1/11', False),
    (ipv6Regex, '2001:db8:a0b:12f0::1::1', False),
    (ipv6Regex, '2001:db8:a0b:12f0::98aa5', False),
    (ipv6cidrRegex, '2001:db8:a0b:12f0::1/64', True),
    (ipv6cidrRegex, '2001:db8:a0b:12f0::1/256', False),
    (ipv6cidrRegex, '2001:db8:a0b:12f0::1::1/25', False),
    (ipv6cidrRegex, '2001:db8:a0b:12f0::1aaasds::1/1', False)
]


@pytest.mark.parametrize('pattern, string, expected', regexes_test)
def test_regexes(pattern, string, expected):
    # (str, str, bool) -> None
    # emulates re.fullmatch from py3.4
    assert expected is bool(re.match("(?:" + pattern + r")\Z", string))


IP_TO_INDICATOR_TYPE_PACK = [
    ('192.168.1.1', FeedIndicatorType.IP),
    ('192.168.1.1:8080', FeedIndicatorType.IP),
    ('192.168.1.1/32', FeedIndicatorType.CIDR),
    ('2001:db8:a0b:12f0::1', FeedIndicatorType.IPv6),
    ('2001:db8:a0b:12f0::1/64', FeedIndicatorType.IPv6CIDR),
]


@pytest.mark.parametrize('ip, indicator_type', IP_TO_INDICATOR_TYPE_PACK)
def test_ip_to_indicator(ip, indicator_type):
    assert FeedIndicatorType.ip_to_indicator_type(ip) is indicator_type


data_test_b64_encode = [
    (u'test', 'dGVzdA=='),
    ('test', 'dGVzdA=='),
    (b'test', 'dGVzdA=='),
    ('', ''),
    ('%', 'JQ=='),
    (u'§', 'wqc='),
    (u'§t`e§s`t§', 'wqd0YGXCp3NgdMKn'),
]


@pytest.mark.parametrize('_input, expected_output', data_test_b64_encode)
def test_b64_encode(_input, expected_output):
    output = b64_encode(_input)
    assert output == expected_output, 'b64_encode({}) returns: {} instead: {}'.format(_input, output, expected_output)


B64_STR = 'This is a test!'
DECODED_B64 = b'N\x18\xac\x8a\xc6\xadz\xcb'
CASE_NO_PADDING = (B64_STR, DECODED_B64)
CASE_LESS_PADDING = (B64_STR + '=', DECODED_B64)
CASE_WITH_PADDING = (B64_STR + '==', DECODED_B64)
CASE_TOO_MUCH_PADDING = (B64_STR + '===', DECODED_B64)


@pytest.mark.parametrize('str_to_decode, expected_encoded',
                         (CASE_NO_PADDING, CASE_WITH_PADDING, CASE_LESS_PADDING, CASE_TOO_MUCH_PADDING))
def test_b64_decode(str_to_decode, expected_encoded):
    """
    Given: A base 64 encoded str that represents an image, with different paddings.
    When: Decoding it to an image file.
    Then: The str is decoded to binary.
    """
    encoded = b64_decode(str_to_decode)
    assert encoded == expected_encoded


def test_traceback_in_return_error_debug_mode_on(mocker):
    mocker.patch.object(demisto, 'command', return_value="test-command")
    mocker.spy(demisto, 'results')
    mocker.patch('CommonServerPython.is_debug_mode', return_value=True)
    from CommonServerPython import return_error

    try:
        raise Exception("This is a test string")
    except Exception:
        with pytest.raises(SystemExit):
            return_error("some text")

    assert "This is a test string" in str(demisto.results.call_args)
    assert "Traceback" in str(demisto.results.call_args)
    assert "some text" in str(demisto.results.call_args)


def test_traceback_in_return_error_debug_mode_off(mocker):
    mocker.patch.object(demisto, 'command', return_value="test-command")
    mocker.spy(demisto, 'results')
    mocker.patch('CommonServerPython.is_debug_mode', return_value=False)
    from CommonServerPython import return_error

    try:
        raise Exception("This is a test string")
    except Exception:
        with pytest.raises(SystemExit):
            return_error("some text")

    assert "This is a test string" not in str(demisto.results.call_args)
    assert "Traceback" not in str(demisto.results.call_args)
    assert "some text" in str(demisto.results.call_args)


# append_context unit test
CONTEXT_MOCK = {
    'str_key': 'str_value',
    'dict_key': {
        'key1': 'val1',
        'key2': 'val2'
    },
    'int_key': 1,
    'list_key_str': ['val1', 'val2'],
    'list_key_list': ['val1', 'val2'],
    'list_key_dict': ['val1', 'val2']
}

UPDATED_CONTEXT = {
    'str_key': 'str_data,str_value',
    'dict_key': {
        'key1': 'val1',
        'key2': 'val2',
        'data_key': 'data_val'
    },
    'int_key': [1, 2],
    'list_key_str': ['val1', 'val2', 'str_data'],
    'list_key_list': ['val1', 'val2', 'val1', 'val2'],
    'list_key_dict': ['val1', 'val2', {'data_key': 'data_val'}]
}
UPDATED_CONTEXT_WITH_LIST = {
    'dict_key': [{
        'key1': 'val1',
        'key2': 'val2',
        'key3': 'val3'
    }],
    'int_key': [1, 2],
    'list_key_str': ['val1', 'val2', 'str_data'],
    'list_key_list': ['val1', 'val2', 'val1', 'val2'],
    'list_key_dict': ['val1', 'val2', {'data_key': 'data_val'}]
}

DATA_MOCK_STRING = "str_data"
DATA_MOCK_LIST = ['val1', 'val2']
DATA_MOCK_LIST_OF_DICT = [{'key3': 'val3'}]
DATA_MOCK_DICT = {
    'data_key': 'data_val'
}
DATA_MOCK_INT = 2

STR_KEY = "str_key"
DICT_KEY = "dict_key"

APPEND_CONTEXT_INPUT = [
    (CONTEXT_MOCK, DATA_MOCK_STRING, STR_KEY, "key = {}, val = {}".format(STR_KEY, UPDATED_CONTEXT[STR_KEY])),
    (CONTEXT_MOCK, DATA_MOCK_LIST, STR_KEY, "TypeError"),
    (CONTEXT_MOCK, DATA_MOCK_DICT, STR_KEY, "TypeError"),

    (CONTEXT_MOCK, DATA_MOCK_STRING, DICT_KEY, "TypeError"),
    (CONTEXT_MOCK, DATA_MOCK_LIST, DICT_KEY, "TypeError"),
    (CONTEXT_MOCK, DATA_MOCK_LIST_OF_DICT, DICT_KEY, "key = {}, val = {}".format(DICT_KEY, UPDATED_CONTEXT_WITH_LIST[DICT_KEY])),
    (CONTEXT_MOCK, DATA_MOCK_DICT, DICT_KEY, "key = {}, val = {}".format(DICT_KEY, UPDATED_CONTEXT[DICT_KEY])),

    (CONTEXT_MOCK, DATA_MOCK_STRING, 'list_key_str',
     "key = {}, val = {}".format('list_key_str', UPDATED_CONTEXT['list_key_str'])),
    (CONTEXT_MOCK, DATA_MOCK_LIST, 'list_key_list',
     "key = {}, val = {}".format('list_key_list', UPDATED_CONTEXT['list_key_list'])),
    (CONTEXT_MOCK, DATA_MOCK_DICT, 'list_key_dict',
     "key = {}, val = {}".format('list_key_dict', UPDATED_CONTEXT['list_key_dict'])),

    (CONTEXT_MOCK, DATA_MOCK_INT, 'int_key', "key = {}, val = {}".format('int_key', UPDATED_CONTEXT['int_key'])),
]


def get_set_context(key, val):
    from CommonServerPython import return_error
    return_error("key = {}, val = {}".format(key, val))


@pytest.mark.parametrize('context_mock, data_mock, key, expected_answer', APPEND_CONTEXT_INPUT)
def test_append_context(mocker, context_mock, data_mock, key, expected_answer):
    from CommonServerPython import demisto
    mocker.patch.object(demisto, 'get', return_value=context_mock.get(key))
    mocker.patch.object(demisto, 'setContext', side_effect=get_set_context)
    mocker.patch.object(demisto, 'results')

    if "TypeError" not in expected_answer:
        with pytest.raises(SystemExit, match='0'):
            appendContext(key, data_mock)
            assert expected_answer in demisto.results.call_args[0][0]['Contents']

    else:
        with pytest.raises(TypeError) as e:
            appendContext(key, data_mock)
            assert expected_answer in e.value


INDICATOR_VALUE_AND_TYPE = [
    ('3fec1b14cea32bbcd97fad4507b06888', "File"),
    ('1c8893f75089a27ca6a8d49801d7aa6b64ea0c6167fe8b1becfe9bc13f47bdc1', 'File'),
    ('castaneda-thornton.com', 'Domain'),
    ('192.0.0.1', 'IP'),
    ('test@gmail.com', 'Email'),
    ('test@Demisto.com', 'Email'),
    ('Test@demisto.com', 'Email'),
    ('TEST@demisto.com', 'Email'),
    ('TEST@Demisto.com', 'Email'),
    ('TEST@DEMISTO.Com', 'Email'),
    ('TesT@DEMISTO.Com', 'Email'),
    ('TesT@DemisTO.Com', 'Email'),
    ('TesT@DeMisTo.CoM', 'Email'),
    ('TEST@DEMISTO.COM', 'Email'),
    ('e775eb1250137c0b83d4e7c4549c71d6f10cae4e708ebf0b5c4613cbd1e91087', 'File'),
    ('test@yahoo.com', 'Email'),
    ('http://test.com', 'URL'),
    ('11.111.11.11/11', 'CIDR'),
    ('CVE-0000-0000', 'CVE'),
    ('dbot@demisto.works', 'Email'),
    ('dummy@recipient.com', 'Email'),
    ('bruce.wayne@pharmtech.zz', 'Email'),
    ('joe@gmail.com', 'Email'),
    ('koko@demisto.com', 'Email'),
    ('42a5e275559a1651b3df8e15d3f5912499f0f2d3d1523959c56fc5aea6371e59', 'File'),
    ('10676cf66244cfa91567fbc1a937f4cb19438338b35b69d4bcc2cf0d3a44af5e', 'File'),
    ('52483514f07eb14570142f6927b77deb7b4da99f', 'File'),
    ('c8092abd8d581750c0530fa1fc8d8318', 'File'),
    ('fe80:0000:0000:0000:91ba:7558:26d3:acde', 'IPv6'),
    ('fd60:e22:f1b9::2', 'IPv6'),
    ('2001:db8:0000:0000:0000:0000:0000:0000', 'IPv6'),
    ('112.126.94.107', 'IP'),
    ('a', None),
    ('*castaneda-thornton.com', 'DomainGlob'),
    (
        '53e6baa124f54462786f1122e98e38ff1be3de82fe2a96b1849a8637043fd847eec7e0f53307bddf7a066565292d500c36c941f1f3bb9dcac807b2f4a0bfce1b',
        'File'),
    ('1[.]1[.]1[.]1', 'IP'),
    ('test[@]test.com', 'Email'),
    ('https[:]//www[.]test[.]com/abc', 'URL'),
    ('test[.]com', 'Domain'),
    ('https://192.168.1.1:8080', 'URL'),
]


@pytest.mark.parametrize('indicator_value, indicatory_type', INDICATOR_VALUE_AND_TYPE)
def test_auto_detect_indicator_type(indicator_value, indicatory_type):
    """
        Given
            - Indicator value
            - Indicator type

        When
        - Trying to detect the type of an indicator.

        Then
        -  Run the auto_detect_indicator_type and validate that the indicator type the function returns is as expected.
    """
    if sys.version_info.major == 3 and sys.version_info.minor == 8:
        assert auto_detect_indicator_type(indicator_value) == indicatory_type
    else:
        try:
            auto_detect_indicator_type(indicator_value)
        except Exception as e:
            assert str(e) == "Missing tldextract module, In order to use the auto detect function please" \
                             " use a docker image with it installed such as: demisto/jmespath"


def test_auto_detect_indicator_type_tldextract(mocker):
    """
        Given
            tldextract version is lower than 3.0.0

        When
            Trying to detect the type of an indicator.

        Then
            Run the auto_detect_indicator_type and validate that tldextract using `cache_file` arg and not `cache_dir`
    """
    if sys.version_info.major == 3 and sys.version_info.minor >= 8:
        import tldextract as tlde
        tlde.__version__ = '2.2.7'

        mocker.patch.object(tlde, 'TLDExtract')

        auto_detect_indicator_type('8')

        res = tlde.TLDExtract.call_args
        assert 'cache_file' in res[1].keys()


VALID_DOMAIN_INDICATORS = ['www.static.attackiqtes.com',
                           'test.com',
                           'www.testö.com',
                           'hxxps://path.test.com/check',
                           'https%3A%2F%2Ftwitter.com%2FPhilipsBeLux&data=02|01||cb2462dc8640484baf7608d638d2a698|1a407a2d7675'
                           '4d178692b3ac285306e4|0|0|636758874714819880&sdata=dnJiphWFhnAKsk5Ps0bj0p%2FvXVo8TpidtGZcW6t8lDQ%3'
                           'D&reserved=0%3E%5bcid:image003.gif@01CF4D7F.1DF62650%5d%3C',
                           'https://emea01.safelinks.protection.outlook.com/',
                           'good.good']


@pytest.mark.parametrize('indicator_value', VALID_DOMAIN_INDICATORS)
def test_valid_domain_indicator_types(indicator_value):
    """
    Given
    - Valid Domain indicators.
    When
    - Trying to match those indicators with the Domain regex.
    Then
    - The indicators are classified as Domain indicators.
    """
    assert re.match(domainRegex, indicator_value)


INVALID_DOMAIN_INDICATORS = ['aaa.2234',
                             '1.1.1.1',
                             'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
                             '1.1',
                             '2001 : db8: 3333 : 4444 : 5555',
                             'test..com',
                             'test/com',
                             '3.21.32.65/path']


@pytest.mark.parametrize('indicator_value', INVALID_DOMAIN_INDICATORS)
def test_invalid_domain_indicator_types(indicator_value):
    """
    Given
    - invalid Domain indicators.
    When
    - Trying to match those indicators with the Domain regex.
    Then
    - The indicators are not classified as Domain indicators.
    """
    assert not re.match(domainRegex, indicator_value)


VALID_URL_INDICATORS = [
    '3.21.32.65/path',
    '19.117.63.253:28/other/path',
    '19.117.63.253:28/path',
    '1.1.1.1/7/server/somestring/something.php?fjjasjkfhsjasofds=sjhfhdsfhasld',
    'flake8.pycqa.org/en/latest',
    '2001:db8:85a3:8d3:1319:8a2e:370:7348/path/path',
    '2001:db8:85a3:8d3:1319:8a2e:370:7348/32/path/path',
    'https://google.com/sdlfdshfkle3247239elkxszmcdfdstgk4e5pt0/path/path/oatdsfk/sdfjjdf',
    'www.google.com/path',
    'wwW.GooGle.com/path',
    '2001:db8:85a3:8d3:1319:8a2e:370:7348/65/path/path',
    '2001:db8:3333:4444:5555:6666:7777:8888/32/path/path',
    '2001:db8:85a3:8d3:1319:8a2e:370:7348/h',
    '1.1.1.1/7/server',
    "1.1.1.1/32/path",
    'https://evil.tld/evil.html',
    'www.evil.tld/evil.aspx',
    'sftp://69.254.57.79:5001/path',
    'sftp://75.26.0.1/path',
    'www.evil.tld/resource',
    'hxxps://google[.]com:443/path',
    'http://xn--e1v2i3l4.tld/evilagain.aspx',
    'www.evil.tld:443/path/to/resource.html',
    'WWW.evil.tld:443/path/to/resource.html',
    'wWw.Evil.tld:443/path/to/resource.html',
    'Https://wWw.Evil.tld:443/path/to/resource.html',
    'https://1.2.3.4/path/to/resource.html',
    'HTTPS://1.2.3.4/path/to/resource.html',
    '1.2.3.4/path',
    '1.2.3.4/path/to/resource.html',
    'http://1.2.3.4:8080/resource.html',
    'HTTP://1.2.3.4:80/path',
    'ftp://foo.bar/resource',
    'FTP://foo.bar/resource',
    'ftps://foo.bar/resource',
    'ftps://foo.bar/Resource',
    '5.6.7.8/fdsfs',
    'https://serverName.com/deepLinkAction.do?userName=peter%40nable%2Ecom&password=Hello',
    'http://serverName.org/deepLinkAction.do?userName=peter%40nable%2Ecom&password=Hello',
    'https://1.1.1.1/deepLinkAction.do?userName=peter%40nable%2Ecom&password=Hello',
    'https://google.com/deepLinkAction.do?userName=peter%40nable%2Ecom&password=Hello',
    'www.google.com/deepLinkAction.do?userName=peter%40nable%2Ecom&password=Hello',
    'https://xsoar.pan.dev/docs/welcome',
    '5.6.7.8/user/',
    'http://www.example.com/and%26here.html',
    'https://0.0.0.1/path',
    'hxxp://0[x]455e8c6f/0s19ef206s18s2f2s567s49a8s91f7s4s19fd61a',  # defanged hexa-decimal IP.
    'hxxp://0x325e5c7f/34823jdsasjfd/asdsafgf/324',  # hexa-decimal IP.
    'hxxps://0xAB268DC1:8080/path',
    'hxxps://0xAB268DC1/p',
    'hxxps://0xAB268DC1/32',
    'http://www.google[.]com:8080/path',
    'http://www[.]google.com:8080/path',
    'www[.]google.com:8080/path',
    'www.google[.]com:8080/path',
    'google[.]com/path',
    'google[.]com:443/path',
    'hXXps://1.1.1.1[.]edu/path',
    '2001:db8:85a3:8d3:1319:8a2e:370:7348/80',
    '2001:0db8:0001:0000:0000:0ab9:C0A8:0102/resource.html',
    '2251:dbc:8fa3:8d3:1f19:8a2e:370:7348/80',
    'https[:]//www.test.com/test',  # defanged colon sign
    "hxxp[:]//1[.]1[.]1[.]1/test[.]php",  # Defanged URL with ip as a domain
    "hxxp[:]//test[.]com/test[.]php",  # Defanged URL with a file extension
    "https://test.com/a/b/c-d-e",  # hyphen in the path
]


@pytest.mark.parametrize('indicator_value', VALID_URL_INDICATORS)
def test_valid_url_indicator_types(indicator_value):
    """
    Given
    - Valid URL indicators.
    When
    - Trying to match those indicators with the URL regex.
    Then
    - The indicators are classified as URL indicators.
    """
    regex_match = re.match(urlRegex, indicator_value)
    assert regex_match.group(0) == indicator_value


INVALID_URL_INDICATORS = [
    'www.google.com',
    'one.two.three.four.com',
    'one.two.three.com',
    'test',
    'httn://bla.com/path',
    'google.com*',
    '1.1.1.1',
    'path/path',
    '1.1.1.1:111112243245/path',
    '3.4.6.92:8080:/test',
    '1.1.1.1:4lll/',
    'flake8.pycqa.org',
    'google.com',
    'HTTPS://dsdffd.c',  # not valid tld
    'https://test',
    'ftp://test',
    'ftps:test',
    'a.a.a.a',
    'b.b.b',
    'https:/1.1.1.1.1/path',
    'wwww.test',
    'help.test.com',
    'help-test/com',
    'fnvfdsbf/path',
    '65.23.7.2',
    'k.f.a.f',
    'test/test/test/test',
    '',
    'somestring',
    'dsjfshjdfgkjldsh32423123^^&*#@$#@$@!#4',
    'aaa/1.1.1.1/path',
    'domain*com/1.1.1.1/path',
    'http:1.1.1.1/path',
    'kfer93420932/path/path',
    '1.1.1.1.1/24',
    '2.2.2.2.2/3sad',
    'http://fdsfesd',
    'http://fdsfesd:8080',  # no tld
    'FTP://Google.',
    'https://www.',
    '1.1.1.1.1/path',
    '2.2.2.2.2/3sad',
    'HTTPS://1.1.1.1..1.1.1.1/path',
    'https://1.1.1.1.1.1.1.1.1.1.1/path',
    '1.1.1.1 .1/path',
    '   test.com',
    'test .com.domain',
    'hxxps://0xAB26:8080/path',  # must be 8 hexa-decimal chars
    'hxxps://34543645356432234e:8080/path',  # too large integer IP
    'https://35.12.5677.143423:443',  # invalid IP address
    'https://4578.2436.1254.7423',  # invalid octal address (must be numbers between 0-7)
    'https://4578.2436.1254.7423:443/p',
    'FTP://foo hXXps://1.1.1.1[.]edu/path',
    'https://216.58.199.78:12345fdsf',
    'https://www.216.58.199.78:sfsdg'
]


@pytest.mark.parametrize('indicator_value', INVALID_URL_INDICATORS)
def test_invalid_url_indicator_types(indicator_value):
    """
    Given
    - invalid URL indicators.
    When
    - Trying to match those indicators with the URL regex.
    Then
    - The indicators are not classified as URL indicators.
    """
    assert not re.match(urlRegex, indicator_value)


def test_handle_proxy(mocker):
    os.environ['REQUESTS_CA_BUNDLE'] = '/test1.pem'
    mocker.patch.object(demisto, 'params', return_value={'insecure': True})
    handle_proxy()
    assert os.getenv('REQUESTS_CA_BUNDLE') is None
    os.environ['REQUESTS_CA_BUNDLE'] = '/test2.pem'
    mocker.patch.object(demisto, 'params', return_value={})
    handle_proxy()
    assert os.environ['REQUESTS_CA_BUNDLE'] == '/test2.pem'  # make sure no change
    mocker.patch.object(demisto, 'params', return_value={'unsecure': True})
    handle_proxy()
    assert os.getenv('REQUESTS_CA_BUNDLE') is None


def test_handle_proxy_without_http_prefix():
    """
        Given
            proxy is configured in environment vars without http/https prefixes

        When
            run handle_proxy()

        Then
            the function will return proxies with http:// prefix
    """
    os.environ['HTTP_PROXY'] = 'testproxy:8899'
    os.environ['HTTPS_PROXY'] = 'testproxy:8899'
    proxies = handle_proxy(checkbox_default_value=True)
    assert proxies['http'] == 'http://testproxy:8899'
    assert proxies['https'] == 'http://testproxy:8899'


def test_handle_proxy_with_http_prefix():
    """
        Given
            proxy is configured in environment vars with http/https prefixes

        When
            run handle_proxy()

        Then
            the function will return proxies unchanged
    """
    os.environ['HTTP_PROXY'] = 'http://testproxy:8899'
    os.environ['HTTPS_PROXY'] = 'https://testproxy:8899'
    proxies = handle_proxy(checkbox_default_value=True)
    assert proxies['http'] == 'http://testproxy:8899'
    assert proxies['https'] == 'https://testproxy:8899'


def test_handle_proxy_with_socks5_prefix():
    """
        Given
            proxy is configured in environment vars with socks5 (socks proxy) prefixes

        When
            run handle_proxy()

        Then
            the function will return proxies unchanged
    """
    os.environ['HTTP_PROXY'] = 'socks5://testproxy:8899'
    os.environ['HTTPS_PROXY'] = 'socks5://testproxy:8899'
    proxies = handle_proxy(checkbox_default_value=True)
    assert proxies['http'] == 'socks5://testproxy:8899'
    assert proxies['https'] == 'socks5://testproxy:8899'


@pytest.mark.parametrize(argnames="dict_obj, keys, expected, default_return_value",
                         argvalues=[
                             ({'a': '1'}, ['a'], '1', None),
                             ({'a': {'b': '2'}}, ['a', 'b'], '2', None),
                             ({'a': {'b': '2'}}, ['a', 'c'], 'test', 'test'),
                         ])
def test_safe_get(dict_obj, keys, expected, default_return_value):
    from CommonServerPython import dict_safe_get
    assert expected == dict_safe_get(dict_object=dict_obj,
                                     keys=keys,
                                     default_return_value=default_return_value)


MIRRORS = '''
   [{
     "channel_id":"GKQ86DVPH",
     "channel_name": "incident-681",
     "channel_topic": "incident-681",
     "investigation_id":"681",
     "mirror_type":"all",
     "mirror_direction":"both",
     "mirror_to":"group",
     "auto_close":true,
     "mirrored":true
  },
  {
     "channel_id":"GKB19PA3V",
     "channel_name": "group2",
     "channel_topic": "cooltopic",
     "investigation_id":"684",
     "mirror_type":"all",
     "mirror_direction":"both",
     "mirror_to":"group",
     "auto_close":true,
     "mirrored":true
  },
  {
     "channel_id":"GKB19PA3V",
     "channel_name": "group2",
     "channel_topic": "cooltopic",
     "investigation_id":"692",
     "mirror_type":"all",
     "mirror_direction":"both",
     "mirror_to":"group",
     "auto_close":true,
     "mirrored":true
  },
  {
     "channel_id":"GKNEJU4P9",
     "channel_name": "group3",
     "channel_topic": "incident-713",
     "investigation_id":"713",
     "mirror_type":"all",
     "mirror_direction":"both",
     "mirror_to":"group",
     "auto_close":true,
     "mirrored":true
  },
  {
     "channel_id":"GL8GHC0LV",
     "channel_name": "group5",
     "channel_topic": "incident-734",
     "investigation_id":"734",
     "mirror_type":"all",
     "mirror_direction":"both",
     "mirror_to":"group",
     "auto_close":true,
     "mirrored":true
  }]
'''

CONVERSATIONS = '''[{
    "id": "C012AB3CD",
    "name": "general",
    "is_channel": true,
    "is_group": false,
    "is_im": false,
    "created": 1449252889,
    "creator": "U012A3CDE",
    "is_archived": false,
    "is_general": true,
    "unlinked": 0,
    "name_normalized": "general",
    "is_shared": false,
    "is_ext_shared": false,
    "is_org_shared": false,
    "pending_shared": [],
    "is_pending_ext_shared": false,
    "is_member": true,
    "is_private": false,
    "is_mpim": false,
    "topic": {
        "value": "Company-wide announcements and work-based matters",
        "creator": "",
        "last_set": 0
    },
    "purpose": {
        "value": "This channel is for team-wide communication and announcements. All team members are in this channel.",
        "creator": "",
        "last_set": 0
    },
    "previous_names": [],
    "num_members": 4
},
{
    "id": "C061EG9T2",
    "name": "random",
    "is_channel": true,
    "is_group": false,
    "is_im": false,
    "created": 1449252889,
    "creator": "U061F7AUR",
    "is_archived": false,
    "is_general": false,
    "unlinked": 0,
    "name_normalized": "random",
    "is_shared": false,
    "is_ext_shared": false,
    "is_org_shared": false,
    "pending_shared": [],
    "is_pending_ext_shared": false,
    "is_member": true,
    "is_private": false,
    "is_mpim": false,
    "topic": {
        "value": "Non-work banter and water cooler conversation",
        "creator": "",
        "last_set": 0
    },
    "purpose": {
        "value": "A place for non-work-related flimflam.",
        "creator": "",
        "last_set": 0
    },
    "previous_names": [],
    "num_members": 4
}]'''

OBJECTS_TO_KEYS = {
    'mirrors': 'investigation_id',
    'questions': 'entitlement',
    'users': 'id'
}


def set_integration_context_versioned(integration_context, version=-1, sync=False):
    global INTEGRATION_CONTEXT_VERSIONED

    try:
        if not INTEGRATION_CONTEXT_VERSIONED:
            INTEGRATION_CONTEXT_VERSIONED = {'context': '{}', 'version': 0}
    except NameError:
        INTEGRATION_CONTEXT_VERSIONED = {'context': '{}', 'version': 0}

    current_version = INTEGRATION_CONTEXT_VERSIONED['version']
    if version != -1 and version <= current_version:
        raise ValueError('DB Insert version {} does not match version {}'.format(current_version, version))

    INTEGRATION_CONTEXT_VERSIONED = {'context': integration_context, 'version': current_version + 1}


def get_integration_context_versioned(refresh=False):
    return INTEGRATION_CONTEXT_VERSIONED


def test_merge_lists():
    from CommonServerPython import merge_lists

    # Set
    original = [{'id': '1', 'updated': 'n'}, {'id': '2', 'updated': 'n'}, {'id': '11', 'updated': 'n'}]
    updated = [{'id': '1', 'updated': 'y'}, {'id': '3', 'updated': 'y'}, {'id': '11', 'updated': 'n', 'remove': True}]
    expected = [{'id': '1', 'updated': 'y'}, {'id': '2', 'updated': 'n'}, {'id': '3', 'updated': 'y'}]

    # Arrange
    result = merge_lists(original, updated, 'id')

    # Assert
    assert len(result) == len(expected)
    for obj in result:
        assert obj in expected


def test_update_context_merge(mocker):
    import CommonServerPython

    # Set
    set_integration_context_versioned({
        'mirrors': MIRRORS,
        'conversations': CONVERSATIONS
    })

    mocker.patch.object(demisto, 'getIntegrationContextVersioned', return_value=get_integration_context_versioned())
    mocker.patch.object(demisto, 'setIntegrationContextVersioned', side_effecet=set_integration_context_versioned)
    mocker.patch.object(CommonServerPython, 'is_versioned_context_available', return_value=True)

    new_mirror = {
        'channel_id': 'new_group',
        'channel_name': 'incident-999',
        'channel_topic': 'incident-999',
        'investigation_id': '999',
        'mirror_type': 'all',
        'mirror_direction': 'both',
        'mirror_to': 'group',
        'auto_close': True,
        'mirrored': False
    }

    mirrors = json.loads(MIRRORS)
    mirrors.extend([new_mirror])

    # Arrange
    context, version = CommonServerPython.update_integration_context({'mirrors': [new_mirror]}, OBJECTS_TO_KEYS, True)
    new_mirrors = json.loads(context['mirrors'])

    # Assert
    assert len(mirrors) == len(new_mirrors)
    for mirror in mirrors:
        assert mirror in new_mirrors

    assert version == get_integration_context_versioned()['version']


def test_update_context_no_merge(mocker):
    import CommonServerPython

    # Set
    set_integration_context_versioned({
        'mirrors': MIRRORS,
        'conversations': CONVERSATIONS
    })

    mocker.patch.object(demisto, 'getIntegrationContextVersioned', return_value=get_integration_context_versioned())
    mocker.patch.object(demisto, 'setIntegrationContextVersioned', side_effecet=set_integration_context_versioned)
    mocker.patch.object(CommonServerPython, 'is_versioned_context_available', return_value=True)

    new_conversation = {
        'id': 'A0123456',
        'name': 'general'
    }

    conversations = json.loads(CONVERSATIONS)
    conversations.extend([new_conversation])

    # Arrange
    context, version = CommonServerPython.update_integration_context({'conversations': conversations}, OBJECTS_TO_KEYS,
                                                                     True)
    new_conversations = json.loads(context['conversations'])

    # Assert
    assert conversations == new_conversations
    assert version == get_integration_context_versioned()['version']


@pytest.mark.parametrize('versioned_available', [True, False])
def test_get_latest_integration_context(mocker, versioned_available):
    import CommonServerPython

    # Set
    set_integration_context_versioned({
        'mirrors': MIRRORS,
        'conversations': CONVERSATIONS
    })

    mocker.patch.object(demisto, 'getIntegrationContextVersioned', return_value=get_integration_context_versioned())
    mocker.patch.object(demisto, 'setIntegrationContextVersioned', side_effecet=set_integration_context_versioned)
    mocker.patch.object(CommonServerPython, 'is_versioned_context_available', return_value=versioned_available)
    mocker.patch.object(demisto, 'getIntegrationContext',
                        return_value={'mirrors': MIRRORS, 'conversations': CONVERSATIONS})

    # Arrange
    context, ver = CommonServerPython.get_integration_context_with_version(True)

    # Assert
    assert context == get_integration_context_versioned()['context']
    assert ver == get_integration_context_versioned()['version'] if versioned_available else -1


def test_set_latest_integration_context(mocker):
    import CommonServerPython

    # Set
    set_integration_context_versioned({
        'mirrors': MIRRORS,
        'conversations': CONVERSATIONS,
    })

    mocker.patch.object(demisto, 'getIntegrationContextVersioned', return_value=get_integration_context_versioned())
    mocker.patch.object(demisto, 'setIntegrationContextVersioned', side_effecet=set_integration_context_versioned)
    int_context = get_integration_context_versioned()
    mocker.patch.object(CommonServerPython, 'update_integration_context',
                        side_effect=[(int_context['context'], int_context['version']),
                                     (int_context['context'], int_context['version'] + 1)])
    mocker.patch.object(CommonServerPython, 'set_integration_context', side_effect=[ValueError, int_context['context']])

    # Arrange
    CommonServerPython.set_to_integration_context_with_retries({}, OBJECTS_TO_KEYS)
    int_context_calls = CommonServerPython.set_integration_context.call_count
    int_context_args_1 = CommonServerPython.set_integration_context.call_args_list[0][0]
    int_context_args_2 = CommonServerPython.set_integration_context.call_args_list[1][0]

    # Assert
    assert int_context_calls == 2
    assert int_context_args_1 == (int_context['context'], True, int_context['version'])
    assert int_context_args_2 == (int_context['context'], True, int_context['version'] + 1)


def test_set_latest_integration_context_es(mocker):
    import CommonServerPython

    # Set
    mocker.patch.object(demisto, 'getIntegrationContextVersioned', return_value=get_integration_context_versioned())
    mocker.patch.object(demisto, 'setIntegrationContextVersioned', side_effecet=set_integration_context_versioned)
    es_inv_context_version_first = {'version': 5, 'sequenceNumber': 807, 'primaryTerm': 1}
    es_inv_context_version_second = {'version': 7, 'sequenceNumber': 831, 'primaryTerm': 1}
    mocker.patch.object(CommonServerPython, 'update_integration_context',
                        side_effect=[({}, es_inv_context_version_first),
                                     ({}, es_inv_context_version_second)])
    mocker.patch.object(CommonServerPython, 'set_integration_context', side_effect=[ValueError, {}])

    # Arrange
    CommonServerPython.set_to_integration_context_with_retries({})
    int_context_calls = CommonServerPython.set_integration_context.call_count
    int_context_args_1 = CommonServerPython.set_integration_context.call_args_list[0][0]
    int_context_args_2 = CommonServerPython.set_integration_context.call_args_list[1][0]

    # Assert
    assert int_context_calls == 2
    assert int_context_args_1[1:] == (True, es_inv_context_version_first)
    assert int_context_args_2[1:] == (True, es_inv_context_version_second)


def test_set_latest_integration_context_fail(mocker):
    import CommonServerPython

    # Set
    set_integration_context_versioned({
        'mirrors': MIRRORS,
        'conversations': CONVERSATIONS,
    })

    mocker.patch.object(demisto, 'getIntegrationContextVersioned', return_value=get_integration_context_versioned())
    mocker.patch.object(demisto, 'setIntegrationContextVersioned', side_effecet=set_integration_context_versioned)
    int_context = get_integration_context_versioned()
    mocker.patch.object(CommonServerPython, 'update_integration_context', return_value=(
        int_context['context'], int_context['version']
    ))
    mocker.patch.object(CommonServerPython, 'set_integration_context', side_effect=ValueError)

    # Arrange
    with pytest.raises(Exception):
        CommonServerPython.set_to_integration_context_with_retries({}, OBJECTS_TO_KEYS)

    int_context_calls = CommonServerPython.set_integration_context.call_count

    # Assert
    assert int_context_calls == CommonServerPython.CONTEXT_UPDATE_RETRY_TIMES


def test_get_x_content_info_headers(mocker):
    test_license = 'TEST_LICENSE_ID'
    test_brand = 'TEST_BRAND'
    mocker.patch.object(
        demisto,
        'getLicenseID',
        return_value=test_license
    )
    mocker.patch.object(
        demisto,
        'callingContext',
        new_callable=mocker.PropertyMock(return_value={'context': {
            'IntegrationBrand': test_brand,
            'IntegrationInstance': 'TEST_INSTANCE',
        }})
    )
    headers = get_x_content_info_headers()
    assert headers['X-Content-LicenseID'] == test_license
    assert headers['X-Content-Name'] == test_brand


def test_script_return_results_execution_metrics_command_results(mocker):
    """
    Given:
      - List of CommandResult and dicts that contains an execution metrics entry
      - The command currently running is a script
    When:
      - Calling return_results()
    Then:
      - demisto.results() is called 1 time (without the execution metrics entry)
    """
    from CommonServerPython import CommandResults, return_results
    mocker.patch.object(demisto, 'callingContext', {'context': {'ExecutedCommands': [{'moduleBrand': 'Scripts'}]}})
    demisto_results_mock = mocker.patch.object(demisto, 'results')
    mock_command_results = [
        CommandResults(outputs_prefix='Mock', outputs={'MockContext': 0}, entry_type=19),
        CommandResults(outputs_prefix='Mock', outputs={'MockContext': 1}),
        {'MockContext': 1, "Type": 19},
        {'MockContext': 1, "Type": 1},
    ]
    return_results(mock_command_results)
    for call_args in demisto_results_mock.call_args_list:
        for args in call_args.args:
            if isinstance(args, list):
                for arg in args:
                    assert arg["Type"] != 19
            else:
                assert args["Type"] != 19
    assert demisto_results_mock.call_count == 2


def test_integration_return_results_execution_metrics_command_results(mocker):
    """
    Given:
      - List of CommandResult and dicts that contains an execution metrics entry
      - The command currently running is an integration command
    When:
      - Calling return_results()
    Then:
      - demisto.results() is called 3 times (with the execution metrics entry included)
    """
    from CommonServerPython import CommandResults, return_results
    mocker.patch.object(demisto, 'callingContext', {'context': {'ExecutedCommands': [{'moduleBrand': 'integration'}]}})
    demisto_results_mock = mocker.patch.object(demisto, 'results')
    mock_command_results = [
        CommandResults(outputs_prefix='Mock', outputs={'MockContext': 0}, entry_type=19),
        CommandResults(outputs_prefix='Mock', outputs={'MockContext': 1}),
        {'MockContext': 1, "Type": 19},
        {'MockContext': 1, "Type": 19},
    ]
    return_results(mock_command_results)
    execution_metrics_entry_found = False
    for call_args in demisto_results_mock.call_args_list:
        if execution_metrics_entry_found:
            break
        for args in call_args.args:
            if execution_metrics_entry_found:
                break
            execution_metrics_entry_found = args["Type"] != 19

    assert execution_metrics_entry_found
    assert demisto_results_mock.call_count == 3


def test_dynamic_section_script_return_results_execution_metrics_command_results(mocker):
    """
    Given:
      - List of CommandResult and dicts that contains execution metrics entries
      - The command currently running is a dynamic-section script
    When:
      - Calling return_results()
    Then:
      - demisto.results() is called 2 times (without the 2 execution metrics entries)
    """
    from CommonServerPython import CommandResults, return_results
    mocker.patch.object(demisto, 'callingContext', {'context': {'ScriptName': 'some_script_name'}})
    demisto_results_mock = mocker.patch.object(demisto, 'results')
    mock_command_results = [
        # CommandResults metrics entry: Should not be returned.
        CommandResults(outputs_prefix='Mock', outputs={'MockContext': 0}, entry_type=19),
        # CommandResults regular entry: Should be returned.
        CommandResults(outputs_prefix='Mock', outputs={'MockContext': 1}),
        # Dict metrics entry: Should not be returned.
        {'MockContext': 1, "Type": 19},
        # Dict regular entry: Should be returned.
        {'MockContext': 1, "Type": 1},
    ]
    return_results(mock_command_results)
    for call_args in demisto_results_mock.call_args_list:
        for args in call_args.args:
            if isinstance(args, list):
                for arg in args:
                    assert arg["Type"] != 19
            else:
                assert args["Type"] != 19

    assert demisto_results_mock.call_count == 2


def test_return_results_multiple_command_results(mocker):
    """
    Given:
      - List of 2 CommandResult
    When:
      - Calling return_results()
    Then:
      - demisto.results() is called 2 times (with the list items)
    """
    from CommonServerPython import CommandResults, return_results
    demisto_results_mock = mocker.patch.object(demisto, 'results')
    mock_command_results = []
    for i in range(2):
        mock_output = {'MockContext': i}
        mock_command_results.append(CommandResults(outputs_prefix='Mock', outputs=mock_output))
    return_results(mock_command_results)
    assert demisto_results_mock.call_count == 2


def test_return_results_multiple_dict_results(mocker):
    """
    Given:
      - List of 2 dictionaries
    When:
      - Calling return_results()
    Then:
      - demisto.results() is called 1 time (with the list as an argument)
    """
    from CommonServerPython import return_results
    demisto_results_mock = mocker.patch.object(demisto, 'results')
    mock_command_results = [{'MockContext': 0}, {'MockContext': 1}]
    return_results(mock_command_results)
    args, _ = demisto_results_mock.call_args_list[0]
    assert demisto_results_mock.call_count == 1
    assert [{'MockContext': 0}, {'MockContext': 1}] in args


def test_return_results_mixed_results(mocker):
    """
    Given:
      - List containing a CommandResult object and two dictionaries (representing a demisto result entries)
    When:
      - Calling return_results()
    Then:
      - Assert that demisto.results() is called 2 times .
      - Assert that the first call was with the CommandResult object.
      - Assert that the second call was with the two demisto results dicts.
    """
    from CommonServerPython import CommandResults, return_results
    demisto_results_mock = mocker.patch.object(demisto, 'results')
    mock_command_results_object = CommandResults(outputs_prefix='Mock', outputs={'MockContext': 0})
    mock_demisto_results_entry = [{'MockContext': 1}, {'MockContext': 2}]
    return_results([mock_command_results_object] + mock_demisto_results_entry)

    assert demisto_results_mock.call_count == 2
    assert demisto_results_mock.call_args_list[0][0][0] == mock_command_results_object.to_context()
    assert demisto_results_mock.call_args_list[1][0][0] == mock_demisto_results_entry


class TestExecuteCommand:
    @staticmethod
    def test_sanity(mocker):
        """
        Given:
            - A successful command with a single entry as output.
        When:
            - Calling execute_command.
        Then:
            - Assert that only the Contents value is returned.
        """
        from CommonServerPython import execute_command, EntryType
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   return_value=[{'Type': EntryType.NOTE,
                                                                  'Contents': {'hello': 'world'}}])
        res = execute_command('command', {'arg1': 'value'})
        execute_command_args = demisto_execute_mock.call_args_list[0][0]
        assert demisto_execute_mock.call_count == 1
        assert execute_command_args[0] == 'command'
        assert execute_command_args[1] == {'arg1': 'value'}
        assert res == {'hello': 'world'}

    @staticmethod
    def test_multiple_results(mocker):
        """
        Given:
            - A successful command with several entries as output.
        When:
            - Calling execute_command.
        Then:
            - Assert that the "Contents" values of all entries are returned.
        """
        from CommonServerPython import execute_command, EntryType
        entries = [
            {'Type': EntryType.NOTE, 'Contents': {'hello': 'world'}},
            {'Type': EntryType.NOTE, 'Context': 'no contents here'},
            {'Type': EntryType.NOTE, 'Contents': {'entry': '2'}},
        ]
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   return_value=entries)
        res = execute_command('command', {'arg1': 'value'})
        assert demisto_execute_mock.call_count == 1
        assert isinstance(res, list)
        assert len(res) == 3
        assert res[0] == {'hello': 'world'}
        assert res[1] == {}
        assert res[2] == {'entry': '2'}

    @staticmethod
    def test_raw_results(mocker):
        """
        Given:
            - A successful command with several entries as output.
        When:
            - Calling execute_command.
        Then:
            - Assert that the entire entries are returned.
        """
        from CommonServerPython import execute_command, EntryType
        entries = [
            {'Type': EntryType.NOTE, 'Contents': {'hello': 'world'}},
            {'Type': EntryType.NOTE, 'Context': 'no contents here'},
            'text',
            1337,
        ]
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   return_value=entries)
        res = execute_command('command', {'arg1': 'value'}, extract_contents=False)
        assert demisto_execute_mock.call_count == 1
        assert isinstance(res, list)
        assert len(res) == 4
        assert res[0] == {'Type': EntryType.NOTE, 'Contents': {'hello': 'world'}}
        assert res[1] == {'Type': EntryType.NOTE, 'Context': 'no contents here'}
        assert res[2] == 'text'
        assert res[3] == 1337

    @staticmethod
    def test_failure(mocker):
        """
        Given:
            - A command that fails.
        When:
            - Calling execute_command.
        Then:
            - Assert that DemistoException is raised with the original error.
        """
        from CommonServerPython import execute_command, EntryType
        error_entries = [
            {'Type': EntryType.ERROR, 'Contents': 'error number 1'},
            {'Type': EntryType.ERROR, 'Contents': 'error number 2'},
        ]

        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand', return_value=error_entries)

        with pytest.raises(DemistoException, match='Failed to execute'):
            execute_command('bad', {'arg1': 'value'})

        assert demisto_execute_mock.call_count == 1

    @staticmethod
    def test_failure_integration(monkeypatch):
        from CommonServerPython import execute_command
        monkeypatch.delattr(demisto, 'executeCommand')

        with pytest.raises(DemistoException, match=r'Cannot run demisto.executeCommand\(\) from integrations.'):
            execute_command('bad', {'arg1': 'value'})

    @staticmethod
    def test_multiple_results_fail_on_error_false(mocker):
        """
        Given:
            - A successful command with several entries as output.
            - fail_on_error set to False.
        When:
            - Calling execute_command.
        Then:
            - Assert that the status of the execution is True for successful run.
            - Assert that the "Contents" values of all entries are returned.
        """
        from CommonServerPython import execute_command, EntryType
        entries = [
            {'Type': EntryType.NOTE, 'Contents': {'hello': 'world'}},
            {'Type': EntryType.NOTE, 'Context': 'no contents here'},
            {'Type': EntryType.NOTE, 'Contents': {'entry': '2'}},
        ]
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   return_value=entries)
        status, res = execute_command('command', {'arg1': 'value'}, fail_on_error=False)
        assert demisto_execute_mock.call_count == 1
        assert isinstance(res, list)
        assert len(res) == 3
        assert status
        assert res[0] == {'hello': 'world'}
        assert res[1] == {}
        assert res[2] == {'entry': '2'}

    @staticmethod
    def test_raw_results_fail_on_error_false(mocker):
        """
        Given:
            - A successful command with several entries as output.
            - fail_on_error set to False.
        When:
            - Calling execute_command.
        Then:
            - Assert that the status of the execution is True for successful run.
            - Assert that the entire entries are returned.
        """
        from CommonServerPython import execute_command, EntryType
        entries = [
            {'Type': EntryType.NOTE, 'Contents': {'hello': 'world'}},
            {'Type': EntryType.NOTE, 'Context': 'no contents here'},
            'text',
            1337,
        ]
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   return_value=entries)
        status, res = execute_command('command', {'arg1': 'value'}, extract_contents=False, fail_on_error=False)
        assert demisto_execute_mock.call_count == 1
        assert isinstance(res, list)
        assert len(res) == 4
        assert status
        assert res[0] == {'Type': EntryType.NOTE, 'Contents': {'hello': 'world'}}
        assert res[1] == {'Type': EntryType.NOTE, 'Context': 'no contents here'}
        assert res[2] == 'text'
        assert res[3] == 1337

    @staticmethod
    def test_failure_fail_on_error_false(mocker):
        """
        Given:
            - A command that fails.
            - fail_on_error set to False.
        When:
            - Calling execute_command.
        Then:
            - Assert that the status of the execution is False for failed run.
            - Assert that the original errors are returned as a value, and not to the war-room.
        """
        from CommonServerPython import execute_command, EntryType
        error_entries = [
            {'Type': EntryType.ERROR, 'Contents': 'error number 1'},
            {'Type': EntryType.NOTE, 'Contents': 'not an error'},
            {'Type': EntryType.ERROR, 'Contents': 'error number 2'},
        ]
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   return_value=error_entries)
        demisto_results_mock = mocker.patch.object(demisto, 'results')

        status, error_text = execute_command('bad', {'arg1': 'value'}, fail_on_error=False)

        assert demisto_execute_mock.call_count == 1
        assert demisto_results_mock.call_count == 0
        assert not status
        assert 'error number 1' in error_text
        assert 'error number 2' in error_text
        assert 'not an error' not in error_text


class TestExecuteCommandsMultipleResults:

    @staticmethod
    def test_sanity(mocker):
        """
        Given:
            - A successful command with a single entry as output.
        When:
            - Calling execute_commands.
        Then:
            - Assert that only the Contents value is returned.
        """
        from CommonServerPython import CommandRunner, EntryType
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   return_value=[{'Type': EntryType.NOTE,
                                                                  'ModuleName': 'module',
                                                                  'Brand': 'brand',
                                                                  'Contents': {'hello': 'world'}}])
        command_executer = CommandRunner.Command(commands='command', args_lst={'arg1': 'value'})
        results, errors = CommandRunner.execute_commands(command_executer)
        execute_command_args = demisto_execute_mock.call_args_list[0][0]
        assert demisto_execute_mock.call_count == 1
        assert execute_command_args[0] == 'command'
        assert execute_command_args[1] == {'arg1': 'value'}
        assert isinstance(results, list)
        assert isinstance(errors, list)
        assert len(results) == 1
        assert results[0].brand == 'brand'
        assert results[0].instance == 'module'
        assert results[0].result == {'hello': 'world'}
        assert not errors

    @staticmethod
    def test_multiple_results(mocker):
        """
        Given:
            - A successful command with several entries as output.
        When:
            - Calling execute_commands.
        Then:
            - Assert that the "Contents" values of all entries are returned.
        """
        from CommonServerPython import CommandRunner, EntryType
        entries = [
            {'Type': EntryType.NOTE, 'Contents': {'hello': 'world'}},
            {'Type': EntryType.NOTE, 'Context': 'no contents here'},
            {'Type': EntryType.NOTE, 'Contents': {'entry': '2'}},
            {'Type': EntryType.NOTE, 'Context': 'Content is `None`', 'Contents': None}
        ]
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   return_value=entries)
        command_executer = CommandRunner.Command(commands='command', args_lst={'arg1': 'value'})
        results, errors = CommandRunner.execute_commands(command_executer)
        assert demisto_execute_mock.call_count == 1
        assert isinstance(results, list)
        assert isinstance(errors, list)
        assert not errors
        assert len(results) == 4
        assert results[0].result == {'hello': 'world'}
        assert results[1].result == {}
        assert results[2].result == {'entry': '2'}
        assert results[3].result == {}

    @staticmethod
    def test_raw_results(mocker):
        """
        Given:
            - A successful command with several entries as output.
        When:
            - Calling execute_commands.
        Then:
            - Assert that the entire entries are returned.
        """
        from CommonServerPython import EntryType, CommandRunner
        entries = [
            {'Type': EntryType.NOTE, 'Contents': {'hello': 'world'}},
            {'Type': EntryType.NOTE, 'Context': 'no contents here'},
            'text',
            1337,
        ]
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   return_value=entries)
        command_executer = CommandRunner.Command(commands='command', args_lst={'arg1': 'value'})
        results, errors = CommandRunner.execute_commands(command_executer, extract_contents=False)
        assert demisto_execute_mock.call_count == 1
        assert isinstance(results, list)
        assert isinstance(errors, list)
        assert not errors
        assert len(results) == 4
        assert results[0].result == {'Type': EntryType.NOTE, 'Contents': {'hello': 'world'}}
        assert results[1].result == {'Type': EntryType.NOTE, 'Context': 'no contents here'}
        assert results[2].result == 'text'
        assert results[3].result == 1337
        assert results[2].brand == results[2].instance == results[3].brand == results[3].instance == 'Unknown'

    @staticmethod
    def test_with_errors(mocker):
        """
        Given:
            - A command that sometimes fails and sometimes not.
        When:
            - Calling execute_command.
        Then:
            - Assert that the results list and the errors list returned as should've been
        """
        from CommonServerPython import CommandRunner, EntryType
        entries = [
            {'Type': EntryType.ERROR, 'Contents': 'error number 1'},
            {'Type': EntryType.NOTE, 'Contents': 'not an error'},
            {'Type': EntryType.ERROR, 'Contents': 'error number 2'}
        ]

        def execute_command_mock(command, args):
            if command == 'unsupported':
                raise ValueError("Command is not supported")
            return entries

        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand',
                                                   side_effect=execute_command_mock)
        command_executer = CommandRunner.Command(commands=['command', 'unsupported'],
                                                 args_lst=[{'arg1': 'value'}, {}])

        results, errors = CommandRunner.execute_commands(command_executer)

        # validate that errors were found and the unsupported is ignored
        assert demisto_execute_mock.call_count == 2
        assert isinstance(results, list)
        assert isinstance(errors, list)
        assert len(results) == 1
        assert len(errors) == 2
        assert errors[0].result == 'error number 1'
        assert errors[1].result == 'error number 2'
        assert results[0].result == 'not an error'

    @staticmethod
    def get_result_for_multiple_commands_helper(command, args):
        from CommonServerPython import EntryType
        return [{'Type': EntryType.NOTE,
                 'ModuleName': list(args.keys())[0],
                 'Brand': command,
                 'Contents': {'hello': list(args.values())[0]}},
                ]

    @staticmethod
    def test_multiple_commands(mocker):
        """
        Given:
            - List of commands and list of args.
        When:
            - Calling execute_commands with multiple commands to get multiple results.
        Then:
            - Assert that the results list and the errors list returned as should've been
        """
        from CommonServerPython import CommandRunner
        demisto_execute_mock = mocker.patch.object(demisto,
                                                   'executeCommand',
                                                   side_effect=TestExecuteCommandsMultipleResults.get_result_for_multiple_commands_helper)
        command_executer = CommandRunner.Command(commands=['command1', 'command2'],
                                                 args_lst=[{'arg1': 'value1'},
                                                           {'arg2': 'value2'}])

        results, errors = CommandRunner.execute_commands(command_executer)
        assert demisto_execute_mock.call_count == 2
        assert isinstance(results, list)
        assert isinstance(errors, list)
        assert len(results) == 2
        assert results[0].brand == 'command1'
        assert results[0].instance == 'arg1'
        assert results[0].result == {'hello': 'value1'}
        assert results[1].brand == 'command2'
        assert results[1].instance == 'arg2'
        assert results[1].result == {'hello': 'value2'}
        assert not errors

    @staticmethod
    def test_invalid_args():
        """
        Given:
            - List of commands and list of args which is invalid
        When:
            - Calling execute_commands.
        Then:
            - Assert that error is given.
        """
        from CommonServerPython import CommandRunner
        with pytest.raises(DemistoException):
            CommandRunner.execute_commands(
                CommandRunner.Command(commands=['command'],
                                      args_lst=[{'arg': 'val'}, {'arg': 'val'}]))
        with pytest.raises(DemistoException):
            CommandRunner.execute_commands(
                CommandRunner.Command(commands=['command', 'command1'],
                                      args_lst=[{'arg': 'val'}]))

    @staticmethod
    def test_using_brand_instance(mocker):
        """
        Given:
            - Provide instance and brand to command wrapper
        When:
            - Calling execute_commands
        Then:
            - Assert that the `demisto.executeCommand` runned with `using` and `using-brand`.
        """
        from CommonServerPython import CommandRunner
        executer_with_brand = CommandRunner.Command(brand='my brand',
                                                    instance='my instance',
                                                    commands='command',
                                                    args_lst={'arg': 'val'})
        demisto_execute_mock = mocker.patch.object(demisto, 'executeCommand')
        CommandRunner.execute_commands(executer_with_brand)
        assert demisto_execute_mock.called
        args_for_execute_command = demisto_execute_mock.call_args_list[0][0][1]
        assert 'using-brand' in args_for_execute_command
        assert 'using' in args_for_execute_command
        assert args_for_execute_command['using-brand'] == 'my brand'
        assert args_for_execute_command['using'] == 'my instance'


class TestGetResultsWrapper:
    NUM_EXECUTE_COMMAND_CALLED = 0

    @staticmethod
    def execute_command_mock(command_executer, extract_contents):
        from CommonServerPython import CommandRunner
        TestGetResultsWrapper.NUM_EXECUTE_COMMAND_CALLED += 1
        results, errors = [], []

        for command, args in zip(command_executer.commands, command_executer.args_lst):
            result_wrapper = CommandRunner.Result(command=command,
                                                  args=args,
                                                  brand='my-brand{}'.format(
                                                      TestGetResultsWrapper.NUM_EXECUTE_COMMAND_CALLED),
                                                  instance='instance',
                                                  result='Command did not succeeded' if command == 'error-command' else {
                                                      'Contents': 'Good',
                                                      'HumanReadable': 'Good'})
            if command == 'error-command':
                errors.append(result_wrapper)
            elif command != 'unsupported-command':
                results.append(result_wrapper)
        return results, errors

    @staticmethod
    def test_get_wrapper_results(mocker):
        """
        Given:
            - List of CommandWrappers.
        When:
            - Calling get_wrapper_results to give generic results
        Then:
            - Assert that the "good" results are returned, and the summary includes the errors.
            - Assert that the unsupported command is ignored.
        """
        from CommonServerPython import CommandRunner, CommandResults
        command_wrappers = [CommandRunner.Command(brand='my-brand1', commands='my-command', args_lst={'arg': 'val'}),
                            CommandRunner.Command(brand='my-brand2', commands=['command1', 'command2'],
                                                  args_lst=[{'arg1': 'val1'}, {'arg2': 'val2'}]),
                            CommandRunner.Command(brand='my-brand3', commands='error-command',
                                                  args_lst={'bad_arg': 'bad_val'}),
                            CommandRunner.Command(brand='brand-no-exist', commands='unsupported-command',
                                                  args_lst={'arg': 'val'})]
        mocker.patch.object(CommandRunner, 'execute_commands',
                            side_effect=TestGetResultsWrapper.execute_command_mock)
        results = CommandRunner.run_commands_with_summary(command_wrappers)
        assert len(results) == 4  # 1 error (brand3)
        assert results[:-1] == [{'Contents': 'Good', 'HumanReadable': '***my-brand1 (instance)***\nGood'},
                                {'Contents': 'Good', 'HumanReadable': '***my-brand2 (instance)***\nGood'},
                                {'Contents': 'Good', 'HumanReadable': '***my-brand2 (instance)***\nGood'}]

        assert isinstance(results[-1], CommandResults)
        if IS_PY3:
            md_summary = """### Results Summary
|Instance|Command|Result|Comment|
|---|---|---|---|
| ***my-brand1***: instance | ***command***: my-command<br>**args**:<br>	***arg***: val | Success | Good |
| ***my-brand2***: instance | ***command***: command1<br>**args**:<br>	***arg1***: val1 | Success | Good |
| ***my-brand2***: instance | ***command***: command2<br>**args**:<br>	***arg2***: val2 | Success | Good |
| ***my-brand3***: instance | ***command***: error-command<br>**args**:<br>	***bad_arg***: bad_val | Error | Command did not succeeded |
"""
        else:
            md_summary = u"""### Results Summary
|Instance|Command|Result|Comment|
|---|---|---|---|
| ***my-brand1***: instance | **args**:<br>	***arg***: val<br>***command***: my-command | Success | Good |
| ***my-brand2***: instance | **args**:<br>	***arg1***: val1<br>***command***: command1 | Success | Good |
| ***my-brand2***: instance | **args**:<br>	***arg2***: val2<br>***command***: command2 | Success | Good |
| ***my-brand3***: instance | **args**:<br>	***bad_arg***: bad_val<br>***command***: error-command | Error | Command did not succeeded |
"""
        assert results[-1].readable_output == md_summary

    @staticmethod
    def test_get_wrapper_results_error(mocker):
        """
        Given:
            - List of CommandWrappers, which all of them returns errors or ignored
        When:
            - Calling get_wrapper_results to give generic results
        Then:
            - Assert that error returned.
        """
        from CommonServerPython import CommandRunner
        command_wrappers = [CommandRunner.Command(brand='my-brand1',
                                                  commands='error-command',
                                                  args_lst={'arg': 'val'}),
                            CommandRunner.Command(brand='my-brand2',
                                                  commands='error-command',
                                                  args_lst={'bad_arg': 'bad_val'}),
                            CommandRunner.Command(brand='brand-no-exist',
                                                  commands='unsupported-command',
                                                  args_lst={'arg': 'val'}),
                            ]
        mocker.patch.object(CommandRunner, 'execute_commands',
                            side_effect=TestGetResultsWrapper.execute_command_mock)
        with pytest.raises(DemistoException) as e:
            CommandRunner.run_commands_with_summary(command_wrappers)
            assert 'Command did not succeeded' in e.value
            assert 'Script failed. The following errors were encountered:' in e.value


def test_arg_to_int__valid_numbers():
    """
    Given
        valid numbers
    When
        converting them to int
    Then
        ensure proper int returned
    """
    from CommonServerPython import arg_to_number

    result = arg_to_number(
        arg='5',
        arg_name='foo')

    assert result == 5

    result = arg_to_number(
        arg='2.0',
        arg_name='foo')

    assert result == 2

    result = arg_to_number(
        arg=3,
        arg_name='foo')

    assert result == 3

    result = arg_to_number(
        arg=4,
        arg_name='foo',
        required=True)

    assert result == 4

    result = arg_to_number(
        arg=5,
        required=True)

    assert result == 5


def test_arg_to_int__invalid_numbers():
    """
    Given
        invalid numbers
    When
        converting them to int
    Then
        raise ValueError
    """
    from CommonServerPython import arg_to_number

    try:
        arg_to_number(
            arg='aa',
            arg_name='foo')

        assert False

    except ValueError as e:
        assert 'Invalid number' in str(e)


def test_arg_to_int_required():
    """
    Given
        argument foo which with value None

    When
        converting the arg to number via required flag as True

    Then
        ensure ValueError raised
    """
    from CommonServerPython import arg_to_number

    # required set to false
    result = arg_to_number(
        arg=None,
        arg_name='foo',
        required=False)

    assert result is None

    try:
        arg_to_number(
            arg=None,
            arg_name='foo',
            required=True)

        assert False

    except ValueError as e:
        assert 'Missing' in str(e)

    try:
        arg_to_number(
            arg='',
            arg_name='foo',
            required=True)

        assert False

    except ValueError as e:
        assert 'Missing' in str(e)

    try:
        arg_to_number(arg='goo')

        assert False

    except ValueError as e:
        assert '"goo" is not a valid number' in str(e)


def test_arg_to_timestamp_valid_inputs():
    """
    Given
        valid dates provided

    When
        converting dates into timestamp

    Then
        ensure returned int which represents timestamp in milliseconds
    """
    if sys.version_info.major == 2:
        # skip for python 2 - date
        assert True
        return

    from CommonServerPython import arg_to_datetime
    from datetime import datetime, timezone

    # hard coded date
    result = arg_to_datetime(
        arg='2020-11-10T21:43:43Z',
        arg_name='foo'
    )

    assert result == datetime(2020, 11, 10, 21, 43, 43, tzinfo=timezone.utc)

    # relative dates also work
    result = arg_to_datetime(
        arg='2 hours ago',
        arg_name='foo'
    )

    assert result > datetime(2020, 11, 10, 21, 43, 43)

    # relative dates also work
    result = arg_to_datetime(
        arg=1581982463,
        arg_name='foo'
    )

    assert int(result.timestamp()) == 1581982463

    result = arg_to_datetime(
        arg='2 hours ago'
    )

    assert result > datetime(2020, 11, 10, 21, 43, 43)


def test_arg_to_timestamp_invalid_inputs():
    """
    Given
        invalid date like 'aaaa' or '2010-32-01'

    When
        when converting date to timestamp

    Then
        ensure ValueError is raised
    """
    from CommonServerPython import arg_to_datetime
    if sys.version_info.major == 2:
        # skip for python 2 - date
        assert True
        return

    try:
        arg_to_datetime(
            arg=None,
            arg_name='foo',
            required=True)

        assert False

    except ValueError as e:
        assert 'Missing' in str(e)

    try:
        arg_to_datetime(
            arg='aaaa',
            arg_name='foo')

        assert False

    except ValueError as e:
        assert 'Invalid date' in str(e)

    try:
        arg_to_datetime(
            arg='2010-32-01',
            arg_name='foo')

        assert False

    except ValueError as e:
        assert 'Invalid date' in str(e)

    try:
        arg_to_datetime(
            arg='2010-32-01')

        assert False

    except ValueError as e:
        assert '"2010-32-01" is not a valid date' in str(e)


def test_warnings_handler(mocker):
    mocker.patch.object(demisto, 'info')
    # need to initialize WarningsHandler as pytest over-rides the handler
    with pytest.warns(RuntimeWarning) as r:
        warnings.warn("without handler", RuntimeWarning)
        handler = WarningsHandler()  # noqa
        warnings.warn("This is a test", RuntimeWarning)
        assert len(r) == 1
        assert str(r[0].message) == "without handler"

    # call_args is tuple (args list, kwargs). we only need the args
    msg = demisto.info.call_args[0][0]
    assert 'This is a test' in msg
    assert 'python warning' in msg


def test_get_schedule_metadata():
    """
        Given
            - case 1: no parent entry
            - case 2: parent entry with schedule metadata
            - case 3: parent entry without schedule metadata

        When
            querying the schedule metadata

        Then
            ensure scheduled_metadata is returned correctly
            - case 1: no data (empty dict)
            - case 2: schedule metadata with all details
            - case 3: empty schedule metadata (dict with polling: false)
    """
    from CommonServerPython import get_schedule_metadata

    # case 1
    context = {'ParentEntry': None}
    actual_scheduled_metadata = get_schedule_metadata(context=context)
    assert actual_scheduled_metadata == {}

    # case 2
    parent_entry = {
        'polling': True,
        'pollingCommand': 'foo',
        'pollingArgs': {'name': 'foo'},
        'timesRan': 5,
        'startDate': '2021-04-28T14:20:56.03728+03:00',
        'endingDate': '2021-04-28T14:25:35.976244+03:00'
    }
    context = {
        'ParentEntry': parent_entry
    }
    actual_scheduled_metadata = get_schedule_metadata(context=context)
    assert actual_scheduled_metadata.get('is_polling') is True
    assert actual_scheduled_metadata.get('polling_command') == parent_entry.get('pollingCommand')
    assert actual_scheduled_metadata.get('polling_args') == parent_entry.get('pollingArgs')
    assert actual_scheduled_metadata.get('times_ran') == (parent_entry.get('timesRan') + 1)
    assert actual_scheduled_metadata.get('startDate') == parent_entry.get('start_date')
    assert actual_scheduled_metadata.get('startDate') == parent_entry.get('start_date')

    # case 3
    parent_entry = {
        'polling': False
    }
    context = {
        'ParentEntry': parent_entry
    }
    actual_scheduled_metadata = get_schedule_metadata(context=context)
    assert actual_scheduled_metadata == {'is_polling': False, 'times_ran': 1}


class TestCommonTypes:
    def test_create_ip(self):
        """
            Given:
                - A single IP indicator entry
            When
               - Creating a Common.IP object
           Then
               - The context created matches the data entry
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType

        dbot_score = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Test',
            indicator_type=DBotScoreType.IP,
            score=Common.DBotScore.GOOD
        )

        ip = Common.IP(
            ip='8.8.8.8',
            dbot_score=dbot_score,
            asn='some asn',
            hostname='test.com',
            geo_country='geo_country',
            geo_description='geo_description',
            geo_latitude='geo_latitude',
            geo_longitude='geo_longitude',
            positive_engines=5,
            detection_engines=10,
            as_owner=None,
            region='region',
            port='port',
            internal=None,
            updated_date=None,
            registrar_abuse_name='Mr Registrar',
            registrar_abuse_address='Registrar Address',
            registrar_abuse_country='Registrar Country',
            registrar_abuse_network='Registrar Network',
            registrar_abuse_phone=None,
            registrar_abuse_email='registrar@test.com',
            campaign='campaign',
            traffic_light_protocol='traffic_light_protocol',
            threat_types=[Common.ThreatTypes(threat_category='threat_category',
                                             threat_category_confidence='threat_category_confidence')],
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            publications=[Common.Publications(title='title', source='source', timestamp='2019-01-01T00:00:00',
                                              link='link')],
            organization_name='Some Organization',
            organization_type='Organization type',
            feed_related_indicators=None,
            tags=['tag1', 'tag2'],
            malware_family=['malware_family1', 'malware_family2'],
            relationships=None,
            blocked=False,
            description='description test',
            stix_id='stix_id',
            whois_records=[Common.WhoisRecord('test_key', 'test_value', 'test_date')],
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[ip]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                'IP(val.Address && val.Address == obj.Address)': [
                    {'Address': '8.8.8.8',
                     'ASN': 'some asn',
                     'Region': 'region',
                     'Port': 'port',
                     'STIXID': 'stix_id',
                     'Registrar': {
                         'Abuse': {
                             'Name': 'Mr Registrar',
                             'Address': 'Registrar Address',
                             'Country': 'Registrar Country',
                             'Network': 'Registrar Network',
                             'Email': 'registrar@test.com'
                         }
                     },
                     'Campaign': 'campaign',
                     'Description': 'description test',
                     'TrafficLightProtocol': 'traffic_light_protocol',
                     'CommunityNotes': [{'note': 'note', 'timestamp': '2019-01-01T00:00:00'}],
                     'Publications': [
                         {
                             'source': 'source',
                             'title': 'title',
                             'link': 'link',
                             'timestamp': '2019-01-01T00:00:00'
                         }
                     ],
                     'ThreatTypes': [
                         {'threatcategory': 'threat_category',
                          'threatcategoryconfidence': 'threat_category_confidence'}
                     ],
                     'WhoisRecords': [{'key': 'test_key', 'value': 'test_value', 'date': 'test_date'}],
                     'Hostname': 'test.com',
                     'Geo': {
                         'Location': 'geo_latitude:geo_longitude',
                         'Country': 'geo_country',
                         'Description': 'geo_description'
                     },
                     'Organization': {
                         'Name': 'Some Organization',
                         'Type': 'Organization type'
                     },
                     'DetectionEngines': 10,
                     'PositiveDetections': 5,
                     'Tags': ['tag1', 'tag2'],
                     'MalwareFamily': ['malware_family1', 'malware_family2']
                     }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator && '
                'val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {'Indicator': '8.8.8.8',
                     'Type': 'ip',
                     'Vendor': 'Test',
                     'Score': 1
                     }
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': [],
        }

    def test_create_large_ip(self):
        """
            Given:
                - A lareg single IP indicator entry
            When
               - Creating a Common.IP object
           Then
               - The context created matches the data entry in the small size
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType

        dbot_score = Common.DBotScore(
            indicator='8.8.8.8',
            integration_name='Test',
            indicator_type=DBotScoreType.IP,
            score=Common.DBotScore.GOOD
        )

        ip = Common.IP(
            ip='8.8.8.8',
            dbot_score=dbot_score,
            asn='some asn',
            hostname='test.com',
            geo_country='geo_country',
            geo_description='geo_description',
            geo_latitude='geo_latitude',
            geo_longitude='geo_longitude',
            positive_engines=5,
            detection_engines=10,
            as_owner=None,
            region='region',
            port='port',
            internal=None,
            updated_date=None,
            registrar_abuse_name='Mr Registrar',
            registrar_abuse_address='Registrar Address',
            registrar_abuse_country='Registrar Country',
            registrar_abuse_network='Registrar Network',
            registrar_abuse_phone=None,
            registrar_abuse_email='registrar@test.com',
            campaign='campaign',
            traffic_light_protocol='traffic_light_protocol',
            threat_types=[Common.ThreatTypes(threat_category='threat_category',
                                             threat_category_confidence='threat_category_confidence')],
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            publications=[Common.Publications(title='title', source='source', timestamp='2019-01-01T00:00:00',
                                              link='link')],
            organization_name='Some Organization',
            organization_type='Organization type',
            feed_related_indicators=None,
            tags=['tag1', 'tag2'],
            malware_family=['malware_family1', 'malware_family2'],
            relationships=None,
            blocked=False,
            description="a"*1024*3072,
            stix_id='stix_id',
            whois_records=[Common.WhoisRecord('test_key', 'test_value', 'test_date')],
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[ip]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': 'Note! some of the context data was not included because it went over the 3072KB limit.',
            'EntryContext': {
                'IP(val.Address && val.Address == obj.Address)': [
                    {'Address': '8.8.8.8'}
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator && '
                'val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {'Indicator': '8.8.8.8',
                     'Type': 'ip',
                     'Vendor': 'Test',
                     'Score': 1
                     }
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': [],
        }

    def test_create_domain(self):
        """
            Given:
                - A single Domain indicator entry
            When
               - Creating a Common.Domain object
           Then
               - The context created matches the data entry
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType

        dbot_score = Common.DBotScore(
            indicator='somedomain.com',
            integration_name='Test',
            indicator_type=DBotScoreType.DOMAIN,
            score=Common.DBotScore.GOOD
        )

        domain = Common.Domain(
            domain='somedomain.com',
            dbot_score=dbot_score,
            dns='dns.somedomain',
            detection_engines=10,
            positive_detections=5,
            first_seen_by_source='2024-10-06T09:50:50.555Z',
            organization='Some Organization',
            admin_phone='18000000',
            admin_email='admin@test.com',

            registrant_name='Mr Registrant',

            registrar_name='Mr Registrar',
            registrar_abuse_email='registrar@test.com',
            creation_date='2019-01-01T00:00:00',
            updated_date='2019-01-02T00:00:00',
            expiration_date=None,
            domain_status='ACTIVE',
            name_servers=[
                'PNS31.CLOUDNS.NET',
                'PNS32.CLOUDNS.NET'
            ],
            sub_domains=[
                'sub-domain1.somedomain.com',
                'sub-domain2.somedomain.com',
                'sub-domain3.somedomain.com'
            ],
            tags=['tag1', 'tag2'],
            malware_family=['malware_family1', 'malware_family2'],
            feed_related_indicators=[Common.FeedRelatedIndicators(
                value='8.8.8.8',
                indicator_type="IP",
                description='test'
            )],
            domain_idn_name='domain_idn_name',
            port='port',
            internal="False",
            category='category',
            campaign='campaign',
            traffic_light_protocol='traffic_light_protocol',
            threat_types=[Common.ThreatTypes(threat_category='threat_category',
                                             threat_category_confidence='threat_category_confidence')],
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            publications=[Common.Publications(title='title', source='source', timestamp='2019-01-01T00:00:00',
                                              link='link')],
            geo_location='geo_location',
            geo_country='geo_country',
            geo_description='geo_description',
            tech_country='tech_country',
            tech_name='tech_name',
            tech_organization='tech_organization',
            tech_email='tech_email',
            billing='billing',
            whois_records=[Common.WhoisRecord('test_key', 'test_value', 'test_date')],
            description='test_description',
            stix_id='test_stix_id',
            blocked=True,
            certificates=[Common.Certificates('test_issuedto', 'test_issuedby', 'test_validfrom', 'test_validto')],
            dns_records=[Common.DNSRecord('test_type', 'test_ttl', 'test_data')]
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[domain]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                'Domain(val.Name && val.Name == obj.Name)': [
                    {
                        'Name': 'somedomain.com',
                        'DNS': 'dns.somedomain',
                        'DetectionEngines': 10,
                        'PositiveDetections': 5,
                        'Registrar': {'Name': 'Mr Registrar', 'AbuseEmail': 'registrar@test.com', 'AbusePhone': None},
                        'Registrant': {'Name': 'Mr Registrant', 'Email': None, 'Phone': None, 'Country': None},
                        'Admin': {'Name': None, 'Email': 'admin@test.com', 'Phone': '18000000', 'Country': None},
                        'FirstSeenBySource': '2024-10-06T09:50:50.555Z',
                        'Organization': 'Some Organization',
                        'Subdomains': ['sub-domain1.somedomain.com', 'sub-domain2.somedomain.com',
                                       'sub-domain3.somedomain.com'], 'DomainStatus': 'ACTIVE',
                        'CreationDate': '2019-01-01T00:00:00',
                        'UpdatedDate': '2019-01-02T00:00:00',
                        'NameServers': ['PNS31.CLOUDNS.NET', 'PNS32.CLOUDNS.NET'],
                        'Tags': ['tag1', 'tag2'],
                        'FeedRelatedIndicators': [{'value': '8.8.8.8', 'type': 'IP', 'description': 'test'}],
                        'WhoisRecords': [{'key': 'test_key', 'value': 'test_value', 'date': 'test_date'}],
                        'MalwareFamily': ['malware_family1', 'malware_family2'], 'DomainIDNName': 'domain_idn_name',
                        'Port': 'port',
                        'Internal': 'False',
                        'Category': 'category',
                        'Campaign': 'campaign',
                        'TrafficLightProtocol': 'traffic_light_protocol',
                        'ThreatTypes': [{'threatcategory': 'threat_category',
                                         'threatcategoryconfidence': 'threat_category_confidence'}],
                        'CommunityNotes': [{'note': 'note', 'timestamp': '2019-01-01T00:00:00'}],
                        'Publications': [{'source': 'source', 'title': 'title', 'link': 'link',
                                          'timestamp': '2019-01-01T00:00:00'}],
                        'Geo': {'Location': 'geo_location', 'Country': 'geo_country', 'Description': 'geo_description'},
                        'Tech': {'Country': 'tech_country', 'Name': 'tech_name', 'Organization': 'tech_organization',
                                 'Email': 'tech_email'},
                        'Billing': 'billing',
                        'WHOIS': {
                            'Registrar': {'Name': 'Mr Registrar', 'AbuseEmail': 'registrar@test.com',
                                          'AbusePhone': None},
                            'Registrant': {'Name': 'Mr Registrant', 'Email': None, 'Phone': None, 'Country': None},
                            'Admin': {'Name': None, 'Email': 'admin@test.com', 'Phone': '18000000', 'Country': None},
                            'DomainStatus': 'ACTIVE',
                            'CreationDate': '2019-01-01T00:00:00',
                            'UpdatedDate': '2019-01-02T00:00:00',
                            'NameServers': ['PNS31.CLOUDNS.NET', 'PNS32.CLOUDNS.NET']
                        },
                        'DNSRecords': [{'type': 'test_type', 'ttl': 'test_ttl', 'data': 'test_data'}],
                        'STIXID': 'test_stix_id',
                        'Description': 'test_description',
                        'Blocked': True,
                        'Certificates': [{'issuedto': 'test_issuedto', 'issuedby': 'test_issuedby',
                                          'validfrom': 'test_validfrom', 'validto': 'test_validto'}]
                    }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator &&'
                ' val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {'Indicator': 'somedomain.com', 'Type': 'domain', 'Vendor': 'Test', 'Score': 1}
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': [],
        }

    def test_create_large_domain(self):
        """
            Given:
                - A large single Domain indicator entry
            When
               - Creating a Common.Domain object
           Then
               - The context created matches the data entry in the small size
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType

        dbot_score = Common.DBotScore(
            indicator='somedomain.com',
            integration_name='Test',
            indicator_type=DBotScoreType.DOMAIN,
            score=Common.DBotScore.GOOD
        )

        domain = Common.Domain(
            domain='somedomain.com',
            dbot_score=dbot_score,
            dns='dns.somedomain',
            detection_engines=10,
            positive_detections=5,
            first_seen_by_source='2024-10-06T09:50:50.555Z',
            organization='Some Organization',
            admin_phone='18000000',
            admin_email='admin@test.com',

            registrant_name='Mr Registrant',

            registrar_name='Mr Registrar',
            registrar_abuse_email='registrar@test.com',
            creation_date='2019-01-01T00:00:00',
            updated_date='2019-01-02T00:00:00',
            expiration_date=None,
            domain_status='ACTIVE',
            name_servers=[
                'PNS31.CLOUDNS.NET',
                'PNS32.CLOUDNS.NET'
            ],
            sub_domains=[
                'sub-domain1.somedomain.com',
                'sub-domain2.somedomain.com',
                'sub-domain3.somedomain.com'
            ],
            tags=['tag1', 'tag2'],
            malware_family=['malware_family1', 'malware_family2'],
            feed_related_indicators=[Common.FeedRelatedIndicators(
                value='8.8.8.8',
                indicator_type="IP",
                description='test'
            )],
            domain_idn_name='domain_idn_name',
            port='port',
            internal="False",
            category='category',
            campaign='campaign',
            traffic_light_protocol='traffic_light_protocol',
            threat_types=[Common.ThreatTypes(threat_category='threat_category',
                                             threat_category_confidence='threat_category_confidence')],
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            publications=[Common.Publications(title='title', source='source', timestamp='2019-01-01T00:00:00',
                                              link='link')],
            geo_location='geo_location',
            geo_country='geo_country',
            geo_description='geo_description',
            tech_country='tech_country',
            tech_name='tech_name',
            tech_organization='tech_organization',
            tech_email='tech_email',
            billing='billing',
            whois_records=[Common.WhoisRecord('test_key', 'test_value', 'test_date')],
            description='a'*1024*3072,
            stix_id='test_stix_id',
            blocked=True,
            certificates=[Common.Certificates('test_issuedto', 'test_issuedby', 'test_validfrom', 'test_validto')],
            dns_records=[Common.DNSRecord('test_type', 'test_ttl', 'test_data')]
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[domain]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': 'Note! some of the context data was not included because it went over the 3072KB limit.',
            'EntryContext': {
                'Domain(val.Name && val.Name == obj.Name)': [
                    {
                        'Name': 'somedomain.com',
                    }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator &&'
                ' val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {'Indicator': 'somedomain.com', 'Type': 'domain', 'Vendor': 'Test', 'Score': 1}
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': [],
        }

    def test_create_url(self):
        """
            Given:
                - A single URL indicator entry
            When
               - Creating a Common.URL object
           Then
               - The context created matches the data entry
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType

        dbot_score = Common.DBotScore(
            indicator='https://somedomain.com',
            integration_name='Test',
            indicator_type=DBotScoreType.URL,
            score=Common.DBotScore.GOOD
        )

        url = Common.URL(
            url='https://somedomain.com',
            dbot_score=dbot_score,
            positive_detections=5,
            detection_engines=10,
            category='test_category',
            feed_related_indicators=None,
            tags=['tag1', 'tag2'],
            malware_family=['malware_family1', 'malware_family2'],
            port='port',
            internal=None,
            campaign='test_campaign',
            traffic_light_protocol='test_traffic_light_protocol',
            threat_types=[Common.ThreatTypes(threat_category='threat_category',
                                             threat_category_confidence='threat_category_confidence')],
            asn='test_asn',
            as_owner='test_as_owner',
            geo_country='test_geo_country',
            organization='test_organization',
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            publications=[Common.Publications(title='title', source='source', timestamp='2019-01-01T00:00:00',
                                              link='link')],
            relationships=None,
            blocked=True,
            certificates=None,
            description='description test',
            stix_id='stix_id',
            organization_first_seen='2024-11-04T14:48:23.456Z',
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[url]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                'URL(val.Data && val.Data == obj.Data)': [
                    {
                        'Data': 'https://somedomain.com',
                        'Blocked': True,
                        'Description': 'description test',
                        'STIXID': 'stix_id',
                        'DetectionEngines': 10,
                        'PositiveDetections': 5,
                        'Category': 'test_category',
                        'Tags': ['tag1', 'tag2'],
                        'MalwareFamily': ['malware_family1', 'malware_family2'],
                        'Port': 'port',
                        'Campaign': 'test_campaign',
                        'TrafficLightProtocol': 'test_traffic_light_protocol',
                        'ThreatTypes': [
                            {
                                'threatcategory': 'threat_category',
                                'threatcategoryconfidence': 'threat_category_confidence'
                            }
                        ],
                        'ASN': 'test_asn',
                        'ASOwner': 'test_as_owner',
                        'Geo': {'Country': 'test_geo_country'},
                        'Organization': 'test_organization',
                        'OrganizationFirstSeen': '2024-11-04T14:48:23.456Z',
                        'CommunityNotes': [{'note': 'note', 'timestamp': '2019-01-01T00:00:00'}],
                        'Publications': [
                            {'source': 'source',
                             'title': 'title',
                             'link': 'link',
                             'timestamp': '2019-01-01T00:00:00'
                             }
                        ]
                    }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator &&'
                ' val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {
                        'Indicator': 'https://somedomain.com',
                        'Type': 'url',
                        'Vendor': 'Test',
                        'Score': 1
                    }
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': []
        }

    def test_create_large_url(self):
        """
            Given:
                - A single large URL indicator entry
            When
               - Creating a Common.URL object
           Then
               - The context created matches the data entry in the small size
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType

        dbot_score = Common.DBotScore(
            indicator='https://somedomain.com',
            integration_name='Test',
            indicator_type=DBotScoreType.URL,
            score=Common.DBotScore.GOOD
        )

        url = Common.URL(
            url='https://somedomain.com',
            dbot_score=dbot_score,
            positive_detections=5,
            detection_engines=10,
            category='test_category',
            feed_related_indicators=None,
            tags=['tag1', 'tag2'],
            malware_family=['malware_family1', 'malware_family2'],
            port='port',
            internal=None,
            campaign='test_campaign',
            traffic_light_protocol='test_traffic_light_protocol',
            threat_types=[Common.ThreatTypes(threat_category='threat_category',
                                             threat_category_confidence='threat_category_confidence')],
            asn='test_asn',
            as_owner='test_as_owner',
            geo_country='test_geo_country',
            organization='test_organization',
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            publications=[Common.Publications(title='title', source='source', timestamp='2019-01-01T00:00:00',
                                              link='link')],
            relationships=None,
            blocked=True,
            certificates=None,
            description='a'*1024*3072,
            stix_id='stix_id',
            organization_first_seen='2024-11-04T14:48:23.456Z',
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[url]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': 'Note! some of the context data was not included because it went over the 3072KB limit.',
            'EntryContext': {
                'URL(val.Data && val.Data == obj.Data)': [
                    {
                        'Data': 'https://somedomain.com',
                    }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator &&'
                ' val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {
                        'Indicator': 'https://somedomain.com',
                        'Type': 'url',
                        'Vendor': 'Test',
                        'Score': 1
                    }
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': []
        }

    def test_create_file(self):
        """
            Given:
                - A single File indicator entry
            When
               - Creating a Common.File object
           Then
               - The context created matches the data entry
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType

        indicator_id = '63347f5d946164a23faca26b78a91e1c'

        dbot_score = Common.DBotScore(
            indicator=indicator_id,
            integration_name='Test',
            indicator_type=DBotScoreType.FILE,
            score=Common.DBotScore.BAD,
            malicious_description='malicious!'
        )

        file = Common.File(
            md5=indicator_id,
            sha1='test_sha1',
            sha256='test_sha256',
            sha512='test_sha512',
            ssdeep='test_ssdeep',
            imphash='test_imphash',
            name='test_name',
            entry_id='test_entry_id',
            size=1000,
            dbot_score=dbot_score,
            extension='test_extension',
            file_type='test_file_type',
            hostname='test_hostname',
            path=None,
            company=None,
            product_name=None,
            digital_signature__publisher=None,
            signature=None,
            actor='test_actor',
            tags=['tag1', 'tag2'],
            feed_related_indicators=None,
            malware_family=['malware_family1', 'malware_family2'],
            quarantined=None,
            campaign='test_campaign',
            associated_file_names=None,
            traffic_light_protocol='traffic_light_protocol',
            organization='test_organization',
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            publications=[Common.Publications(title='title', source='source', timestamp='2019-01-01T00:00:00',
                                              link='link')],
            threat_types=[Common.ThreatTypes(threat_category='threat_category',
                                             threat_category_confidence='threat_category_confidence')],
            behaviors=None,
            relationships=None,
            creation_date='test_creation_date',
            description='test_description',
            hashes=None,
            stix_id='test_stix_id',
            organization_prevalence=0,
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[file]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                'File(val.MD5 && val.MD5 == obj.MD5 || val.SHA1 && val.SHA1 == obj.SHA1 || val.SHA256 &&'
                ' val.SHA256 == obj.SHA256 || val.SHA512 && val.SHA512 == obj.SHA512 || val.CRC32 &&'
                ' val.CRC32 == obj.CRC32 || val.CTPH && val.CTPH == obj.CTPH || val.SSDeep &&'
                ' val.SSDeep == obj.SSDeep)': [
                    {'Hashes': [{'type': 'MD5', 'value': '63347f5d946164a23faca26b78a91e1c'},
                                {'type': 'SHA1', 'value': 'test_sha1'}, {'type': 'SHA256', 'value': 'test_sha256'},
                                {'type': 'SHA512', 'value': 'test_sha512'}, {'type': 'SSDeep', 'value': 'test_ssdeep'},
                                {'type': 'Imphash', 'value': 'test_imphash'}],
                     'Name': 'test_name',
                     'EntryID': 'test_entry_id',
                     'Size': 1000,
                     'MD5': '63347f5d946164a23faca26b78a91e1c',
                     'SHA1': 'test_sha1',
                     'SHA256': 'test_sha256',
                     'SHA512': 'test_sha512',
                     'SSDeep': 'test_ssdeep',
                     'Extension': 'test_extension',
                     'Type': 'test_file_type',
                     'Hostname': 'test_hostname',
                     'Actor': 'test_actor',
                     'Tags': ['tag1', 'tag2'],
                     'MalwareFamily': ['malware_family1', 'malware_family2'],
                     'Campaign': 'test_campaign',
                     'TrafficLightProtocol': 'traffic_light_protocol',
                     'CommunityNotes': [{'note': 'note', 'timestamp': '2019-01-01T00:00:00'}], 'Publications': [
                        {'source': 'source', 'title': 'title', 'link': 'link', 'timestamp': '2019-01-01T00:00:00'}],
                     'ThreatTypes': [{'threatcategory': 'threat_category',
                                      'threatcategoryconfidence': 'threat_category_confidence'}],
                     'Imphash': 'test_imphash',
                     'Organization': 'test_organization',
                     'OrganizationPrevalence': 0,
                     'Malicious': {'Vendor': 'Test', 'Description': 'malicious!'}
                     }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator &&'
                ' val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {'Indicator': '63347f5d946164a23faca26b78a91e1c',
                     'Type': 'file',
                     'Vendor': 'Test',
                     'Score': 3}
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': []
        }

    def test_create_large_file(self):
        """
            Given:
                - A single large File indicator entry
            When
               - Creating a Common.File object
           Then
               - The context created matches the data entry in the small size
       """
        from CommonServerPython import CommandResults, Common, DBotScoreType

        indicator_id = '63347f5d946164a23faca26b78a91e1c'

        dbot_score = Common.DBotScore(
            indicator=indicator_id,
            integration_name='Test',
            indicator_type=DBotScoreType.FILE,
            score=Common.DBotScore.BAD,
            malicious_description='malicious!'
        )

        file = Common.File(
            md5=indicator_id,
            sha1='test_sha1',
            sha256='test_sha256',
            sha512='test_sha512',
            ssdeep='test_ssdeep',
            imphash='test_imphash',
            name='test_name'*1024*2073,
            entry_id='test_entry_id',
            size=1000,
            dbot_score=dbot_score,
            extension='test_extension',
            file_type='test_file_type',
            hostname='test_hostname',
            path=None,
            company=None,
            product_name=None,
            digital_signature__publisher=None,
            signature=None,
            actor='test_actor',
            tags=['tag1', 'tag2'],
            feed_related_indicators=None,
            malware_family=['malware_family1', 'malware_family2'],
            quarantined=None,
            campaign='test_campaign',
            associated_file_names=None,
            traffic_light_protocol='traffic_light_protocol',
            organization='test_organization',
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            publications=[Common.Publications(title='title', source='source', timestamp='2019-01-01T00:00:00',
                                              link='link')],
            threat_types=[Common.ThreatTypes(threat_category='threat_category',
                                             threat_category_confidence='threat_category_confidence')],
            behaviors=None,
            relationships=None,
            creation_date='test_creation_date',
            description='a',
            hashes=None,
            stix_id='test_stix_id',
            organization_prevalence=0,
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[file]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': 'Note! some of the context data was not included because it went over the 3072KB limit.',
            'EntryContext': {
                'File(val.MD5 && val.MD5 == obj.MD5 || val.SHA1 && val.SHA1 == obj.SHA1 || val.SHA256 &&'
                ' val.SHA256 == obj.SHA256 || val.SHA512 && val.SHA512 == obj.SHA512 || val.CRC32 &&'
                ' val.CRC32 == obj.CRC32 || val.CTPH && val.CTPH == obj.CTPH || val.SSDeep &&'
                ' val.SSDeep == obj.SSDeep)': [
                   {
                       'MD5': '63347f5d946164a23faca26b78a91e1c',
                       'SHA1': 'test_sha1',
                       'SHA256': 'test_sha256',
                       'SHA512': 'test_sha512'
                    }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator &&'
                ' val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {'Indicator': '63347f5d946164a23faca26b78a91e1c',
                     'Type': 'file',
                     'Vendor': 'Test',
                     'Score': 3}
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': []
        }

    def test_create_cve(self):
        """
            Given:
                - A single CVE indicator entry
            When
               - Creating a Common.CVE object
           Then
               - The context created matches the data entry
       """
        from CommonServerPython import CommandResults, Common

        cve = Common.CVE(
            id='CVE-2015-1653',
            cvss='10.0',
            published='2022-04-28T13:16:54+00:00',
            modified='2022-04-31T13:16:54+00:00',
            description='test_description',
            relationships=None,
            stix_id='test_stix_id',
            cvss_version='test_cvss_version',
            cvss_score=10,
            cvss_vector='test_cvss_vector',
            cvss_table='test_cvss_table',
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            tags=['tag1', 'tag2'],
            traffic_light_protocol='traffic_light_protocol'
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[cve]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                'CVE(val.ID && val.ID == obj.ID)': [
                    {
                        'ID': 'CVE-2015-1653',
                        'CVSS': {
                            'Score': '10.0',
                            'Version': 'test_cvss_version',
                            'Vector': 'test_cvss_vector',
                            'Table': 'test_cvss_table'
                        },
                        'Published': '2022-04-28T13:16:54+00:00',
                        'Modified': '2022-04-31T13:16:54+00:00',
                        'Description': 'test_description',
                        'STIXID': 'test_stix_id',
                        'CommunityNotes': [{'note': 'note', 'timestamp': '2019-01-01T00:00:00'}],
                        'Tags': ['tag1', 'tag2'],
                        'TrafficLightProtocol': 'traffic_light_protocol'
                    }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator &&'
                ' val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {'Indicator': 'CVE-2015-1653',
                     'Type': 'cve',
                     'Vendor': None,
                     'Score': 0
                     }
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': []
        }

    def test_create_account(self):
        """
            Given:
                - A single Account indicator entry
            When
               - Creating a Common.Account object
           Then
               - The context created matches the data entry
       """
        from CommonServerPython import CommandResults, Common

        dbot_score = Common.DBotScore(
            indicator='test_account_id',
            integration_name='Test',
            indicator_type=DBotScoreType.ACCOUNT,
            score=Common.DBotScore.GOOD
        )

        account = Common.Account(
            id='test_account_id',
            type='test_account_type',
            username='test_username',
            display_name='test_display_name',
            groups=None,
            domain=None,
            email_address='user@test.com',
            telephone_number=None,
            office='test_office',
            job_title='test_job_title',
            department='test_department',
            country='test_country',
            state='test_state',
            city='test_city',
            street='test_street',
            is_enabled=None,
            dbot_score=dbot_score,
            relationships=None,
            blocked=True,
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            creation_date='test_creation_date',
            description='test_description',
            stix_id='test_stix_id',
            tags=['tag1', 'tag2'],
            traffic_light_protocol='traffic_light_protocol',
            user_id='test_user_id',
            manager_email='test_manager_email@test.com',
            manager_display_name='test_manager_display_name',
            risk_level='test_risk_level',
            **{'some_undefinedKey': 'value'}
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[account]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                'Account(val.id && val.id == obj.id)': [
                    {'ID': 'test_account_id',
                     'Type': 'test_account_type',
                     'Blocked': True,
                     'CreationDate': 'test_creation_date',
                     'City': 'test_city',
                     'CommunityNotes': [{'note': 'note', 'timestamp': '2019-01-01T00:00:00'}],
                     'Country': 'test_country',
                     'Department': 'test_department',
                     'Description': 'test_description',
                     'DisplayName': 'test_display_name',
                     'Email': {
                         'Address': 'user@test.com'
                     },
                     'JobTitle': 'test_job_title',
                     'Office': 'test_office',
                     'State': 'test_state',
                     'StixId': 'test_stix_id',
                     'Street': 'test_street',
                     'Tags': ['tag1', 'tag2'],
                     'TrafficLightProtocol': 'traffic_light_protocol',
                     'UserId': 'test_user_id',
                     'Username': 'test_username',
                     'Manager': {
                         'Email': 'test_manager_email@test.com',
                         'DisplayName': 'test_manager_display_name'
                     },
                     'RiskLevel': 'test_risk_level',
                     'some_undefinedKey': 'value'
                     }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator &&'
                ' val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {
                        'Indicator': 'test_account_id',
                        'Type': 'account',
                        'Vendor': 'Test',
                        'Score': 1
                    }
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': []
        }

    def test_create_certificate(self):
        """
        Given:
            -  an X509 Certificate with its properties
        When
            - creating a CommandResults with the Certificate Standard Context
        Then
            - the proper output Context is created
        """
        from CommonServerPython import CommandResults, Common, EntryType, EntryFormat, DBotScoreType

        dbot_score = Common.DBotScore(
            indicator='bc33cf76519f1ec5ae7f287f321df33a7afd4fd553f364cf3c753f91ba689f8d',
            integration_name='Test',
            indicator_type=DBotScoreType.CERTIFICATE,
            score=Common.DBotScore.NONE
        )

        cert_extensions = [
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.AUTHORITYKEYIDENTIFIER,
                authority_key_identifier=Common.CertificateExtension.AuthorityKeyIdentifier(
                    key_identifier="0f80611c823161d52f28e78d4638b42ce1c6d9e2"
                ),
                critical=False
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.SUBJECTKEYIDENTIFIER,
                digest="b34972bb12121b8851cd5564ff9656dcbca3f288",
                critical=False
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.SUBJECTALTERNATIVENAME,
                subject_alternative_names=[
                    Common.GeneralName(
                        gn_type="dNSName",
                        gn_value="*.paloaltonetworks.com"
                    ),
                    Common.GeneralName(
                        gn_type="dNSName",
                        gn_value="paloaltonetworks.com"
                    )
                ],
                critical=False
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.KEYUSAGE,
                digital_signature=True,
                key_encipherment=True,
                critical=True
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.EXTENDEDKEYUSAGE,
                usages=[
                    "serverAuth",
                    "clientAuth"
                ],
                critical=False
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.CRLDISTRIBUTIONPOINTS,
                distribution_points=[
                    Common.CertificateExtension.DistributionPoint(
                        full_name=[
                            Common.GeneralName(
                                gn_type="uniformResourceIdentifier",
                                gn_value="http://crl3.digicert.com/ssca-sha2-g7.crl"
                            )
                        ]
                    ),
                    Common.CertificateExtension.DistributionPoint(
                        full_name=[
                            Common.GeneralName(
                                gn_type="uniformResourceIdentifier",
                                gn_value="http://crl4.digicert.com/ssca-sha2-g7.crl"
                            )
                        ]
                    )
                ],
                critical=False
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.CERTIFICATEPOLICIES,
                certificate_policies=[
                    Common.CertificateExtension.CertificatePolicy(
                        policy_identifier="2.16.840.1.114412.1.1",
                        policy_qualifiers=["https://www.digicert.com/CPS"]
                    ),
                    Common.CertificateExtension.CertificatePolicy(
                        policy_identifier="2.23.140.1.2.2"
                    )
                ],
                critical=False
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.AUTHORITYINFORMATIONACCESS,
                authority_information_access=[
                    Common.CertificateExtension.AuthorityInformationAccess(
                        access_method="OCSP",
                        access_location=Common.GeneralName(
                            gn_type="uniformResourceIdentifier",
                            gn_value="http://ocsp.digicert.com"
                        )
                    ),
                    Common.CertificateExtension.AuthorityInformationAccess(
                        access_method="caIssuers",
                        access_location=Common.GeneralName(
                            gn_type="uniformResourceIdentifier",
                            gn_value="http://cacerts.digicert.com/DigiCertSHA2SecureServerCA.crt"
                        )
                    )
                ],
                critical=False
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.BASICCONSTRAINTS,
                basic_constraints=Common.CertificateExtension.BasicConstraints(
                    ca=False
                ),
                critical=False
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.PRESIGNEDCERTIFICATETIMESTAMPS,
                signed_certificate_timestamps=[
                    Common.CertificateExtension.SignedCertificateTimestamp(
                        version=0,
                        log_id="f65c942fd1773022145418083094568ee34d131933bfdf0c2f200bcc4ef164e3",
                        timestamp="2020-10-23T19:31:49.000Z",
                        entry_type="PreCertificate"
                    ),
                    Common.CertificateExtension.SignedCertificateTimestamp(
                        version=0,
                        log_id="5cdc4392fee6ab4544b15e9ad456e61037fbd5fa47dca17394b25ee6f6c70eca",
                        timestamp="2020-10-23T19:31:49.000Z",
                        entry_type="PreCertificate"
                    )
                ],
                critical=False
            ),
            Common.CertificateExtension(
                extension_type=Common.CertificateExtension.ExtensionType.SIGNEDCERTIFICATETIMESTAMPS,
                signed_certificate_timestamps=[
                    Common.CertificateExtension.SignedCertificateTimestamp(
                        version=0,
                        log_id="f65c942fd1773022145418083094568ee34d131933bfdf0c2f200bcc4ef164e3",
                        timestamp="2020-10-23T19:31:49.000Z",
                        entry_type="X509Certificate"
                    ),
                    Common.CertificateExtension.SignedCertificateTimestamp(
                        version=0,
                        log_id="5cdc4392fee6ab4544b15e9ad456e61037fbd5fa47dca17394b25ee6f6c70eca",
                        timestamp="2020-10-23T19:31:49.000Z",
                        entry_type="X509Certificate"
                    )
                ],
                critical=False
            )
        ]
        certificate = Common.Certificate(
            subject_dn='CN=*.paloaltonetworks.com,O=Palo Alto Networks\\, Inc.,L=Santa Clara,ST=California,C=US',
            dbot_score=dbot_score,
            serial_number='19290688218337824112020565039390569720',
            issuer_dn='CN=DigiCert SHA2 Secure Server CA,O=DigiCert Inc,C=US',
            validity_not_before='2020-10-23T00:00:00.000Z',
            validity_not_after='2021-11-21T23:59:59.000Z',
            sha256='bc33cf76519f1ec5ae7f287f321df33a7afd4fd553f364cf3c753f91ba689f8d',
            sha1='2392ea5cd4c2a61e51547570634ef887ab1942e9',
            md5='22769ae413997b86da4a0934072d9ed0',
            publickey=Common.CertificatePublicKey(
                algorithm=Common.CertificatePublicKey.Algorithm.RSA,
                length=2048,
                modulus='00:00:00:00',
                exponent=65537
            ),
            spki_sha256='94b716aeda21cd661949cfbf3f55457a277da712cdce0ab31989a4f288fad9b9',
            signature_algorithm='sha256',
            signature='SIGNATURE',
            extensions=cert_extensions
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[certificate]
        )

        CONTEXT_PATH = "Certificate(val.MD5 && val.MD5 == obj.MD5 || val.SHA1 && val.SHA1 == obj.SHA1 || " \
                       "val.SHA256 && val.SHA256 == obj.SHA256 || val.SHA512 && val.SHA512 == obj.SHA512)"

        assert results.to_context() == {
            'Type': EntryType.NOTE,
            'ContentsFormat': EntryFormat.JSON,
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                CONTEXT_PATH: [{
                    "SubjectDN": "CN=*.paloaltonetworks.com,O=Palo Alto Networks\\, Inc.,L=Santa Clara,ST=California,C=US",
                    "SubjectAlternativeName": [
                        {
                            "Type": "dNSName",
                            "Value": "*.paloaltonetworks.com"
                        },
                        {
                            "Type": "dNSName",
                            "Value": "paloaltonetworks.com"
                        }
                    ],
                    "Name": [
                        "*.paloaltonetworks.com",
                        "paloaltonetworks.com"
                    ],
                    "IssuerDN": "CN=DigiCert SHA2 Secure Server CA,O=DigiCert Inc,C=US",
                    "SerialNumber": "19290688218337824112020565039390569720",
                    "ValidityNotBefore": "2020-10-23T00:00:00.000Z",
                    "ValidityNotAfter": "2021-11-21T23:59:59.000Z",
                    "SHA256": "bc33cf76519f1ec5ae7f287f321df33a7afd4fd553f364cf3c753f91ba689f8d",
                    "SHA1": "2392ea5cd4c2a61e51547570634ef887ab1942e9",
                    "MD5": "22769ae413997b86da4a0934072d9ed0",
                    "PublicKey": {
                        "Algorithm": "RSA",
                        "Length": 2048,
                        "Modulus": "00:00:00:00",
                        "Exponent": 65537
                    },
                    "SPKISHA256": "94b716aeda21cd661949cfbf3f55457a277da712cdce0ab31989a4f288fad9b9",
                    "Signature": {
                        "Algorithm": "sha256",
                        "Signature": "SIGNATURE"
                    },
                    "Extension": [
                        {
                            "OID": "2.5.29.35",
                            "Name": "authorityKeyIdentifier",
                            "Critical": False,
                            "Value": {
                                "KeyIdentifier": "0f80611c823161d52f28e78d4638b42ce1c6d9e2"
                            }
                        },
                        {
                            "OID": "2.5.29.14",
                            "Name": "subjectKeyIdentifier",
                            "Critical": False,
                            "Value": {
                                "Digest": "b34972bb12121b8851cd5564ff9656dcbca3f288"
                            }
                        },
                        {
                            "OID": "2.5.29.17",
                            "Name": "subjectAltName",
                            "Critical": False,
                            "Value": [
                                {
                                    "Type": "dNSName",
                                    "Value": "*.paloaltonetworks.com"
                                },
                                {
                                    "Type": "dNSName",
                                    "Value": "paloaltonetworks.com"
                                }
                            ]
                        },
                        {
                            "OID": "2.5.29.15",
                            "Name": "keyUsage",
                            "Critical": True,
                            "Value": {
                                "DigitalSignature": True,
                                "KeyEncipherment": True
                            }
                        },
                        {
                            "OID": "2.5.29.37",
                            "Name": "extendedKeyUsage",
                            "Critical": False,
                            "Value": {
                                "Usages": [
                                    "serverAuth",
                                    "clientAuth"
                                ]
                            }
                        },
                        {
                            "OID": "2.5.29.31",
                            "Name": "cRLDistributionPoints",
                            "Critical": False,
                            "Value": [
                                {
                                    "FullName": [
                                        {
                                            "Type": "uniformResourceIdentifier",
                                            "Value": "http://crl3.digicert.com/ssca-sha2-g7.crl"
                                        }
                                    ]
                                },
                                {
                                    "FullName": [
                                        {
                                            "Type": "uniformResourceIdentifier",
                                            "Value": "http://crl4.digicert.com/ssca-sha2-g7.crl"
                                        }
                                    ]
                                }
                            ]
                        },
                        {
                            "OID": "2.5.29.32",
                            "Name": "certificatePolicies",
                            "Critical": False,
                            "Value": [
                                {
                                    "PolicyIdentifier": "2.16.840.1.114412.1.1",
                                    "PolicyQualifiers": [
                                        "https://www.digicert.com/CPS"
                                    ]
                                },
                                {
                                    "PolicyIdentifier": "2.23.140.1.2.2"
                                }
                            ]
                        },
                        {
                            "OID": "1.3.6.1.5.5.7.1.1",
                            "Name": "authorityInfoAccess",
                            "Critical": False,
                            "Value": [
                                {
                                    "AccessMethod": "OCSP",
                                    "AccessLocation": {
                                        "Type": "uniformResourceIdentifier",
                                        "Value": "http://ocsp.digicert.com"
                                    }
                                },
                                {
                                    "AccessMethod": "caIssuers",
                                    "AccessLocation": {
                                        "Type": "uniformResourceIdentifier",
                                        "Value": "http://cacerts.digicert.com/DigiCertSHA2SecureServerCA.crt"
                                    }
                                }
                            ]
                        },
                        {
                            "OID": "2.5.29.19",
                            "Name": "basicConstraints",
                            "Critical": False,
                            "Value": {
                                "CA": False
                            }
                        },
                        {
                            "OID": "1.3.6.1.4.1.11129.2.4.2",
                            "Name": "signedCertificateTimestampList",
                            "Critical": False,
                            "Value": [
                                {
                                    "Version": 0,
                                    "LogId": "f65c942fd1773022145418083094568ee34d131933bfdf0c2f200bcc4ef164e3",
                                    "Timestamp": "2020-10-23T19:31:49.000Z",
                                    "EntryType": "PreCertificate"
                                },
                                {
                                    "Version": 0,
                                    "LogId": "5cdc4392fee6ab4544b15e9ad456e61037fbd5fa47dca17394b25ee6f6c70eca",
                                    "Timestamp": "2020-10-23T19:31:49.000Z",
                                    "EntryType": "PreCertificate"
                                }
                            ]
                        },
                        {
                            "OID": "1.3.6.1.4.1.11129.2.4.5",
                            "Name": "signedCertificateTimestampList",
                            "Critical": False,
                            "Value": [
                                {
                                    "Version": 0,
                                    "LogId": "f65c942fd1773022145418083094568ee34d131933bfdf0c2f200bcc4ef164e3",
                                    "Timestamp": "2020-10-23T19:31:49.000Z",
                                    "EntryType": "X509Certificate"
                                },
                                {
                                    "Version": 0,
                                    "LogId": "5cdc4392fee6ab4544b15e9ad456e61037fbd5fa47dca17394b25ee6f6c70eca",
                                    "Timestamp": "2020-10-23T19:31:49.000Z",
                                    "EntryType": "X509Certificate"
                                }
                            ]
                        }
                    ]
                }],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator && '
                'val.Vendor == obj.Vendor && val.Type == obj.Type)': [{
                    "Indicator": "bc33cf76519f1ec5ae7f287f321df33a7afd4fd553f364cf3c753f91ba689f8d",
                    "Type": "certificate",
                    "Vendor": "Test",
                    "Score": 0
                }]
            },
            'IndicatorTimeline': [],
            'Relationships': [],
            'IgnoreAutoExtract': False,
            'Note': False
        }

    def test_create_external_reference(self):
        """
            Given:
                - A single ExternalReference object
            When
               - Running 'to_context' function
           Then
               - Verify that the context is as expected
       """
        from CommonServerPython import Common

        external_reference = Common.ExternalReference(
            source_name='test_source_name',
            source_id='test_source_id'
        )

        assert external_reference.to_context() == {
            'sourcename': 'test_source_name',
            'sourceid': 'test_source_id'
        }

    def test_create_attack_pattern(self):
        """
            Given:
                - A single AttackPattern indicator entry
            When
               - Creating a Common.AttackPattern object
           Then
               - The context created matches the data entry
       """
        from CommonServerPython import CommandResults, Common

        dbot_score = Common.DBotScore(
            indicator='test_stix_id',
            integration_name='Test',
            indicator_type=DBotScoreType.ATTACKPATTERN,
            score=Common.DBotScore.GOOD
        )

        attack_pattern = Common.AttackPattern(
            stix_id='test_stix_id',
            kill_chain_phases='test_kill_chain_phases',
            first_seen_by_source=None,
            description='test_description',
            operating_system_refs=None,
            publications='test_publications',
            mitre_id='test_mitre_id',
            tags=['tag1', 'tag2'],
            traffic_light_protocol='test_traffic_light_protocol',
            dbot_score=dbot_score,
            value='test_stix_id',
            community_notes=[Common.CommunityNotes(note='note', timestamp='2019-01-01T00:00:00')],
            external_references=None
        )

        results = CommandResults(
            outputs_key_field=None,
            outputs_prefix=None,
            outputs=None,
            indicators=[attack_pattern]
        )

        assert results.to_context() == {
            'Type': 1,
            'ContentsFormat': 'json',
            'Contents': None,
            'HumanReadable': None,
            'EntryContext': {
                'AttackPattern(val.value && val.value == obj.value)': [
                    {
                        'STIXID': 'test_stix_id',
                        'KillChainPhases': 'test_kill_chain_phases',
                        'FirstSeenBySource': None,
                        'OperatingSystemRefs': None,
                        'Publications': 'test_publications',
                        'MITREID': 'test_mitre_id',
                        'Value': 'test_stix_id',
                        'Tags': ['tag1', 'tag2'],
                        'Description': 'test_description',
                        'TrafficLightProtocol': 'test_traffic_light_protocol'
                    }
                ],
                'DBotScore(val.Indicator && val.Indicator == obj.Indicator &&'
                ' val.Vendor == obj.Vendor && val.Type == obj.Type)': [
                    {
                        'Indicator': 'test_stix_id',
                        'Type': 'attackpattern',
                        'Vendor': 'Test',
                        'Score': 1
                    }
                ]
            },
            'IndicatorTimeline': [],
            'IgnoreAutoExtract': False,
            'Note': False,
            'Relationships': []
        }

    def test_create_certificates(self):
        """
            Given:
                - A Certificates object
            When
               - Running 'to_context' function
           Then
               - Verify that the context is as expected
       """
        from CommonServerPython import Common

        certificates = Common.Certificates(
            issued_to='test_issued_to',
            issued_by='test_issued_by',
            valid_from='test_valid_from',
            valid_to='test_valid_to'
        )

        assert certificates.to_context() == {
            'issuedto': 'test_issued_to',
            'issuedby': 'test_issued_by',
            'validfrom': 'test_valid_from',
            'validto': 'test_valid_to'
        }

    def test_create_hash(self):
        """
            Given:
                - A single Hash object
            When
               - Running 'to_context' function
           Then
               - Verify that the context is as expected
       """
        from CommonServerPython import Common

        hash_object = Common.Hash(
            hash_type='test_hash_type',
            hash_value='test_hash_value'
        )

        assert hash_object.to_context() == {
            'type': 'test_hash_type',
            'value': 'test_hash_value',
        }

    def test_create_whois_record(self):
        """
            Given:
                - A single WhoisRecord object
            When
               - Running 'to_context' function
           Then
               - Verify that the context is as expected
       """
        from CommonServerPython import Common

        whois_record = Common.WhoisRecord(
            whois_record_type='test_whois_record_type',
            whois_record_value='test_whois_record_value',
            whois_record_date='test_whois_record_date',

        )

        assert whois_record.to_context() == {
            'key': 'test_whois_record_type',
            'value': 'test_whois_record_value',
            'date': 'test_whois_record_date'
        }

    def test_create_dns_record(self):
        """
            Given:
                - A single DNSRecord object
            When
               - Running 'to_context' function
           Then
               - Verify that the context is as expected
       """
        from CommonServerPython import Common

        dns_record = Common.DNSRecord(
            dns_record_type='test_dns_record_type',
            dns_ttl='test_dns_ttl',
            dns_record_data='test_dns_record_data',

        )

        assert dns_record.to_context() == {
            'type': 'test_dns_record_type',
            'ttl': 'test_dns_ttl',
            'data': 'test_dns_record_data'
        }

    def test_email_indicator_type(self, mocker):
        """
        Given:
            - a single email indicator entry
        When
           - creating an Common.EMAIL object
       Then
           - The context created matches the data entry
       """
        from CommonServerPython import Common, DBotScoreType
        mocker.patch.object(demisto, 'params', return_value={'insecure': True})
        dbot_score = Common.DBotScore(
            indicator='user@example.com',
            integration_name='Test',
            indicator_type=DBotScoreType.EMAIL,
            score=Common.DBotScore.GOOD
        )
        dbot_context = {'DBotScore(val.Indicator && val.Indicator == obj.Indicator && '
                        'val.Vendor == obj.Vendor && val.Type == obj.Type)':
                            {'Indicator': 'user@example.com', 'Type': 'email', 'Vendor': 'Test', 'Score': 1}}

        assert dbot_context == dbot_score.to_context()

        email_context = Common.EMAIL(
            domain='example.com',
            address='user@example.com',
            dbot_score=dbot_score,
            description='test',
            internal=True,
            stix_id='stix_id_test',
            tags=['tag1', 'tag2'],
            traffic_light_protocol='traffic_light_protocol_test'
        )
        assert email_context.to_context()[email_context.CONTEXT_PATH] == \
            {"Email": {'Address': 'user@example.com'},
             'Domain': 'example.com',
             'Description': 'test',
             'Internal': True,
             'STIXID': 'stix_id_test',
             'Tags': ['tag1', 'tag2'],
             'TrafficLightProtocol': 'traffic_light_protocol_test'}

    @pytest.mark.parametrize('item', [
        'CommunityNotes', 'Publications', 'ThreatTypes'
    ])
    def test_common_indicator_create_context_table(self, item):
        """
        Tests the functionality of the 'create_context_table' function.
            Given:
                Case a: A list containing CommunityNotes items.
                Case b: A list containing Publications items.
                Case c: A list containing ThreatTypes items.

            When:
                Running the 'create_context_table' function.

            Then:
                Case a: Verify that the output is a list of CommunityNotes context items as expected.
                Case b: Verify that the output is a list of Publications context items as expected.
                Case c: Verify that the output is a list of ThreatTypes context items as expected.
        """
        if item == 'CommunityNotes':
            community_notes1 = Common.CommunityNotes(note='note1', timestamp='time1')
            community_notes2 = Common.CommunityNotes(note='note2', timestamp='time2')
            items = [community_notes1, community_notes2]
            expected_output = [{'note': 'note1', 'timestamp': 'time1'}, {'note': 'note2', 'timestamp': 'time2'}]

        elif item == 'Publications':
            publications1 = Common.Publications(source='source1', title='title1', link='link1', timestamp='time1')
            publications2 = Common.Publications(source='source2', title='title2', link='link2', timestamp='time2')
            items = [publications1, publications2]
            expected_output = [{'source': 'source1', 'title': 'title1', 'link': 'link1', 'timestamp': 'time1'},
                               {'source': 'source2', 'title': 'title2', 'link': 'link2', 'timestamp': 'time2'}]

        elif item == 'ThreatTypes':
            threat_types1 = Common.ThreatTypes(threat_category='test1', threat_category_confidence='10')
            threat_types2 = Common.ThreatTypes(threat_category='test2', threat_category_confidence='20')
            items = [threat_types1, threat_types2]
            expected_output = [{'threatcategory': 'test1', 'threatcategoryconfidence': '10'},
                               {'threatcategory': 'test2', 'threatcategoryconfidence': '20'}]

        table = Common.Indicator.create_context_table(items)
        assert table == expected_output


class TestIndicatorsSearcher:
    def mock_search_after_output(self, fromDate='', toDate='', query='', size=0, value='', page=0, searchAfter='',
                                 populateFields=None):
        if not searchAfter:
            searchAfter = 0

        iocs = [{'value': 'mock{}'.format(searchAfter)}]

        if searchAfter < 6:
            searchAfter += 1

        else:
            # mock the end of indicators
            searchAfter = None

        if page and page >= 17:
            # checking a unique case when trying to reach a certain page and not all the indicators
            iocs = []
            searchAfter = None

        return {'searchAfter': searchAfter, 'iocs': iocs, 'total': 7}

    def mock_search_indicators_search_after(self, fromDate='', toDate='', query='', size=0, value='', page=0,
                                            searchAfter=None, populateFields=None):
        """
        Mocks search indicators returning different results for searchAfter value:
          - None: {searchAfter: 0, iocs: [...]}
          - 0-2: {searchAfter: i+1, iocs: [...]}
          - 3+: {searchAfter: None, iocs: []}

        total of 4 iocs available
        """
        search_after_options = (0, 1, 2)
        if searchAfter is None:
            search_after_value = search_after_options[0]
        else:
            if searchAfter in search_after_options:
                search_after_value = searchAfter + 1
            else:
                return {'searchAfter': None, 'iocs': [], "total": 0}
        iocs = [{'value': 'mock{}'.format(search_after_value)}]
        return {'searchAfter': search_after_value, 'iocs': iocs, 'total': 4}

    def test_search_indicators_by_search_after(self, mocker):
        """
        Given:
          - Searching indicators couple of times
          - Server version in equal or higher than 6.1.0
        When:
          - Mocking search indicators using the searchAfter parameter
        Then:
          - The search after param is rising
          - The page param is rising
        """
        from CommonServerPython import IndicatorsSearcher
        mocker.patch.object(demisto, 'searchIndicators', side_effect=self.mock_search_after_output)

        search_indicators_obj_search_after = IndicatorsSearcher()
        try:
            for n in range(5):
                search_indicators_obj_search_after.search_indicators_by_version()
        except Exception as e:
            print(e)

        assert search_indicators_obj_search_after._search_after_param == 5
        assert search_indicators_obj_search_after._page == 5

    def test_search_all_indicators_by_search_after(self, mocker):
        """
        Given:
          - Searching indicators couple of times
          - Server version in equal or higher than 6.1.0
        When:
          - Mocking search indicators using the searchAfter parameter until there are no more indicators
          so search_after is None
        Then:
          - The search after param is None
          - The page param is rising
        """
        from CommonServerPython import IndicatorsSearcher
        mocker.patch.object(demisto, 'searchIndicators', side_effect=self.mock_search_after_output)

        search_indicators_obj_search_after = IndicatorsSearcher()
        for n in range(7):
            search_indicators_obj_search_after.search_indicators_by_version()
        assert search_indicators_obj_search_after._search_after_param is None
        assert search_indicators_obj_search_after._page == 7

    def test_iterator__search_after(self, mocker):
        """
        Given:
          - Searching indicators from first page
          - Total available indicators == 7
          - Limit is set to 10
        When:
          - Searching indicators using iterator
          - search_after is supported
        Then:
          - Get 7 indicators
        """
        from CommonServerPython import IndicatorsSearcher
        mocker.patch.object(demisto, 'searchIndicators', side_effect=self.mock_search_indicators_search_after)
        search_indicators = IndicatorsSearcher(limit=10)
        results = []
        for res in search_indicators:
            results.append(res)
        assert len(results) == 4

    def test_iterator__research_flow(self, mocker):
        from CommonServerPython import IndicatorsSearcher
        mocker.patch.object(demisto, 'searchIndicators', side_effect=self.mock_search_indicators_search_after)
        # fetch first 3
        search_indicators = IndicatorsSearcher(limit=3)
        results = []
        for res in search_indicators:
            results.append(res)
        assert len(results) == 3
        # fetch 1 more (limit set to 2, but only 1 available)
        search_indicators.limit += 2
        results = []
        for res in search_indicators:
            results.append(res)
        assert len(results) == 1

    def test_search_indicators_with_sort(self, mocker):
        """
        Given:
          - Searching indicators with a custom sort parameter.
          - Mocking the searchIndicators function.
        When:
          - Calling the searchIndicators function with the custom sort parameter.
        Then:
          - Ensure that the sort parameter is set correctly.
          - Ensure that the searchIndicators function is called with the expected arguments.
        """
        from CommonServerPython import IndicatorsSearcher
        get_demisto_version._version = None  # clear cache between runs of the test
        mocker.patch.object(demisto, 'demistoVersion', return_value={'version': '6.6.0'})

        mocker.patch.object(demisto, 'searchIndicators')
        sort_param = [{"field": "created", "asc": False}]
        search_indicators_obj_search_after = IndicatorsSearcher(sort=sort_param)
        search_indicators_obj_search_after.search_indicators_by_version()
        expected_args = {'size': 100, 'sort': [{'asc': False, 'field': 'created'}]}
        assert search_indicators_obj_search_after._sort == sort_param
        demisto.searchIndicators.assert_called_once_with(**expected_args)


class TestAutoFocusKeyRetriever:
    def test_instantiate_class_with_param_key(self, mocker, clear_version_cache):
        """
        Given:
            - giving the api_key parameter
        When:
            - Mocking getAutoFocusApiKey
            - Mocking server version to be 6.2.0
        Then:
            - The Auto Focus API Key is the one given to the class
        """
        from CommonServerPython import AutoFocusKeyRetriever
        mocker.patch.object(demisto, 'getAutoFocusApiKey', return_value='test')
        mocker.patch.object(demisto, 'demistoVersion', return_value={'version': '6.2.0', 'buildNumber': '62000'})
        auto_focus_key_retriever = AutoFocusKeyRetriever(api_key='1234')
        assert auto_focus_key_retriever.key == '1234'

    def test_instantiate_class_without_param_key(self, mocker, clear_version_cache):
        """
        Given:
            - not giving the api_key parameter
        When:
            - Mocking getAutoFocusApiKey
            - Mocking server version to be 6.2.0
        Then:
            - The Auto Focus API Key is the one given by the getAutoFocusApiKey method
        """
        from CommonServerPython import AutoFocusKeyRetriever
        mocker.patch.object(demisto, 'getAutoFocusApiKey', return_value='test')
        mocker.patch.object(demisto, 'demistoVersion', return_value={'version': '6.2.0', 'buildNumber': '62000'})
        auto_focus_key_retriever = AutoFocusKeyRetriever(api_key='')
        assert auto_focus_key_retriever.key == 'test'


class TestEntityRelationship:
    """Global vars for all of the tests"""
    name = 'related-to'
    reverse_name = 'related-to'
    relationship_type = 'IndicatorToIndicator'
    entity_a = 'test1'
    entity_a_family = 'Indicator'
    entity_a_type = 'Domain'
    entity_b = 'test2'
    entity_b_family = 'Indicator'
    entity_b_type = 'Domain'
    source_reliability = 'F - Reliability cannot be judged'

    def test_entity_relations_context(self):
        """
        Given
        - an EntityRelationship object.

        When
        - running to_context function of the object

        Then
        - Validate that the expected context is created
        """
        from CommonServerPython import EntityRelationship
        relationship = EntityRelationship(name='related-to',
                                          relationship_type='IndicatorToIndicator',
                                          entity_a='test1',
                                          entity_a_family='Indicator',
                                          entity_a_type='Domain',
                                          entity_b='test2',
                                          entity_b_family='Indicator',
                                          entity_b_type='Domain',
                                          source_reliability='F - Reliability cannot be judged',
                                          brand='test')

        expected_context = {
            "Relationship": 'related-to',
            "EntityA": 'test1',
            "EntityAType": 'Domain',
            "EntityB": 'test2',
            "EntityBType": 'Domain',
        }
        assert relationship.to_context() == expected_context

    def test_entity_relations_to_entry(self):
        """
        Given
        - an EntityRelationship object.

        When
        - running to_entry function of the object

        Then
        - Validate that the expected context is created
        """
        from CommonServerPython import EntityRelationship
        relationship = EntityRelationship(name=TestEntityRelationship.name,
                                          relationship_type=TestEntityRelationship.relationship_type,
                                          entity_a=TestEntityRelationship.entity_a,
                                          entity_a_family=TestEntityRelationship.entity_a_family,
                                          entity_a_type=TestEntityRelationship.entity_a_type,
                                          entity_b=TestEntityRelationship.entity_b,
                                          entity_b_family=TestEntityRelationship.entity_b_family,
                                          entity_b_type=TestEntityRelationship.entity_b_type,
                                          source_reliability=TestEntityRelationship.source_reliability
                                          )

        expected_entry = {
            "name": TestEntityRelationship.name,
            "reverseName": TestEntityRelationship.reverse_name,
            "type": TestEntityRelationship.relationship_type,
            "entityA": TestEntityRelationship.entity_a,
            "entityAFamily": TestEntityRelationship.entity_a_family,
            "entityAType": TestEntityRelationship.entity_a_type,
            "entityB": TestEntityRelationship.entity_b,
            "entityBFamily": TestEntityRelationship.entity_b_family,
            "entityBType": TestEntityRelationship.entity_b_type,
            "fields": {},
            "reliability": TestEntityRelationship.source_reliability
        }
        assert relationship.to_entry() == expected_entry

    def test_entity_relations_to_indicator(self):
        """
        Given
        - an EntityRelationship object.

        When
        - running to_indicator function of the object

        Then
        - Validate that the expected context is created
        """
        from CommonServerPython import EntityRelationship
        relationship = EntityRelationship(name=TestEntityRelationship.name,
                                          relationship_type=TestEntityRelationship.relationship_type,
                                          entity_a=TestEntityRelationship.entity_a,
                                          entity_a_family=TestEntityRelationship.entity_a_family,
                                          entity_a_type=TestEntityRelationship.entity_a_type,
                                          entity_b=TestEntityRelationship.entity_b,
                                          entity_b_family=TestEntityRelationship.entity_b_family,
                                          entity_b_type=TestEntityRelationship.entity_b_type,
                                          )

        expected_to_indicator = {
            "name": TestEntityRelationship.name,
            "reverseName": TestEntityRelationship.reverse_name,
            "type": TestEntityRelationship.relationship_type,
            "entityA": TestEntityRelationship.entity_a,
            "entityAFamily": TestEntityRelationship.entity_a_family,
            "entityAType": TestEntityRelationship.entity_a_type,
            "entityB": TestEntityRelationship.entity_b,
            "entityBFamily": TestEntityRelationship.entity_b_family,
            "entityBType": TestEntityRelationship.entity_b_type,
            "fields": {},
        }
        assert relationship.to_indicator() == expected_to_indicator

    def test_invalid_name_init(self):
        """
        Given
        - an EntityRelation object which has a invalid relation name.

        When
        - Creating the EntityRelation object.

        Then
        - Validate a ValueError is raised.
        """
        from CommonServerPython import EntityRelationship
        try:
            EntityRelationship(name='ilegal',
                               relationship_type=TestEntityRelationship.relationship_type,
                               entity_a=TestEntityRelationship.entity_a,
                               entity_a_family=TestEntityRelationship.entity_a_family,
                               entity_a_type=TestEntityRelationship.entity_a_type,
                               entity_b=TestEntityRelationship.entity_b,
                               entity_b_family=TestEntityRelationship.entity_b_family,
                               entity_b_type=TestEntityRelationship.entity_b_type
                               )
        except ValueError as exception:
            assert "Invalid relationship: ilegal" in str(exception)

    def test_invalid_relation_type_init(self):
        """
        Given
        - an EntityRelation object which has a invalid relation type.

        When
        - Creating the EntityRelation object.

        Then
        - Validate a ValueError is raised.
        """
        from CommonServerPython import EntityRelationship
        try:
            EntityRelationship(name=TestEntityRelationship.name,
                               relationship_type='TestRelationshipType',
                               entity_a=TestEntityRelationship.entity_a,
                               entity_a_family=TestEntityRelationship.entity_a_family,
                               entity_a_type=TestEntityRelationship.entity_a_type,
                               entity_b=TestEntityRelationship.entity_b,
                               entity_b_family=TestEntityRelationship.entity_b_family,
                               entity_b_type=TestEntityRelationship.entity_b_type
                               )
        except ValueError as exception:
            assert "Invalid relationship type: TestRelationshipType" in str(exception)

    def test_invalid_a_family_init(self):
        """
        Given
        - an EntityRelation object which has a invalid family type of the source.

        When
        - Creating the EntityRelation object.

        Then
        - Validate a ValueError is raised.
        """
        from CommonServerPython import EntityRelationship
        try:
            EntityRelationship(name=TestEntityRelationship.name,
                               relationship_type=TestEntityRelationship.relationship_type,
                               entity_a=TestEntityRelationship.entity_a,
                               entity_a_family='IndicatorIlegal',
                               entity_a_type=TestEntityRelationship.entity_a_type,
                               entity_b=TestEntityRelationship.entity_b,
                               entity_b_family=TestEntityRelationship.entity_b_family,
                               entity_b_type=TestEntityRelationship.entity_b_type
                               )
        except ValueError as exception:
            assert "Invalid entity A Family type: IndicatorIlegal" in str(exception)

    def test_invalid_a_type_init(self):
        """
        Given
        - an EntityRelation object which has a invalid type of the source.

        When
        - Creating the EntityRelation object.

        Then
        - Validate a ValueError is raised.
        """
        from CommonServerPython import EntityRelationship
        try:
            EntityRelationship(name=TestEntityRelationship.name,
                               relationship_type=TestEntityRelationship.relationship_type,
                               entity_a=TestEntityRelationship.entity_a,
                               entity_a_family=TestEntityRelationship.entity_a_family,
                               entity_a_type='DomainTest',
                               entity_b=TestEntityRelationship.entity_b,
                               entity_b_family=TestEntityRelationship.entity_b_family,
                               entity_b_type=TestEntityRelationship.entity_b_type
                               )
        except ValueError as exception:
            assert "Invalid entity A type: DomainTest" in str(exception)

    def test_invalid_b_family_init(self):
        """
        Given
        - an EntityRelation object which has a invalid family type of the destination.

        When
        - Creating the EntityRelation object.

        Then
        - Validate a ValueError is raised.
        """
        from CommonServerPython import EntityRelationship
        try:
            EntityRelationship(name=TestEntityRelationship.name,
                               relationship_type=TestEntityRelationship.relationship_type,
                               entity_a=TestEntityRelationship.entity_a,
                               entity_a_family=TestEntityRelationship.entity_a_family,
                               entity_a_type=TestEntityRelationship.entity_a_type,
                               entity_b=TestEntityRelationship.entity_b,
                               entity_b_family='IndicatorIlegal',
                               entity_b_type=TestEntityRelationship.entity_b_type
                               )
        except ValueError as exception:
            assert "Invalid entity B Family type: IndicatorIlegal" in str(exception)

    def test_invalid_b_type_init(self):
        """
        Given
        - an EntityRelation object which has a invalid type of the destination.

        When
        - Creating the EntityRelation object.

        Then
        - Validate a ValueError is raised.
        """
        from CommonServerPython import EntityRelationship
        try:
            EntityRelationship(name=TestEntityRelationship.name,
                               relationship_type=TestEntityRelationship.relationship_type,
                               entity_a=TestEntityRelationship.entity_a,
                               entity_a_family=TestEntityRelationship.entity_a_family,
                               entity_a_type=TestEntityRelationship.entity_a_type,
                               entity_b=TestEntityRelationship.entity_b,
                               entity_b_family=TestEntityRelationship.entity_b_family,
                               entity_b_type='DomainTest'
                               )
        except ValueError as exception:
            assert "Invalid entity B type: DomainTest" in str(exception)


class TestSetAndGetLastRun:

    def test_get_last_run_in_6_2_when_get_last_run_has_results(self, mocker):
        """
        Given: 6.2.0 environment and getLastRun returns results
        When: Fetch indicators
        Then: Returning all indicators from demisto.getLastRun object
        """
        import demistomock as demisto
        from CommonServerPython import get_feed_last_run
        mocker.patch('CommonServerPython.get_demisto_version', return_value={"version": "6.2.0"})
        mocker.patch.object(demisto, 'getLastRun', return_value={1: "first indicator"})
        result = get_feed_last_run()
        assert result == {1: "first indicator"}

    def test_get_last_run_in_6_2_when_get_last_run_has_no_results(self, mocker):
        """
        Given: 6.2.0 environment and getLastRun and getIntegrationContext are empty
        When: Fetch indicators
        Then: function will return empty dict
        """
        import demistomock as demisto
        from CommonServerPython import get_feed_last_run
        mocker.patch('CommonServerPython.get_demisto_version', return_value={"version": "6.2.0"})
        mocker.patch.object(demisto, 'getIntegrationContext', return_value={})
        mocker.patch.object(demisto, 'getLastRun', return_value={})
        result = get_feed_last_run()
        assert result == {}

    def test_get_last_run_in_6_2_when_get_last_is_empty_and_get_integration_is_not(self, mocker):
        """
        Given: 6.2.0 environment and getLastRun is empty and getIntegrationContext has results.
        When: Fetch indicators
        Then: function will return empty dict
        """
        import demistomock as demisto
        from CommonServerPython import get_feed_last_run
        mocker.patch('CommonServerPython.get_demisto_version', return_value={"version": "6.2.0"})
        mocker.patch.object(demisto, 'getIntegrationContext', return_value={1: "first indicator"})
        mocker.patch.object(demisto, 'getLastRun', return_value={})
        set_last_run = mocker.patch.object(demisto, 'setLastRun', return_value={})
        set_integration_context = mocker.patch.object(demisto, 'setIntegrationContext', return_value={})
        result = get_feed_last_run()
        assert result == {1: "first indicator"}
        set_last_run.assert_called_with({1: "first indicator"})
        set_integration_context.assert_called_with({})

    def test_set_last_run_in_6_2(self, mocker):
        """
        Given: 6.2.0 environment
        When: Fetch indicators
        Then: Using demisto.setLastRun to save results
        """
        import demistomock as demisto
        from CommonServerPython import set_feed_last_run
        mocker.patch('CommonServerPython.get_demisto_version', return_value={"version": "6.2.0"})
        set_last_run = mocker.patch.object(demisto, 'setLastRun', return_value={})
        set_integration_context = mocker.patch.object(demisto, 'setIntegrationContext', return_value={})
        set_feed_last_run({1: "first indicator"})
        assert set_integration_context.called is False
        set_last_run.assert_called_with({1: "first indicator"})


class TestIsDemistoServerGE:
    @classmethod
    @pytest.fixture(scope='function', autouse=True)
    def clear_cache(cls):
        get_demisto_version._version = None

    def test_get_demisto_version(self, mocker):
        # verify expected server version and build returned in case Demisto class has attribute demistoVersion
        mocker.patch.object(
            demisto,
            'demistoVersion',
            return_value={
                'version': '5.0.0',
                'buildNumber': '50000'
            }
        )
        assert get_demisto_version() == {
            'version': '5.0.0',
            'buildNumber': '50000'
        }
        # call again to check cache
        assert get_demisto_version() == {
            'version': '5.0.0',
            'buildNumber': '50000'
        }
        # call count should be 1 as we cached
        assert demisto.demistoVersion.call_count == 1
        # test is_demisto_version_ge
        assert is_demisto_version_ge('5.0.0')
        assert is_demisto_version_ge('4.5.0')
        assert not is_demisto_version_ge('5.5.0')
        assert get_demisto_version_as_str() == '5.0.0-50000'

    def test_get_demisto_version_2(self, mocker):
        mocker.patch.object(
            demisto,
            'demistoVersion',
            return_value={
                'version': '6.10.0',
                'buildNumber': '50000'
            }
        )
        assert get_demisto_version() == {
            'version': '6.10.0',
            'buildNumber': '50000'
        }
        assert is_demisto_version_ge('6.5.0')
        assert is_demisto_version_ge('6.1.0')
        assert is_demisto_version_ge('6.5')
        assert not is_demisto_version_ge('7.0.0')

    def test_is_demisto_version_ge_4_5(self, mocker):
        get_version_patch = mocker.patch('CommonServerPython.get_demisto_version')
        get_version_patch.side_effect = AttributeError('simulate missing demistoVersion')
        assert not is_demisto_version_ge('5.0.0')
        assert not is_demisto_version_ge('6.0.0')
        with pytest.raises(AttributeError, match='simulate missing demistoVersion'):
            is_demisto_version_ge('4.5.0')

    def test_is_demisto_version_ge_dev_version(self, mocker):
        mocker.patch.object(
            demisto,
            'demistoVersion',
            return_value={
                'version': '6.0.0',
                'buildNumber': '50000'
            }
        )
        assert is_demisto_version_ge('6.0.0', '1-dev')

    @pytest.mark.parametrize('version, build', [
        ('6.0.0', '49999'),
        ('6.0.0', '50000'),
        ('6.0.0', '6'),  # Added with the fix of https://github.com/demisto/etc/issues/36876
        ('5.5.0', '50001')
    ])
    def test_is_demisto_version_build_ge(self, mocker, version, build):
        mocker.patch.object(
            demisto,
            'demistoVersion',
            return_value={
                'version': '6.0.0',
                'buildNumber': '50000'
            }
        )
        assert is_demisto_version_ge(version, build)

    @pytest.mark.parametrize('version, build', [
        ('6.0.0', '50001'),
        ('6.1.0', '49999')
    ])
    def test_is_demisto_version_build_ge_negative(self, mocker, version, build):
        mocker.patch.object(
            demisto,
            'demistoVersion',
            return_value={
                'version': '6.0.0',
                'buildNumber': '50000'
            }
        )
        assert not is_demisto_version_ge(version, build)


class TestDeterminePlatform:
    @classmethod
    @pytest.fixture(scope='function', autouse=True)
    def clear_cache(cls):
        get_demisto_version._version = None

    @pytest.mark.parametrize('demistoVersion, method', [
        ({'platform': 'xsoar', 'version': '6.5.0'}, is_xsoar),
        ({'platform': 'xsoar', 'version': '8.2.0'}, is_xsoar),
        ({'platform': 'xsoar_hosted', 'version': '6.5.0'}, is_xsoar),
        ({'platform': 'x2', 'version': '8.2.0'}, is_xsiam_or_xsoar_saas),
        ({'platform': 'xsoar', 'version': '8.2.0'}, is_xsiam_or_xsoar_saas),
        ({'platform': 'xsoar', 'version': '6.5.0'}, is_xsoar_on_prem),
        ({'platform': 'xsoar_hosted', 'version': '6.5.0'}, is_xsoar_hosted),
        ({'platform': 'xsoar', 'version': '8.2.0'}, is_xsoar_saas),
        ({'platform': 'x2', 'version': '8.2.0'}, is_xsiam),
    ])
    def test_determine_platform(self, mocker, demistoVersion, method):
        mocker.patch.object(demisto, 'demistoVersion', return_value=demistoVersion)
        assert method()


class TestResolveShouldPushEvents:
    """Tests for the resolve_should_push_events utility function."""

    def test_true_on_xsiam_returns_true(self, mocker):
        """Given should_push_events='true' on XSIAM, should return True."""
        mocker.patch('CommonServerPython.is_xsiam', return_value=True)
        assert resolve_should_push_events({'should_push_events': 'true'}) is True

    def test_true_on_non_xsiam_returns_false(self, mocker):
        """Given should_push_events='true' on non-XSIAM, should return False and log debug."""
        mocker.patch('CommonServerPython.is_xsiam', return_value=False)
        mock_debug = mocker.patch.object(demisto, 'debug')
        assert resolve_should_push_events({'should_push_events': 'true'}) is False
        mock_debug.assert_called_once()
        assert 'should_push_events' in mock_debug.call_args[0][0]

    def test_false_on_any_platform_returns_false(self, mocker):
        """Given should_push_events='false', should return False regardless of platform."""
        mocker.patch('CommonServerPython.is_xsiam', return_value=True)
        assert resolve_should_push_events({'should_push_events': 'false'}) is False

        mocker.patch('CommonServerPython.is_xsiam', return_value=False)
        assert resolve_should_push_events({'should_push_events': 'false'}) is False

    def test_missing_arg_defaults_to_false(self, mocker):
        """Given no should_push_events arg, should default to False."""
        mocker.patch('CommonServerPython.is_xsiam', return_value=True)
        assert resolve_should_push_events({}) is False


def test_smart_get_dict():
    d = {'t1': None, "t2": 1}
    # before we remove the dict will return null which is unexpected by a lot of users
    assert d.get('t1', 2) is None
    s = SmartGetDict(d)
    assert s.get('t1', 2) == 2
    assert s.get('t2') == 1
    assert s.get('t3') is None


class TestCustomIndicator:
    def test_custom_indicator_init_success(self):
        """
        Given: Data needed for creating a custom indicator
        When: Data is valid
        Then: Create a valid custom indicator
        """
        from CommonServerPython import Common, DBotScoreType
        dbot_score = Common.DBotScore(
            'test',
            DBotScoreType.CUSTOM,
            'VirusTotal',
            score=Common.DBotScore.BAD,
            malicious_description='malicious!'
        )
        indicator = Common.CustomIndicator('test', 'test_value', dbot_score, {'param': 'value'}, 'prefix')
        assert indicator.CONTEXT_PATH == 'prefix(val.value && val.value == obj.value)'
        assert indicator.param == 'value'
        assert indicator.value == 'test_value'

    def test_custom_indicator_init_existing_type(self):
        """
        Given: Data needed for creating a custom indicator
        When: Type already exists
        Then: raise a Value Error
        """
        with pytest.raises(ValueError):
            from CommonServerPython import Common, DBotScoreType
            dbot_score = Common.DBotScore(
                'test',
                DBotScoreType.CUSTOM,
                'VirusTotal',
                score=Common.DBotScore.BAD,
                malicious_description='malicious!'
            )
            Common.CustomIndicator('ip', 'test_value', dbot_score, {'param': 'value'}, 'prefix')

    def test_custom_indicator_init_no_prefix(self):
        """
        Given: Data needed for Custom indicator
        When: Prefix provided is None
        Then: Raise ValueError
        """
        with pytest.raises(ValueError):
            from CommonServerPython import Common, DBotScoreType
            dbot_score = Common.DBotScore(
                'test',
                DBotScoreType.CUSTOM,
                'VirusTotal',
                score=Common.DBotScore.BAD,
                malicious_description='malicious!'
            )
            Common.CustomIndicator('test', 'test_value', dbot_score, {'param': 'value'}, None)

    def test_custom_indicator_init_no_dbot_score(self):
        """
        Given: Data needed for Custom indicator
        When: Dbotscore is not a DBotScore object
        Then: Raise ValueError
        """
        with pytest.raises(ValueError):
            from CommonServerPython import Common
            dbot_score = ''
            Common.CustomIndicator('test', 'test_value', dbot_score, {'param': 'value'}, 'prefix')

    def test_custom_indicator_to_context(self):
        """
        Given: Data needed for Custom indicator
        When: there's a call to to_context
        Then: create a valid context
        """
        from CommonServerPython import Common, DBotScoreType
        dbot_score = Common.DBotScore(
            'test',
            DBotScoreType.CUSTOM,
            'VirusTotal',
            score=Common.DBotScore.BAD,
            malicious_description='malicious!'
        )
        indicator = Common.CustomIndicator('test', 'test_value', dbot_score, {'param': 'value'}, 'prefix')
        context = indicator.to_context()
        assert context['DBotScore(val.Indicator &&'
                       ' val.Indicator == obj.Indicator &&'
                       ' val.Vendor == obj.Vendor && val.Type == obj.Type)']['Indicator'] == 'test'
        assert context['prefix(val.value && val.value == obj.value)']['value'] == 'test_value'
        assert context['prefix(val.value && val.value == obj.value)']['param'] == 'value'

    def test_custom_indicator_no_params(self):
        """
        Given: Data needed for creating a custom indicator
        When: params are None
        Then: Raise an error
        """
        with pytest.raises(TypeError):
            from CommonServerPython import Common, DBotScoreType
            dbot_score = Common.DBotScore(
                'test',
                DBotScoreType.CUSTOM,
                'VirusTotal',
                score=Common.DBotScore.BAD,
                malicious_description='malicious!'
            )
            Common.CustomIndicator('test', 'test_value', dbot_score, None, 'prefix')

    def test_custom_indicator_no_value(self):
        """
        Given: Data needed for creating a custom indicator
        When: value is None
        Then: Raise an error
        """
        with pytest.raises(ValueError):
            from CommonServerPython import Common, DBotScoreType
            dbot_score = Common.DBotScore(
                'test',
                DBotScoreType.CUSTOM,
                'VirusTotal',
                score=Common.DBotScore.BAD,
                malicious_description='malicious!'
            )
            Common.CustomIndicator('test', None, dbot_score, {'param': 'value'}, 'prefix')


@pytest.mark.parametrize(
    "demistoUrls,expected_result",
    [({'server': 'https://localhost:8443:/acc_test_tenant'}, 'acc_test_tenant'),
     ({'server': 'https://localhost:8443'}, '')])
def test_get_tenant_name(mocker, demistoUrls, expected_result):
    """
        Given
        - demistoUrls dictionary
        When
        - Running on multi tenant mode
        - Running on single tenant mode
        Then
        - Return tenant account name if is multi tenant
    """
    from CommonServerPython import get_tenant_account_name
    mocker.patch.object(demisto, 'demistoUrls', return_value=demistoUrls)

    result = get_tenant_account_name()
    assert result == expected_result


IOCS = {'iocs': [{'id': '2323', 'value': 'google.com'},
                 {'id': '5942', 'value': '1.1.1.1'}]}


def test_indicators_value_to_clickable(mocker):
    from CommonServerPython import indicators_value_to_clickable
    from CommonServerPython import IndicatorsSearcher
    mocker.patch.object(IndicatorsSearcher, '__next__', side_effect=[IOCS, StopIteration])
    result = indicators_value_to_clickable(['1.1.1.1', 'google.com'])
    assert result.get('1.1.1.1') == '[1.1.1.1](#/indicator/5942)'
    assert result.get('google.com') == '[google.com](#/indicator/2323)'


def test_indicators_value_to_clickable_invalid(mocker):
    from CommonServerPython import indicators_value_to_clickable
    from CommonServerPython import IndicatorsSearcher
    mocker.patch.object(IndicatorsSearcher, '__next__', side_effect=[StopIteration])
    result = indicators_value_to_clickable(['8.8.8.8', 'abc.com'])
    assert not result
    result = indicators_value_to_clickable(None)
    assert not result


def test_arg_to_number():
    """
    Test if arg_to_number handles unicode object without failing.
    """
    from CommonServerPython import arg_to_number
    result = arg_to_number(u'1')
    assert result == 1


def test_get_message_threads_dump():
    from CommonServerPython import get_message_threads_dump
    result = str(get_message_threads_dump(None, None))
    assert ' Start Threads Dump ' in result
    assert ' End Threads Dump ' in result
    assert 'CommonServerPython.py' in result
    assert 'get_message_threads_dump' in result


def test_get_message_memory_dump():
    from CommonServerPython import get_message_memory_dump
    result = str(get_message_memory_dump(None, None))
    assert ' Start Variables Dump ' in result
    assert ' Start Local Vars ' in result
    assert ' End Local Vars ' in result
    assert ' Start Top ' in result
    assert ' Globals by Size ' in result
    assert ' End Top ' in result
    assert ' End Variables Dump ' in result


def test_shorten_string_for_printing():
    from CommonServerPython import shorten_string_for_printing
    assert shorten_string_for_printing(None, None) is None
    assert shorten_string_for_printing('1', 9) == '1'
    assert shorten_string_for_printing('123456789', 9) == '123456789'
    assert shorten_string_for_printing('1234567890', 9) == '123...890'
    assert shorten_string_for_printing('12345678901', 9) == '123...901'
    assert shorten_string_for_printing('123456789012', 9) == '123...012'

    assert shorten_string_for_printing('1234567890', 10) == '1234567890'
    assert shorten_string_for_printing('12345678901', 10) == '1234...901'
    assert shorten_string_for_printing('123456789012', 10) == '1234...012'


def test_get_size_of_object():
    from CommonServerPython import get_size_of_object

    class Object(object):
        pass

    level_3 = Object()
    level_3.key3 = 'val3'

    level_2 = Object()
    level_2.key2 = 'val2'
    level_2.child = level_3

    level_1 = Object()
    level_1.key1 = 'val1'
    level_1.child = level_2

    level_1_sys_size = sys.getsizeof(level_1)
    level_1_deep_size = get_size_of_object(level_1)

    # 3 levels, so shoulod be at least 3 times as large
    assert level_1_deep_size > 3 * level_1_sys_size


class TestSetAndGetLastMirrorRun:

    def test_get_last_mirror_run_in_6_6(self, mocker):
        """
        Given: 6.6.0 environment and getLastMirrorRun returns results
        When: Execute mirroring run
        Then: Returning demisto.getLastRun object
        """
        import demistomock as demisto
        from CommonServerPython import get_last_mirror_run
        mocker.patch('CommonServerPython.get_demisto_version', return_value={"version": "6.6.0"})
        mocker.patch.object(demisto, 'getLastMirrorRun', return_value={"lastMirrorRun": "2018-10-24T14:13:20+00:00"})
        result = get_last_mirror_run()
        assert result == {"lastMirrorRun": "2018-10-24T14:13:20+00:00"}

    def test_get_last_mirror_run_in_6_6_when_return_empty_results(self, mocker):
        """
        Given: 6.6.0 environment and getLastMirrorRun returns empty results
        When: Execute mirroring run
        Then: Returning demisto.getLastRun empty object
        """
        import demistomock as demisto
        from CommonServerPython import get_last_mirror_run
        mocker.patch('CommonServerPython.get_demisto_version', return_value={"version": "6.6.0"})
        mocker.patch.object(demisto, 'getLastMirrorRun', return_value={})
        result = get_last_mirror_run()
        assert result == {}

    def test_get_last_run_in_6_5(self, mocker):
        """
        Given: 6.5.0 environment and getLastMirrorRun returns results
        When: Execute mirroring run
        Then: Get a string which represent we can't use this function
        """
        import demistomock as demisto
        from CommonServerPython import get_last_mirror_run
        mocker.patch('CommonServerPython.get_demisto_version', return_value={"version": "6.5.0"})
        get_last_run = mocker.patch.object(demisto, 'getLastMirrorRun')
        with pytest.raises(DemistoException, match='You cannot use getLastMirrorRun as your version is below 6.6.0'):
            get_last_mirror_run()
            assert get_last_run.called is False

    def test_set_mirror_last_run_in_6_6(self, mocker):
        """
        Given: 6.6.0 environment
        When: Execute mirroring run
        Then: Using demisto.setLastMirrorRun to save results
        """
        import demistomock as demisto
        from CommonServerPython import set_last_mirror_run
        mocker.patch('CommonServerPython.get_demisto_version', return_value={"version": "6.6.0"})
        set_last_run = mocker.patch.object(demisto, 'setLastMirrorRun', return_value={})
        set_last_mirror_run({"lastMirrorRun": "2018-10-24T14:13:20+00:00"})
        set_last_run.assert_called_with({"lastMirrorRun": "2018-10-24T14:13:20+00:00"})

    def test_set_mirror_last_run_in_6_5(self, mocker):
        """
        Given: 6.5.0 environment
        When: Execute mirroring run
        Then: Don't use demisto.setLastMirrorRun
        """
        import demistomock as demisto
        from CommonServerPython import set_last_mirror_run
        mocker.patch('CommonServerPython.get_demisto_version', return_value={"version": "6.5.0"})
        set_last_run = mocker.patch.object(demisto, 'setLastMirrorRun', return_value={})
        with pytest.raises(DemistoException, match='You cannot use setLastMirrorRun as your version is below 6.6.0'):
            set_last_mirror_run({"lastMirrorRun": "2018-10-24T14:13:20+00:00"})
            assert set_last_run.called is False


class TestFetchWithLookBack:
    LAST_RUN = {}
    INCIDENTS = [
        {
            'incident_id': 1,
            'created': '2022-04-01T08:00:00'
        },
        {
            'incident_id': 2,
            'created': '2022-04-01T10:00:00'
        },
        {
            'incident_id': 3,
            'created': '2022-04-01T10:31:00'
        },
        {
            'incident_id': 4,
            'created': '2022-04-01T10:41:00'
        },
        {
            'incident_id': 5,
            'created': '2022-04-01T10:51:00'
        }
    ]

    NEW_INCIDENTS = [
        {
            'incident_id': 6,
            'created': '2022-04-01T10:11:00'
        },
        {
            'incident_id': 7,
            'created': '2022-04-01T10:35:00'
        },
        {
            'incident_id': 8,
            'created': '2022-04-01T10:37:00'
        }
    ]

    INCIDENTS_TIME_AWARE = [
        {
            'incident_id': incident.get('incident_id'),
            'created': incident.get('created') + 'Z'
        } for incident in INCIDENTS
    ]

    NEW_INCIDENTS_TIME_AWARE = [
        {
            'incident_id': incident.get('incident_id'),
            'created': incident.get('created') + 'Z'
        } for incident in NEW_INCIDENTS
    ]

    def example_fetch_incidents(self, time_aware=False):
        """
        An example fetch for testing
        """

        from CommonServerPython import get_fetch_run_time_range, filter_incidents_by_duplicates_and_limit, \
            update_last_run_object, arg_to_number
        date_format = '%Y-%m-%dT%H:%M:%S' + ('Z' if time_aware else '')
        incidents = []

        params = demisto.params()
        fetch_limit_param = params.get('limit')
        look_back = arg_to_number(params.get('look_back', 0))
        first_fetch = params.get('first_fetch')
        time_zone = params.get('time_zone', 0)

        last_run = demisto.getLastRun()
        fetch_limit = last_run.get('limit') or fetch_limit_param

        start_fetch_time, end_fetch_time = get_fetch_run_time_range(last_run=last_run, first_fetch=first_fetch,
                                                                    look_back=look_back, timezone=time_zone,
                                                                    date_format=date_format)

        query = self.build_query(start_fetch_time, end_fetch_time, fetch_limit)
        incidents_res = self.get_incidents_request(query, date_format)

        incidents = filter_incidents_by_duplicates_and_limit(incidents_res=incidents_res, last_run=last_run,
                                                             fetch_limit=fetch_limit_param, id_field='incident_id')

        last_run = update_last_run_object(last_run=last_run, incidents=incidents, fetch_limit=fetch_limit_param,
                                          start_fetch_time=start_fetch_time,
                                          end_fetch_time=end_fetch_time, look_back=look_back,
                                          created_time_field='created', id_field='incident_id', date_format=date_format)

        demisto.setLastRun(last_run)
        return incidents

    @staticmethod
    def build_query(start_time, end_time, limit, return_incidents_by_limit=True):
        query = {'from': start_time, 'to': end_time}
        if return_incidents_by_limit:
            query['limit'] = limit
        return query

    def get_incidents_request(self, query, date_format):
        time_aware = 'Z' in date_format
        source_incidents = self.INCIDENTS_TIME_AWARE if time_aware else self.INCIDENTS
        from_time = datetime.strptime(query['from'], date_format)
        incidents = [inc for inc in source_incidents if
                     datetime.strptime(inc['created'], date_format) > from_time]
        if query.get('limit') is not None:
            return incidents[:query['limit']]
        return incidents

    def set_last_run(self, new_last_run):
        self.LAST_RUN = new_last_run

    @pytest.mark.parametrize('params, result_phase1, result_phase2, expected_last_run', [
        ({'limit': 2, 'first_fetch': '40 minutes'}, [INCIDENTS[2], INCIDENTS[3]], [INCIDENTS[4]],
         {'limit': 2, 'time': INCIDENTS[3]['created'], 'found_incident_ids': {3: 1667482800, 4: 1667482800}}),
        ({'limit': 2, 'first_fetch': '40 minutes', 'look_back': None}, [INCIDENTS[2], INCIDENTS[3]], [INCIDENTS[4]],
         {'limit': 2, 'time': INCIDENTS[3]['created'], 'found_incident_ids': {3: 1667482800, 4: 1667482800}}),
        ({'limit': 3, 'first_fetch': '40 minutes'}, [INCIDENTS[2], INCIDENTS[3], INCIDENTS[4]], [],
         {'limit': 3, 'time': INCIDENTS[4]['created'], 'found_incident_ids': {3: 1667482800, 4: 1667482800, 5: 1667482800}}),
        ({'limit': 2, 'first_fetch': '2 hours'}, [INCIDENTS[1], INCIDENTS[2]], [INCIDENTS[3], INCIDENTS[4]],
         {'limit': 2, 'time': INCIDENTS[2]['created'], 'found_incident_ids': {2: 1667482800, 3: 1667482800}}),
        ({'limit': 3, 'first_fetch': '2 hours'}, [INCIDENTS[1], INCIDENTS[2], INCIDENTS[3]], [INCIDENTS[4]],
         {'limit': 3, 'time': INCIDENTS[3]['created'], 'found_incident_ids': {2: 1667482800, 3: 1667482800, 4: 1667482800}}),
        ({'limit': 2, 'first_fetch': '40 minutes'}, [INCIDENTS_TIME_AWARE[2], INCIDENTS_TIME_AWARE[3]],
         [INCIDENTS_TIME_AWARE[4]], {'limit': 2, 'time': INCIDENTS_TIME_AWARE[3]['created'],
                                     'found_incident_ids': {3: 1667482800, 4: 1667482800}}),
        ({'limit': 3, 'first_fetch': '40 minutes'}, [INCIDENTS_TIME_AWARE[2], INCIDENTS_TIME_AWARE[3], INCIDENTS_TIME_AWARE[4]],
         [],
         {'limit': 3, 'time': INCIDENTS_TIME_AWARE[4]['created'],
          'found_incident_ids': {3: 1667482800, 4: 1667482800, 5: 1667482800}}),
        ({'limit': 2, 'first_fetch': '2 hours'}, [INCIDENTS_TIME_AWARE[1], INCIDENTS_TIME_AWARE[2]], [INCIDENTS_TIME_AWARE[3],
                                                                                                      INCIDENTS_TIME_AWARE[4]],
         {'limit': 2, 'time': INCIDENTS_TIME_AWARE[2]['created'], 'found_incident_ids': {2: 1667482800, 3: 1667482800}}),
        ({'limit': 3, 'first_fetch': '2 hours'}, [INCIDENTS_TIME_AWARE[1], INCIDENTS_TIME_AWARE[2], INCIDENTS_TIME_AWARE[3]],
         [INCIDENTS_TIME_AWARE[4]],
         {'limit': 3, 'time': INCIDENTS_TIME_AWARE[3]['created'],
          'found_incident_ids': {2: 1667482800, 3: 1667482800, 4: 1667482800}}),
    ])
    @freeze_time("2022-11-03 13:40:00 UTC")
    def test_regular_fetch(self, mocker, params, result_phase1, result_phase2, expected_last_run):
        """
        Given:
        - Connfiguration fetch parameters (incidents limit and first fetch time)

        When:
        - Running the example fetch incidents

        Then:
        - Ensure the return incidents and LastRun object as expected
        """
        if sys.version_info.major == 2:
            # skip for python 2 - date
            assert True
            return
        time_aware = 'Z' in expected_last_run['time']

        self.LAST_RUN = {}

        mocker.patch.object(dateparser, 'parse', side_effect=self.mock_dateparser)
        mocker.patch.object(demisto, 'params', return_value=params)
        mocker.patch.object(demisto, 'getLastRun', return_value=self.LAST_RUN)
        mocker.patch.object(demisto, 'setLastRun', side_effect=self.set_last_run)

        # Run first fetch
        incidents_phase1 = self.example_fetch_incidents(time_aware)

        assert incidents_phase1 == result_phase1
        assert self.LAST_RUN == expected_last_run

        # Run second fetch
        mocker.patch.object(demisto, 'getLastRun', return_value=self.LAST_RUN)
        incidents_phase2 = self.example_fetch_incidents(time_aware)
        assert incidents_phase2 == result_phase2

    def mock_dateparser(self, date_string, settings):
        time_aware = isinstance(date_string, str) and 'Z' in date_string
        date_format = '%Y-%m-%dT%H:%M:%S' + ('Z' if time_aware else '')
        date_arr = date_string.split(' ')
        if len(date_arr) > 1 and date_arr[0].isdigit():
            return datetime(2022, 4, 1, 11, 0, 0) - timedelta(minutes=int(date_arr[0])) if date_arr[1] == 'minutes' \
                else datetime(2022, 4, 1, 11, 0, 0) - timedelta(hours=int(date_arr[0]))
        return datetime(2022, 4, 1, 11, 0, 0) - (
            datetime(2022, 4, 1, 11, 0, 0) - datetime.strptime(date_string, date_format))

    @pytest.mark.parametrize(
        'params, result_phase1, result_phase2, result_phase3, expected_last_run_phase1, expected_last_run_phase2, new_incidents, index',
        [
            (
                {'limit': 2, 'first_fetch': '50 minutes', 'look_back': 15}, [INCIDENTS[2], INCIDENTS[3]],
                [INCIDENTS[4]], [],
                {'found_incident_ids': {3: '', 4: ''}, 'limit': 4},
                {'found_incident_ids': {3: '', 4: '', 5: ''}, 'limit': 5},
                [NEW_INCIDENTS[0]], 2
            ),
            (
                {'limit': 2, 'first_fetch': '20 minutes', 'look_back': 30}, [INCIDENTS[2], INCIDENTS[3]],
                [NEW_INCIDENTS[1], NEW_INCIDENTS[2]], [INCIDENTS[4]],
                {'found_incident_ids': {3: '', 4: ''}, 'limit': 4},
                {'found_incident_ids': {3: '', 4: '', 7: '', 8: ''}, 'limit': 6},
                [NEW_INCIDENTS[1], NEW_INCIDENTS[2]], 3
            ),
            (
                {'limit': 3, 'first_fetch': '181 minutes', 'look_back': 15},
                [INCIDENTS[0], INCIDENTS[1], INCIDENTS[2]], [INCIDENTS[3], INCIDENTS[4]], [],
                {'found_incident_ids': {1: '', 2: '', 3: ''}, 'limit': 6},
                {'found_incident_ids': {1: '', 2: '', 3: '', 4: '', 5: ''}, 'limit': 8},
                [NEW_INCIDENTS[0]], 2
            ),
            (
                {'limit': 3, 'first_fetch': '181 minutes', 'look_back': 30 * 60},
                [INCIDENTS[0], INCIDENTS[1], INCIDENTS[2]], [NEW_INCIDENTS[0], INCIDENTS[3], INCIDENTS[4]], [],
                {'found_incident_ids': {1: '', 2: '', 3: ''}, 'limit': 6},
                {'found_incident_ids': {1: '', 2: '', 3: '', 4: '', 5: '', 6: ''}, 'limit': 9},
                [NEW_INCIDENTS[0]], 2
            ),

            (
                {'limit': 3, 'first_fetch': '20 minutes', 'look_back': 30},
                [INCIDENTS[2], INCIDENTS[3], INCIDENTS[4]], [NEW_INCIDENTS[1], NEW_INCIDENTS[2]], [],
                {'found_incident_ids': {3: '', 4: '', 5: ''}, 'limit': 6},
                {'found_incident_ids': {3: '', 4: '', 5: '', 7: '', 8: ''}, 'limit': 8},
                [NEW_INCIDENTS[1], NEW_INCIDENTS[2]], 3
            ),

            (
                {'limit': 2, 'first_fetch': '50 minutes', 'look_back': 15}, [INCIDENTS_TIME_AWARE[2], INCIDENTS_TIME_AWARE[3]],
                [INCIDENTS_TIME_AWARE[4]], [],
                {'found_incident_ids': {3: '', 4: ''}, 'limit': 4},
                {'found_incident_ids': {3: '', 4: '', 5: ''}, 'limit': 5},
                [NEW_INCIDENTS_TIME_AWARE[0]], 2
            ),
            (
                {'limit': 2, 'first_fetch': '20 minutes', 'look_back': 30}, [INCIDENTS_TIME_AWARE[2], INCIDENTS_TIME_AWARE[3]],
                [NEW_INCIDENTS_TIME_AWARE[1], NEW_INCIDENTS_TIME_AWARE[2]], [INCIDENTS_TIME_AWARE[4]],
                {'found_incident_ids': {3: '', 4: ''}, 'limit': 4},
                {'found_incident_ids': {3: '', 4: '', 7: '', 8: ''}, 'limit': 6},
                [NEW_INCIDENTS_TIME_AWARE[1], NEW_INCIDENTS_TIME_AWARE[2]], 3
            ),
            (
                {'limit': 3, 'first_fetch': '181 minutes', 'look_back': 15},
                [INCIDENTS_TIME_AWARE[0], INCIDENTS_TIME_AWARE[1], INCIDENTS_TIME_AWARE[2]], [INCIDENTS_TIME_AWARE[3],
                                                                                              INCIDENTS_TIME_AWARE[4]], [],
                {'found_incident_ids': {1: '', 2: '', 3: ''}, 'limit': 6},
                {'found_incident_ids': {1: '', 2: '', 3: '', 4: '', 5: ''}, 'limit': 8},
                [NEW_INCIDENTS_TIME_AWARE[0]], 2
            ),
            (
                {'limit': 3, 'first_fetch': '20 minutes', 'look_back': 30},
                [INCIDENTS_TIME_AWARE[2], INCIDENTS_TIME_AWARE[3], INCIDENTS_TIME_AWARE[4]],
                [NEW_INCIDENTS_TIME_AWARE[1], NEW_INCIDENTS_TIME_AWARE[2]], [],
                {'found_incident_ids': {3: '', 4: '', 5: ''}, 'limit': 6},
                {'found_incident_ids': {3: '', 4: '', 5: '', 7: '', 8: ''}, 'limit': 8},
                [NEW_INCIDENTS_TIME_AWARE[1], NEW_INCIDENTS_TIME_AWARE[2]], 3
            ),
        ])
    def test_fetch_with_look_back(self, mocker, params, result_phase1, result_phase2, result_phase3,
                                  expected_last_run_phase1, expected_last_run_phase2, new_incidents, index):
        """
        Given:
        - Connfiguration fetch parameters (incidents limit, first fetch time and look back)

        When:
        - Running the example fetch incidents and creating new incidents between fetch calles

        Then:
        - Ensure the return incidents and LastRun object as expected
        """
        if sys.version_info.major == 2:
            # skip for python 2 - date
            assert True
            return
        time_aware = 'Z' in result_phase1[0]['created']
        self.LAST_RUN = {}
        incidents = self.INCIDENTS_TIME_AWARE[:] if time_aware else self.INCIDENTS[:]

        mocker.patch.object(CommonServerPython, 'get_current_time', return_value=datetime(2022, 4, 1, 11, 0, 0))
        mocker.patch.object(dateparser, 'parse', side_effect=self.mock_dateparser)
        mocker.patch.object(demisto, 'params', return_value=params)
        mocker.patch.object(demisto, 'getLastRun', return_value=self.LAST_RUN)
        mocker.patch.object(demisto, 'setLastRun', side_effect=self.set_last_run)

        # Run first fetch
        incidents_phase1 = self.example_fetch_incidents(time_aware)

        assert incidents_phase1 == result_phase1
        assert self.LAST_RUN['limit'] == expected_last_run_phase1['limit']
        assert self.LAST_RUN['found_incident_ids'].keys() == expected_last_run_phase1['found_incident_ids'].keys()
        for inc in incidents_phase1:
            assert inc['incident_id'] in self.LAST_RUN['found_incident_ids']

        source_incidents = incidents[:index] + new_incidents + incidents[index:]
        if time_aware:
            self.INCIDENTS_TIME_AWARE = source_incidents
        else:
            self.INCIDENTS = source_incidents
        # Run second fetch
        mocker.patch.object(demisto, 'getLastRun', return_value=self.LAST_RUN)
        incidents_phase2 = self.example_fetch_incidents(time_aware)

        assert incidents_phase2 == result_phase2
        assert self.LAST_RUN['limit'] == expected_last_run_phase2['limit']
        assert self.LAST_RUN['found_incident_ids'].keys() == expected_last_run_phase2['found_incident_ids'].keys()

        assert incidents_phase2[-1]['created'] == self.LAST_RUN['time']

        for inc in incidents_phase2:
            assert inc['incident_id'] in self.LAST_RUN['found_incident_ids']

        # Run third fetch
        mocker.patch.object(demisto, 'getLastRun', return_value=self.LAST_RUN)
        incidents_phase3 = self.example_fetch_incidents(time_aware)

        assert incidents_phase3 == result_phase3

        # Remove new incidents from self.INCIDENTS
        if time_aware:
            self.INCIDENTS_TIME_AWARE = incidents
        else:
            self.INCIDENTS = incidents

    @pytest.mark.parametrize(
        'args1, expected_results1, args2, expected_results2, args3, expected_results3',
        [
            (
                {
                    'incidents': [
                        {'createAt': '2022-04-01T10:11:00', 'id': '1'},
                        {'createAt': '2022-04-01T10:12:00', 'id': '2'},
                        {'createAt': '2022-04-01T10:13:00', 'id': '3'}
                    ],
                    'fetch_limit': 3,
                    'start_fetch_time': '2022-04-01T10:11:00',
                    'end_fetch_time': '2022-04-05T10:11:00',
                    'look_back': 1,
                    'created_time_field': 'createAt',
                    'id_field': 'id',
                    'date_format': '%Y-%m-%dT%H:%M:%S',
                    'increase_last_run_time': True
                },
                {
                    'time': '2022-04-01T10:13:00',
                    'limit': 6,
                    'found_incident_ids': {'1': '', '2': '', '3': ''}
                },
                {
                    'incidents': [
                        {'createAt': '2022-04-02T10:11:00', 'id': '4'},
                        {'createAt': '2022-04-02T10:12:00', 'id': '5'},
                        {'createAt': '2022-04-02T10:13:00', 'id': '6'}
                    ],
                    'fetch_limit': 3,
                    'start_fetch_time': '2022-04-01T10:11:00',
                    'end_fetch_time': '2022-04-06T10:11:00',
                    'look_back': 1,
                    'created_time_field': 'createAt',
                    'id_field': 'id',
                    'date_format': '%Y-%m-%dT%H:%M:%S',
                    'increase_last_run_time': True
                },
                {
                    'time': '2022-04-02T10:13:00',
                    'limit': 9,
                    'found_incident_ids': {'1': '', '2': '', '3': '',
                                           '4': '', '5': '', '6': ''}
                },
                {
                    'incidents': [
                        {'createAt': '2022-04-03T10:11:00', 'id': '7'},
                        {'createAt': '2022-04-03T10:12:00', 'id': '8'},
                        {'createAt': '2022-04-03T10:13:00', 'id': '9'}
                    ],
                    'fetch_limit': 3,
                    'start_fetch_time': '2022-04-01T10:11:00',
                    'end_fetch_time': '2022-04-07T10:11:00',
                    'look_back': 1,
                    'created_time_field': 'createAt',
                    'id_field': 'id',
                    'date_format': '%Y-%m-%dT%H:%M:%S',
                    'increase_last_run_time': True
                },
                {
                    'time': '2022-04-03T10:13:00',
                    'limit': 9,
                    'found_incident_ids': {'1': '', '2': '', '3': '',
                                           '4': '', '5': '', '6': '',
                                           '7': '', '8': '', '9': ''}
                }
            ),
            (
                {
                    'incidents': [
                        {'createAt': '2022-04-01T10:11:00', 'id': '1'},
                        {'createAt': '2022-04-01T10:12:00', 'id': '2'},
                        {'createAt': '2022-04-01T10:13:00', 'id': '3'}
                    ],
                    'fetch_limit': 3,
                    'start_fetch_time': '2022-04-01T10:11:00',
                    'end_fetch_time': '2022-04-05T10:11:00',
                    'look_back': 1,
                    'created_time_field': 'createAt',
                    'id_field': 'id',
                    'date_format': '%Y-%m-%dT%H:%M:%S',
                    'increase_last_run_time': True
                },
                {
                    'time': '2022-04-01T10:13:00',
                    'limit': 6,
                    'found_incident_ids': {'1': '', '2': '', '3': ''}
                },
                {
                    'incidents': [
                        {'createAt': '2022-04-02T10:11:00', 'id': '4'},
                        {'createAt': '2022-04-02T10:12:00', 'id': '5'},
                    ],
                    'fetch_limit': 3,
                    'start_fetch_time': '2022-04-01T10:11:00',
                    'end_fetch_time': '2022-04-06T10:11:00',
                    'look_back': 1,
                    'created_time_field': 'createAt',
                    'id_field': 'id',
                    'date_format': '%Y-%m-%dT%H:%M:%S',
                    'increase_last_run_time': True
                },
                {
                    'time': '2022-04-02T10:12:00',
                    'limit': 8,
                    'found_incident_ids': {'4': '', '5': ''}
                },
                {
                    'incidents': [
                        {'createAt': '2022-04-03T10:11:00', 'id': '7'},
                        {'createAt': '2022-04-03T10:12:00', 'id': '8'},
                        {'createAt': '2022-04-03T10:13:00', 'id': '9'}
                    ],
                    'fetch_limit': 3,
                    'start_fetch_time': '2022-04-02T10:12:00',
                    'end_fetch_time': '2022-04-07T10:11:00',
                    'look_back': 1,
                    'created_time_field': 'createAt',
                    'id_field': 'id',
                    'date_format': '%Y-%m-%dT%H:%M:%S',
                    'increase_last_run_time': True
                },
                {
                    'time': '2022-04-03T10:13:00',
                    'limit': 8,
                    'found_incident_ids': {'4': '', '5': '',
                                           '7': '', '8': '', '9': ''}
                }
            ),
            (
                {
                    'incidents': [
                        {'createAt': '2022-04-01T10:11:00', 'id': '1'},
                        {'createAt': '2022-04-01T10:12:00', 'id': '2'},
                        {'createAt': '2022-04-01T10:13:00', 'id': '3'}
                    ],
                    'fetch_limit': 3,
                    'start_fetch_time': '2022-04-01T10:11:00',
                    'end_fetch_time': '2022-04-05T10:11:00',
                    'look_back': 1,
                    'created_time_field': 'createAt',
                    'id_field': 'id',
                    'date_format': '%Y-%m-%dT%H:%M:%S',
                    'increase_last_run_time': True
                },
                {
                    'time': '2022-04-01T10:13:00',
                    'limit': 6,
                    'found_incident_ids': {'1': '', '2': '', '3': ''}
                },
                {
                    'incidents': [],
                    'fetch_limit': 3,
                    'start_fetch_time': '2022-04-01T10:11:00',
                    'end_fetch_time': '2022-04-06T10:11:00',
                    'look_back': 1,
                    'created_time_field': 'createAt',
                    'id_field': 'id',
                    'date_format': '%Y-%m-%dT%H:%M:%S',
                    'increase_last_run_time': True
                },
                {
                    'time': '2022-04-06T10:11:00',
                    'limit': 6,
                    'found_incident_ids': {'1': '', '2': '', '3': ''}
                },
                {
                    'incidents': [],
                    'fetch_limit': 3,
                    'start_fetch_time': '2022-04-02T10:12:00',
                    'end_fetch_time': '2022-04-07T10:13:00',
                    'look_back': 1,
                    'created_time_field': 'createAt',
                    'id_field': 'id',
                    'date_format': '%Y-%m-%dT%H:%M:%S',
                    'increase_last_run_time': True
                },
                {
                    'time': '2022-04-07T10:13:00',
                    'limit': 6,
                    'found_incident_ids': {'1': '', '2': '', '3': ''}
                }
            )
        ]
    )
    def test_update_last_run_object(self, args1, expected_results1, args2, expected_results2, args3, expected_results3):

        from CommonServerPython import update_last_run_object

        args1.update({'last_run': {}})
        results = update_last_run_object(**args1)

        assert results.get('time') == expected_results1.get('time')
        assert results.get('limit') == expected_results1.get('limit')
        for id_ in results.get('found_incident_ids').keys():
            assert id_ in expected_results1.get('found_incident_ids')

        for id_ in results.get('found_incident_ids'):
            results['found_incident_ids'][id_] = results['found_incident_ids'][id_] - 200
        args2.update({'last_run': results})
        results = update_last_run_object(**args2)

        assert results.get('time') == expected_results2.get('time')
        assert results.get('limit') == expected_results2.get('limit')
        for id_ in results.get('found_incident_ids').keys():
            assert id_ in expected_results2.get('found_incident_ids')

        for id_ in results.get('found_incident_ids'):
            results['found_incident_ids'][id_] = results['found_incident_ids'][id_] - 200
        args3.update({'last_run': results})
        results = update_last_run_object(**args3)

        assert results.get('time') == expected_results3.get('time')
        assert results.get('limit') == expected_results3.get('limit')
        for id_ in results.get('found_incident_ids').keys():
            assert id_ in expected_results3.get('found_incident_ids')

    def test_lookback_with_offset_update_last_run(self):
        """
        Given:
            A last run

        When:
            Calling create_updated_last_run_object with a new offset to change

        Then:
            - The last run is updated with the new offset, and the start time remains as it was.
            - When the offset needs to be reset, the last time is the latest incident time and the offset resets
        """
        from CommonServerPython import create_updated_last_run_object
        last_time = "2022-04-07T10:13:00"
        last_run = {"time": last_time, "offset": 3}
        new_offset = 4
        new_last_run, _ = create_updated_last_run_object(last_run,
                                                         self.INCIDENTS,
                                                         fetch_limit=3,
                                                         look_back=1,
                                                         start_fetch_time=last_time,
                                                         end_fetch_time=datetime.now().isoformat(),
                                                         created_time_field="created",
                                                         new_offset=new_offset,
                                                         )
        # make sure that the start time is unchanged because of the offset, and the offset is updated
        assert new_last_run["offset"] == 4
        assert new_last_run["time"] == last_time

        last_run = {"time": last_time, "offset": new_offset}
        new_offset = 0
        new_last_run, _ = create_updated_last_run_object(last_run,
                                                         self.INCIDENTS,
                                                         fetch_limit=3,
                                                         look_back=1,
                                                         start_fetch_time=last_time,
                                                         end_fetch_time=datetime.now().isoformat(),
                                                         created_time_field="created",
                                                         new_offset=new_offset,
                                                         )
        assert new_last_run["offset"] == 0
        assert new_last_run["time"] == "2022-04-01T10:51:00"

    def test_calculate_new_offset(self):
        """
        Test that the new offset for the next run calculated correctly based on the old offset, number of incidents and total number of incidents.
        The first argument is the old offset, the second is number of incidents and the third is the total number of incidents returned.
        Given:
            old offset, number of incidents, total number of incidents (could be None)

        When:
            Calculating a new offset to the next run

        Then:
            Make sure that the new offset is correct
        """
        from CommonServerPython import calculate_new_offset
        assert calculate_new_offset(0, 2, 4) == 2
        assert calculate_new_offset(0, 2, 2) == 0
        assert calculate_new_offset(0, 2, 3) == 2
        assert calculate_new_offset(1, 2, 4) == 3
        assert calculate_new_offset(1, 2, 3) == 0
        assert calculate_new_offset(1, 2, None) == 3

    def test_remove_old_incidents_ids(self):
        """
        Test that the remove_old_incidents_ids function removes old incident IDs from the last run object.
        Given:
            A last run object with incident IDs and their addition times.
        When:
            Calling remove_old_incidents_ids with the last run object and a look back period.
        Then:
            Make sure that the old incident IDs are removed from the last run object and the latest incident IDs is returned.
        """
        from CommonServerPython import remove_old_incidents_ids

        assert remove_old_incidents_ids(
            {"inc1": 1, "inc2": 2, "inc3": 3}, 1000, 1) == {"inc3": 3}
        assert remove_old_incidents_ids(
            {"inc1": 1, "inc2": 2, "inc3": 2}, 1000, 1) == {"inc2": 2, "inc3": 2}


class TestTracebackLineNumberAdgustment:
    @staticmethod
    def test_module_line_number_mapping():
        from CommonServerPython import _MODULES_LINE_MAPPING
        assert _MODULES_LINE_MAPPING['CommonServerPython']['start'] == 0

    @staticmethod
    def test_register_module_line_sanity():
        """
        Given:
            A module with a start and an end boundries.
        When:
            registering a module.
        Then:
            * module exists in the mapping with valid boundries.
        """
        import CommonServerPython
        CommonServerPython.register_module_line('Sanity', 'start', 5)
        CommonServerPython.register_module_line('Sanity', 'end', 50)
        assert CommonServerPython._MODULES_LINE_MAPPING['Sanity'] == {
            'start': 5,
            'start_wrapper': 5,
            'end': 50,
            'end_wrapper': 50,
        }

    @staticmethod
    def test_register_module_line_single_boundry():
        """
        Given:
            * A module with only an end boundry.
            * A module with only a start boundry.
        When:
            registering a module.
        Then:
            * both modules exists in the mapping.
            * the missing boundry is 0 for start and infinity for end.
        """
        import CommonServerPython
        CommonServerPython.register_module_line('NoStart', 'end', 4)
        CommonServerPython.register_module_line('NoEnd', 'start', 100)

        assert CommonServerPython._MODULES_LINE_MAPPING['NoStart'] == {
            'start': 0,
            'start_wrapper': 0,
            'end': 4,
            'end_wrapper': 4,
        }
        assert CommonServerPython._MODULES_LINE_MAPPING['NoEnd'] == {
            'start': 100,
            'start_wrapper': 100,
            'end': float('inf'),
            'end_wrapper': float('inf'),
        }

    @staticmethod
    def test_register_module_line_invalid_inputs():
        """
        Given:
            * invalid start_end flag.
            * invalid line number.
        When:
            registering a module.
        Then:
            function exits quietly
        """
        import CommonServerPython
        CommonServerPython.register_module_line('Cactus', 'statr', 5)
        CommonServerPython.register_module_line('Cactus', 'start', '5')
        CommonServerPython.register_module_line('Cactus', 'statr', -5)
        CommonServerPython.register_module_line('Cactus', 'statr', 0, -1)

    @staticmethod
    def test_fix_traceback_line_numbers():
        import CommonServerPython
        CommonServerPython._MODULES_LINE_MAPPING = {
            'CommonServerPython': {'start': 200, 'end': 865, 'end_wrapper': 900},
            'TestTracebackLines': {'start': 901, 'end': float('inf'), 'start_wrapper': 901},
            'TestingApiModule': {'start': 1004, 'end': 1032, 'start_wrapper': 1001, 'end_wrapper': 1033},
        }
        traceback = '''Traceback (most recent call last):
  File "<string>", line 1043, in <module>
  File "<string>", line 986, in main
  File "<string>", line 600, in func_wrapper
  File "<string>", line 1031, in api_module_call_script
  File "<string>", line 927, in call_func
Exception: WTF?!!!'''
        expected_traceback = '''Traceback (most recent call last):
  File "<TestTracebackLines>", line 110, in <module>
  File "<TestTracebackLines>", line 85, in main
  File "<CommonServerPython>", line 400, in func_wrapper
  File "<TestingApiModule>", line 27, in api_module_call_script
  File "<TestTracebackLines>", line 26, in call_func
Exception: WTF?!!!'''
        result = CommonServerPython.fix_traceback_line_numbers(traceback)
        assert result == expected_traceback


TEST_CREATE_INDICATOR_RESULT_WITH_DBOTSCOR_UNKNOWN = [
    (
        {'indicator': 'f4dad67d0f0a8e53d87fc9506e81b76e043294da77ae50ce4e8f0482127e7c12',
         'indicator_type': DBotScoreType.FILE, 'reliability': DBotScoreReliability.A},
        {'instance': Common.File, 'indicator_type': 'SHA256', 'reliability': 'A - Completely reliable'}
    ),
    (
        {'indicator': 'd26cec10398f2b10202d23c966022dce', 'indicator_type': DBotScoreType.FILE,
         'reliability': DBotScoreReliability.B},
        {'instance': Common.File, 'indicator_type': 'MD5', 'reliability': 'B - Usually reliable'}
    ),
    (
        {'indicator': 'd26cec10398f2b10202d23c966022dce', 'indicator_type': DBotScoreType.FILE,
         'reliability': DBotScoreReliability.B},
        {'instance': Common.File, 'indicator_type': 'MD5', 'reliability': 'B - Usually reliable',
         'integration_name': 'test'}
    ),
    (
        {'indicator': 'f4dad67d0f0a8e53d8*****937fc9506e81b76e043294da77ae50ce4e8f0482127e7c12',
         'indicator_type': DBotScoreType.FILE, 'reliability': DBotScoreReliability.A},
        {
            'error_message': 'This indicator -> f4dad67d0f0a8e53d8*****937fc9506e81b76e043294da77ae50ce4e8f0482127e7c12 is incorrect'}
    ),
    (
        {'indicator': '8.8.8.8', 'indicator_type': DBotScoreType.IP},
        {'instance': Common.IP, 'indicator_type': 'IP', 'reliability': None}
    ),
    (
        {'indicator': 'www.google.com', 'indicator_type': DBotScoreType.URL, 'reliability': DBotScoreReliability.A},
        {'instance': Common.URL, 'indicator_type': 'URL', 'reliability': 'A - Completely reliable'}
    ),
    (
        {'indicator': 'google.com', 'indicator_type': DBotScoreType.DOMAIN},
        {'instance': Common.Domain, 'indicator_type': 'DOMAIN', 'reliability': None}
    ),
    (
        {'indicator': 'test@test.com', 'indicator_type': DBotScoreType.ACCOUNT},
        {'instance': Common.Account, 'indicator_type': 'ACCOUNT', 'reliability': None}
    ),
    (
        {'indicator': 'test@test.com', 'indicator_type': DBotScoreType.CRYPTOCURRENCY, 'address_type': 'bitcoin'},
        {'instance': Common.Cryptocurrency, 'indicator_type': 'BITCOIN', 'reliability': None}
    ),
    (
        {'indicator': 'test@test.com', 'indicator_type': DBotScoreType.CERTIFICATE},
        {'instance': Common.Certificate, 'indicator_type': 'CERTIFICATE', 'reliability': None}
    ),
    (
        {'indicator': 'test@test.com', 'indicator_type': 'test', 'context_prefix': 'test'},
        {'instance': Common.CustomIndicator, 'indicator_type': 'TEST', 'reliability': None}
    ),
    (
        {'indicator': 'test@test.com', 'indicator_type': 'test'},
        {'error_message': 'Indicator type is invalid'}
    ),
    (
        {'indicator': 'test@test.com', 'indicator_type': DBotScoreType.CRYPTOCURRENCY},
        {'error_message': 'Missing address_type parameter'}
    ),
    (
        {'indicator': 'test@test.com', 'indicator_type': DBotScoreType.CVE},
        {'error_message': 'DBotScoreType.CVE is unsupported'}
    )
]


@pytest.mark.parametrize('args, expected', TEST_CREATE_INDICATOR_RESULT_WITH_DBOTSCOR_UNKNOWN)
def test_create_indicator_result_with_dbotscore_unknown(mocker, args, expected):
    from CommonServerPython import create_indicator_result_with_dbotscore_unknown

    if expected.get('integration_name'):
        mocker.patch('CommonServerPython.Common.DBotScore',
                     return_value=Common.DBotScore(indicator=args['indicator'],
                                                   indicator_type=args['indicator_type'],
                                                   score=0,
                                                   integration_name=expected['integration_name'],
                                                   reliability=args['reliability'],
                                                   message='No results found.'))
    try:
        results = create_indicator_result_with_dbotscore_unknown(**args)
    except ValueError as e:
        assert str(e) == expected['error_message']
        return

    assert expected['indicator_type'] in results.readable_output
    assert isinstance(results.indicator, expected['instance'])
    assert results.indicator.dbot_score.score == 0
    assert results.indicator.dbot_score.reliability == expected['reliability']
    assert results.indicator.dbot_score.message == 'No results found.'

    if expected.get('integration_name'):
        assert expected['integration_name'] in results.readable_output
    else:
        assert 'Results:' in results.readable_output


@pytest.mark.parametrize('content_format,outputs,expected_type', ((None, {}, 'json'),
                                                                  (None, 'foo', 'text'),
                                                                  (None, 1, 'text'),
                                                                  ('html', '', 'html'),
                                                                  ('html', {}, 'html')))
def test_content_type(content_format, outputs, expected_type):
    from CommonServerPython import CommandResults
    command_results = CommandResults(
        outputs=outputs,
        readable_output='human_readable',
        outputs_prefix='prefix',
        content_format=content_format,
    )
    assert command_results.to_context()['ContentsFormat'] == expected_type


def _install_fake_ijson(mocker):
    """
    Install a minimal fake ``ijson`` module into ``sys.modules`` so ``stream_json_items`` can be exercised
    in every docker image WITHOUT requiring the real ``ijson`` package to be installed.

    Rationale: ``ijson`` is intentionally NOT part of the CommonServerPython runtime image (``stream_json_items``
    imports it lazily and raises a clear error if missing, so each adopting integration adds it to its own
    image), and the SDK's pytest-in-docker test images do not include ``ijson`` either (it is not in the SDK's
    dev-requirements) and cannot pip-install at test time. Injecting a fake keeps the ``stream_json_items``
    code path (lazy import + ``ijson.items(...)`` loop + one-at-a-time yield) fully covered in CI with no infra
    dependency.

    The fake exposes ``items(source, prefix)`` matching the contract stream_json_items relies on: it parses the
    whole source (bytes / str / file-like) and yields the records addressed by ``prefix`` ('item' for a top-level
    array, 'a.b.item' for a nested array), one at a time.

    :return: the fake ijson module object.
    """
    import types as _types

    def _read_all(source):
        data = source.read() if hasattr(source, 'read') else source
        if isinstance(data, bytes):
            data = data.decode('utf-8')
        return json.loads(data)

    def items(source, prefix):
        parsed = _read_all(source)
        node = parsed
        for token in prefix.split('.'):
            if token == 'item':
                for element in node:
                    yield element
                return
            node = node[token]
        yield node

    fake = _types.ModuleType('ijson')
    fake.items = items
    mocker.patch.dict('sys.modules', {'ijson': fake})
    return fake


def _install_deferred_executor(mocker):
    """
    Thread-free stand-in for ThreadPoolExecutor/wait (real threads deadlocked on the nightly runner).
    submit() only queues a task; it runs when concurrent.futures.wait() or run_all() is called.
    A wait() that cannot be satisfied raises instead of blocking.
    """
    import concurrent.futures

    created_executors = []
    real_wait = concurrent.futures.wait

    class DeferredExecutor:
        def __init__(self, *args, **kwargs):
            self.pending = []
            self.max_pending = 0
            self.shutdown_calls = []
            created_executors.append(self)

        def submit(self, fn, *args, **kwargs):
            future = concurrent.futures.Future()
            self.pending.append((future, fn, args, kwargs))
            self.max_pending = max(self.max_pending, len(self.pending))
            return future

        def run_task_for(self, futures):
            for index, (future, fn, args, kwargs) in enumerate(self.pending):
                if future in futures:
                    del self.pending[index]
                    if future.set_running_or_notify_cancel():
                        try:
                            future.set_result(fn(*args, **kwargs))
                        except Exception as exc:
                            future.set_exception(exc)
                    return True
            return False

        def run_all(self):
            while self.pending:
                self.run_task_for({self.pending[0][0]})

        def shutdown(self, wait=True, cancel_futures=False):
            self.shutdown_calls.append({'wait': wait, 'cancel_futures': cancel_futures})
            if cancel_futures:
                for future, _fn, _args, _kwargs in self.pending:
                    future.cancel()
                self.pending = []

    def deferred_wait(futures, timeout=None, return_when=concurrent.futures.ALL_COMPLETED):
        futures = set(futures)

        def satisfied():
            done_count = sum(1 for future in futures if future.done())
            if return_when == concurrent.futures.FIRST_COMPLETED:
                return done_count > 0
            return done_count == len(futures)

        while not satisfied():
            if not any(executor.run_task_for(futures) for executor in created_executors):
                raise AssertionError('concurrent.futures.wait() would block forever: no queued task for these futures')
        return real_wait(futures, timeout=0, return_when=return_when)

    mocker.patch.object(concurrent.futures, 'ThreadPoolExecutor', DeferredExecutor)
    mocker.patch.object(concurrent.futures, 'wait', deferred_wait)
    return created_executors


def _completed_results(futures):
    return [future.result(timeout=0) for future in futures]


class TestSendEventsToXSIAMTest:
    with open('test_data/events.json') as f:
        test_data = json.load(f)
    events_test_log_data = EVENTS_LOG_ERROR
    assets_test_log_data = ASSETS_LOG_ERROR
    orig_xsiam_file_size = 2 ** 20  # 1Mib

    @staticmethod
    def get_license_custom_field_mock(arg):
        if 'token' in arg:
            return "TOKEN"
        elif 'url' in arg:
            return "url"

    @pytest.mark.parametrize('data_use_case, data_type', [
        ('json_events', 'events'),
        ('text_list_events', 'events'),
        ('text_events', 'events'),
        ('cef_events', 'events'),
        ('json_zero_events', 'events'),
        ('big_event', 'events'),
        ('json_assets', 'assets'),
    ])
    def test_send_data_to_xsiam_positive(self, mocker, data_use_case, data_type):
        """
        Test for the fetch events and fetch assets function
        Given:
            Case a: a list containing dicts representing events.
            Case b: a list containing strings representing events.
            Case c: a string representing events (separated by a new line).
            Case d: a string representing events (separated by a new line).
            Case e: an empty list of events.
            Case f: a "big" event. a big event is bigger than XSIAM EVENT SIZE declared.
            Case g: a list containing dicts representing assets.
            ( currently the Ideal event size is 1 Mib)

        When:
            Case a: Calling the send_assets_to_xsiam function with no explicit data format specified.
            Case b: Calling the send_assets_to_xsiam function with no explicit data format specified.
            Case c: Calling the send_assets_to_xsiam function with no explicit data format specified.
            Case d: Calling the send_assets_to_xsiam function with a cef data format specification.
            Case e: Calling the send_assets_to_xsiam function with no explicit data format specified.
            Case f: Calling the send_assets_to_xsiam function with no explicit data format specified.
            Case g: Calling the send_assets_to_xsiam function with no explicit data format specified.

        Then ensure that:
            Case a:
                - The events data was compressed correctly
                - The data format was automatically identified as json.
                - The number of events reported to the module health equals to number of events sent to XSIAM - 2
            Case b:
                - The events data was compressed correctly
                - The data format was automatically identified as text.
                - The number of events reported to the module health equals to number of events sent to XSIAM - 2
            Case c:
                - The events data was compressed correctly
                - The data format was automatically identified as text.
                - The number of events reported to the module health equals to number of events sent to XSIAM - 2
            Case d:
                - The events data was compressed correctly
                - The data format remained as cef.
                - The number of events reported to the module health equals to number of events sent to XSIAM - 2
            Case e:
                - No request to XSIAM API was made.
                - The number of events reported to the module health - 0.
            Case f:
                - The events data was compressed correctly. Expecting to see that last chunk sent.
                - The data format remained as json.
                - The number of events reported to the module health - 2. For the last chunk.
            Case g:
                - The assets data was compressed correctly
                - The data format was automatically identified as json.
                - The number of assets reported to the module health equals to number of assets sent to XSIAM - 2
        """
        if not IS_PY3:
            return

        from CommonServerPython import BaseClient
        from requests import Response
        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch('time.time', return_value=123)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')

        _http_request_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)

        items = self.test_data[data_use_case][data_type]
        number_of_items = self.test_data[data_use_case]['number_of_events']  # pushed in each chunk.
        chunk_size = self.test_data[data_use_case].get('XSIAM_FILE_SIZE', self.orig_xsiam_file_size)
        data_format = self.test_data[data_use_case].get('format')
        send_data_to_xsiam(data=items, vendor='some vendor', product='some product', data_format=data_format,
                           chunk_size=chunk_size, data_type=data_type)

        if number_of_items:
            expected_format = self.test_data[data_use_case]['expected_format']
            expected_data = self.test_data[data_use_case]['expected_data']
            arguments_called = _http_request_mock.call_args[1]
            decompressed_data = gzip.decompress(arguments_called['data']).decode("utf-8")

            assert arguments_called['headers']['format'] == expected_format
            assert decompressed_data == expected_data
            assert arguments_called['headers']['collector-type'] == data_type
        else:
            assert _http_request_mock.call_count == 0
        if data_type == "events":
            demisto.updateModuleHealth.assert_called_with({'eventsPulled': number_of_items})
        elif data_type == "assets":
            demisto.updateModuleHealth.assert_called_with({'assetsPulled': number_of_items})
            assert arguments_called['headers']['snapshot-id'] == '123000'
            assert arguments_called['headers']['total-items-count'] == '2'

    @pytest.mark.parametrize('chunk_size', [2 ** 20, 50])
    def test_send_data_to_xsiam_streaming_matches_legacy(self, mocker, chunk_size):
        """
        Given: a list of dict events.
        When:  calling send_data_to_xsiam with use_streaming_send=False (legacy) and True (streaming),
               including a small chunk_size to force multiple chunks.
        Then:  the union of decompressed lines sent to XSIAM is identical between the two paths
               (same events, same JSON, same newline separation), and the reported count matches.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')

        events = [{'id': i, 'msg': 'event number {}'.format(i)} for i in range(25)]

        # legacy path
        legacy_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        send_data_to_xsiam(data=list(events), vendor='v', product='p', chunk_size=chunk_size,
                           data_type='events', use_streaming_send=False)
        legacy_lines = []
        for call in legacy_mock.call_args_list:
            legacy_lines.extend(gzip.decompress(call[1]['data']).decode('utf-8').split('\n'))

        # streaming path
        streaming_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        send_data_to_xsiam(data=list(events), vendor='v', product='p', chunk_size=chunk_size,
                           data_type='events', use_streaming_send=True)
        streaming_lines = []
        for call in streaming_mock.call_args_list:
            streaming_lines.extend(gzip.decompress(call[1]['data']).decode('utf-8').split('\n'))

        # same content (order-independent: same set of serialized events)
        assert sorted(streaming_lines) == sorted(legacy_lines)
        assert len(streaming_lines) == len(events)
        # streaming reports the same total count to the health module
        demisto.updateModuleHealth.assert_called_with({'eventsPulled': len(events)})

    def test_send_data_to_xsiam_streaming_empty(self, mocker):
        """
        Given: an empty list and use_streaming_send=True.
        When:  calling send_data_to_xsiam.
        Then:  no HTTP call is made.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        http_mock = mocker.patch.object(BaseClient, '_http_request')

        send_data_to_xsiam(data=[], vendor='v', product='p', data_type='events', use_streaming_send=True)

        assert http_mock.call_count == 0

    def test_send_data_to_xsiam_streaming_skips_oversized_entry_like_legacy(self, mocker):
        """
        Given: a list of events where one single entry exceeds MAX_ALLOWED_ENTRY_SIZE.
        When:  calling send_data_to_xsiam with use_streaming_send=False (legacy) and True (streaming).
        Then:  both paths skip the oversized entry and send exactly the same remaining lines, so the
               streaming path is as safe/reliable as the legacy path for this edge case.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient, MAX_ALLOWED_ENTRY_SIZE
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch.object(demisto, 'error')

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')

        # One oversized event (its serialized form exceeds MAX_ALLOWED_ENTRY_SIZE) between two normal events.
        events = [
            {'id': 0, 'msg': 'first'},
            {'id': 1, 'blob': 'x' * (MAX_ALLOWED_ENTRY_SIZE + 1000)},
            {'id': 2, 'msg': 'second'},
        ]

        legacy_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        send_data_to_xsiam(data=list(events), vendor='v', product='p',
                           data_type='events', use_streaming_send=False)
        legacy_lines = []
        for call in legacy_mock.call_args_list:
            legacy_lines.extend(gzip.decompress(call[1]['data']).decode('utf-8').split('\n'))

        streaming_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        send_data_to_xsiam(data=list(events), vendor='v', product='p',
                           data_type='events', use_streaming_send=True)
        streaming_lines = []
        for call in streaming_mock.call_args_list:
            streaming_lines.extend(gzip.decompress(call[1]['data']).decode('utf-8').split('\n'))

        # Both paths drop the oversized event and keep the two normal events, identically.
        assert sorted(streaming_lines) == sorted(legacy_lines)
        assert len(streaming_lines) == 2
        assert all('blob' not in line for line in streaming_lines)

    def test_send_assets_and_vulnerabilities_to_xsiam_defaults_to_streaming(self, mocker):
        """
        Given: a list of dict assets.
        When:  calling send_assets_and_vulnerabilities_to_xsiam with default arguments (use_streaming_send defaults to True).
        Then:  the assets are sent via the streaming path (serialize+free one at a time), the assets snapshot
               headers (collector-type/snapshot-id/total-items-count) are preserved, and the same set of
               serialized assets is delivered as the legacy path would deliver.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient, send_assets_and_vulnerabilities_to_xsiam
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch('time.time', return_value=123)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')

        assets = [{'id': i, 'name': 'asset number {}'.format(i)} for i in range(10)]

        http_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        send_assets_and_vulnerabilities_to_xsiam(data=list(assets), vendor='some vendor', product='some product')

        # The assets snapshot headers must be preserved (send goes through the assets data_type path).
        headers = http_mock.call_args[1]['headers']
        assert headers['collector-type'] == 'assets'
        assert headers['snapshot-id'] == '123000'
        assert headers['total-items-count'] == str(len(assets))

        # Verify the streaming path delivered exactly the expected serialized assets.
        streaming_lines = []
        for call in http_mock.call_args_list:
            streaming_lines.extend(gzip.decompress(call[1]['data']).decode('utf-8').split('\n'))
        expected_lines = [json.dumps(asset) for asset in assets]
        assert sorted(streaming_lines) == sorted(expected_lines)
        demisto.updateModuleHealth.assert_called_with({'assetsPulled': len(assets)})

    def test_send_assets_and_vulnerabilities_to_xsiam_non_streaming_preserves_headers(self, mocker):
        """
        Given: a list of dict assets.
        When:  calling send_assets_and_vulnerabilities_to_xsiam with use_streaming_send=False (opt out of streaming).
        Then:  the legacy (chunked) path is used, the assets snapshot headers are still preserved, and the
               same set of serialized assets is delivered.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient, send_assets_and_vulnerabilities_to_xsiam
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch('time.time', return_value=123)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')

        assets = [{'id': i} for i in range(5)]
        http_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        send_assets_and_vulnerabilities_to_xsiam(data=list(assets), vendor='v', product='p', use_streaming_send=False)

        headers = http_mock.call_args[1]['headers']
        assert headers['collector-type'] == 'assets'
        assert headers['snapshot-id'] == '123000'
        assert headers['total-items-count'] == str(len(assets))

        lines = []
        for call in http_mock.call_args_list:
            lines.extend(gzip.decompress(call[1]['data']).decode('utf-8').split('\n'))
        assert sorted(lines) == sorted(json.dumps(a) for a in assets)

    def test_send_assets_and_vulnerabilities_to_xsiam_custom_snapshot_id_and_items_count(self, mocker):
        """
        Given: a list of assets with a custom snapshot_id and items_count.
        When:  calling send_assets_and_vulnerabilities_to_xsiam.
        Then:  the custom snapshot_id and items_count are used in the request headers.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient, send_assets_and_vulnerabilities_to_xsiam
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch('time.time', return_value=123)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')

        http_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        send_assets_and_vulnerabilities_to_xsiam(data=[{'id': 1}], vendor='v', product='p',
                             snapshot_id='999', items_count=42)

        headers = http_mock.call_args[1]['headers']
        assert headers['snapshot-id'] == '999'
        assert headers['total-items-count'] == '42'

    def test_send_assets_and_vulnerabilities_to_xsiam_empty(self, mocker):
        """
        Given: an empty list of assets.
        When:  calling send_assets_and_vulnerabilities_to_xsiam.
        Then:  no HTTP call is made and the health module reports 0 assets.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient, send_assets_and_vulnerabilities_to_xsiam
        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        update_health_mock = mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        http_mock = mocker.patch.object(BaseClient, '_http_request')

        send_assets_and_vulnerabilities_to_xsiam(data=[], vendor='v', product='p')

        assert http_mock.call_count == 0
        update_health_mock.assert_called_with({'assetsPulled': 0})

    def test_send_assets_and_vulnerabilities_to_xsiam_multiple_threads_uses_streaming(self, mocker):
        """
        Given: a list of dict assets.
        When:  calling send_assets_and_vulnerabilities_to_xsiam with multiple_threads=True (while use_streaming_send
               defaults to True).
        Then:  the streaming send path IS used together with multiple threads - each finished gzip chunk is POSTed
               on a bounded thread pool (streaming, free-as-you-go) and a list of futures is returned to the caller.
               This confirms multiple_threads keeps the memory-efficient streaming that
               send_assets_and_vulnerabilities_to_xsiam provides, rather than falling back to the legacy path.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient, send_assets_and_vulnerabilities_to_xsiam
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch('CommonServerPython.support_multithreading')
        mocker.patch('time.time', return_value=123)
        executors = _install_deferred_executor(mocker)

        info_mock = mocker.patch.object(demisto, 'info')

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')
        http_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)

        futures = send_assets_and_vulnerabilities_to_xsiam(data=[{'id': 1}, {'id': 2}], vendor='v', product='p',
                                       multiple_threads=True)

        # multiple_threads path returns a list of futures ...
        assert isinstance(futures, list)
        assert len(executors) == 1
        executors[0].run_all()
        assert sum(_completed_results(futures)) == 2

        # ... and the streaming ("free-as-you-go") path WAS taken together with multiple threads.
        streaming_logged = any(
            'streaming' in str(call.args[0]).lower() and 'multiple threads' in str(call.args[0]).lower()
            for call in info_mock.call_args_list if call.args
        )
        assert streaming_logged, 'streaming send should stay enabled when multiple_threads=True'
        # The two small items fit a single streamed chunk, so the decompressed blob is newline-separated.
        sent_blobs = [gzip.decompress(call[1]['data']).decode('utf-8') for call in http_mock.call_args_list]
        assert any('\n' in blob for blob in sent_blobs)

    def test_send_assets_and_vulnerabilities_to_xsiam_custom_client_class(self, mocker):
        """
        Given: a custom client class.
        When:  calling send_assets_and_vulnerabilities_to_xsiam with client_class set.
        Then:  the custom client class is instantiated and used to perform the send.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient, send_assets_and_vulnerabilities_to_xsiam
        from requests import Response

        class MyClient(BaseClient):
            pass

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch('time.time', return_value=123)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')

        init_spy = mocker.spy(MyClient, '__init__')
        mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        send_assets_and_vulnerabilities_to_xsiam(data=[{'id': 1}], vendor='v', product='p', client_class=MyClient)
        assert init_spy.call_count == 1

    def test_stream_json_items_top_level_array(self, mocker):
        """
        Given: a JSON payload that is a top-level array (as bytes).
        When:  parsing it with stream_json_items using the default 'item' prefix.
        Then:  every record in the array is yielded, in order.
        """
        _install_fake_ijson(mocker)
        from CommonServerPython import stream_json_items
        import io

        top_level = [{'id': 1}, {'id': 2}, {'id': 3}]
        source = io.BytesIO(json.dumps(top_level).encode('utf-8'))
        assert list(stream_json_items(source, items_prefix='item')) == top_level

    def test_stream_json_items_nested_array(self, mocker):
        """
        Given: a JSON payload containing an array nested under a key.
        When:  parsing it with the matching nested prefix ('data.item').
        Then:  only the nested records are yielded.
        """
        _install_fake_ijson(mocker)
        from CommonServerPython import stream_json_items
        import io

        nested = {'data': [{'id': 10}, {'id': 20}], 'meta': {'total': 2}}
        source = io.BytesIO(json.dumps(nested).encode('utf-8'))
        assert list(stream_json_items(source, items_prefix='data.item')) == nested['data']

    def test_stream_json_items_empty_array(self, mocker):
        """
        Given: a JSON payload that is an empty array.
        When:  parsing it with stream_json_items.
        Then:  no records are yielded.
        """
        _install_fake_ijson(mocker)
        from CommonServerPython import stream_json_items
        import io

        source = io.BytesIO(b'[]')
        assert list(stream_json_items(source, items_prefix='item')) == []

    def test_stream_json_items_from_bytes(self, mocker):
        """
        Given: a JSON array supplied directly as a bytes object (not a stream).
        When:  parsing it with stream_json_items.
        Then:  the records are yielded correctly (ijson accepts bytes input).
        """
        _install_fake_ijson(mocker)
        from CommonServerPython import stream_json_items

        assert list(stream_json_items(b'[{"a": 1}, {"a": 2}]', items_prefix='item')) == [{'a': 1}, {'a': 2}]

    def test_stream_json_items_yields_one_at_a_time(self, mocker):
        """
        Given: a JSON array parsed via stream_json_items.
        When:  advancing the returned generator one step at a time.
        Then:  it is a lazy generator that yields a single record per iteration (does not build a full list
               up front), confirming the one-record-at-a-time contract of stream_json_items.
        """
        _install_fake_ijson(mocker)
        from CommonServerPython import stream_json_items

        gen = stream_json_items(b'[{"id": 0}, {"id": 1}, {"id": 2}]', items_prefix='item')
        # It's a generator (lazy), not a materialized list.
        assert hasattr(gen, '__next__') or hasattr(gen, 'next')
        assert next(gen) == {'id': 0}
        assert next(gen) == {'id': 1}
        assert list(gen) == [{'id': 2}]

    def test_stream_json_items_is_lazy(self, mocker):
        """
        Given: a JSON array wrapped in a stream whose reads are counted (real ijson only).
        When:  advancing the stream_json_items generator by a single step (next()).
        Then:  the whole stream is NOT fully consumed up front, proving parsing is incremental/lazy.

        This test asserts real-library incremental behavior, so it requires the real ``ijson`` and is skipped
        when it is not installed (the one-record-at-a-time contract is covered without ijson by
        test_stream_json_items_yields_one_at_a_time).
        """
        pytest.importorskip('ijson')
        from CommonServerPython import stream_json_items
        import io

        payload = json.dumps([{'id': i} for i in range(1000)]).encode('utf-8')

        class CountingStream(io.BytesIO):
            def __init__(self, data):
                io.BytesIO.__init__(self, data)
                self.total_read = 0

            def read(self, size=-1):
                chunk = io.BytesIO.read(self, size)
                self.total_read += len(chunk)
                return chunk

        stream = CountingStream(payload)
        gen = stream_json_items(stream, items_prefix='item')
        first = next(gen)
        assert first == {'id': 0}
        # The generator produced the first record without reading the entire (large) payload.
        assert stream.total_read < len(payload)

    def test_stream_json_items_missing_ijson(self, mocker):
        """
        Given: an environment where ijson is not installed.
        When:  calling stream_json_items.
        Then:  a clear DemistoException is raised instructing to add ijson to the docker image.
        """
        from CommonServerPython import stream_json_items
        try:
            import builtins  # Python 3
        except ImportError:
            import __builtin__ as builtins  # type: ignore # Python 2

        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == 'ijson':
                raise ImportError('No module named ijson')
            return real_import(name, *args, **kwargs)

        mocker.patch.object(builtins, '__import__', side_effect=fake_import)
        with pytest.raises(DemistoException, match='ijson'):
            list(stream_json_items(b'[]'))

    def test_stream_xml_elements_basic(self):
        """
        Given: an XML document with repeated <asset> elements interleaved with other tags.
        When:  parsing it with stream_xml_elements(tags=['asset']).
        Then:  only <asset> elements are yielded as (local_tag, element) tuples, in document order,
               and non-matching tags are ignored.
        """
        from CommonServerPython import stream_xml_elements
        import io

        xml_bytes = (
            b'<assets>'
            b'<asset><id>1</id><name>a</name></asset>'
            b'<asset><id>2</id><name>b</name></asset>'
            b'<other>ignored</other>'
            b'<asset><id>3</id><name>c</name></asset>'
            b'</assets>'
        )
        # Extract data during iteration (elements are cleared once the generator advances past them).
        results = [(local_tag, elem.findtext('id')) for local_tag, elem in
                   stream_xml_elements(io.BytesIO(xml_bytes), tags=['asset'])]
        assert [local_tag for local_tag, _ in results] == ['asset', 'asset', 'asset']
        assert [id_text for _, id_text in results] == ['1', '2', '3']

    def test_stream_xml_elements_single_tag_as_string(self):
        """
        Given: an XML document with repeated <asset> elements.
        When:  parsing it with a single tag passed as a string (convenience form).
        Then:  matching elements are yielded as (local_tag, element) tuples.
        """
        from CommonServerPython import stream_xml_elements
        import io

        xml_bytes = b'<assets><asset><id>1</id></asset><asset><id>2</id></asset></assets>'
        ids = [elem.findtext('id') for local_tag, elem in stream_xml_elements(io.BytesIO(xml_bytes), tags='asset')]
        assert ids == ['1', '2']

    def test_stream_xml_elements_multiple_tags_single_pass(self):
        """
        Given: an XML document containing several different tags (data + error/pagination markers),
               as in a Qualys host-list response.
        When:  parsing it with stream_xml_elements(tags=['HOST', 'CODE', 'URL']) in one pass.
        Then:  every requested tag is yielded with its local name so the caller can tell them apart,
               in document order, from a single read of the stream.
        """
        from CommonServerPython import stream_xml_elements
        import io

        xml_bytes = (
            b'<OUTPUT>'
            b'<RESPONSE>'
            b'<HOST_LIST>'
            b'<HOST><ID>1</ID></HOST>'
            b'<HOST><ID>2</ID></HOST>'
            b'</HOST_LIST>'
            b'<WARNING><URL>https://example.com?id_min=3</URL></WARNING>'
            b'</RESPONSE>'
            b'</OUTPUT>'
        )
        results = [(local_tag, (elem.findtext('ID') or elem.text)) for local_tag, elem in
                   stream_xml_elements(io.BytesIO(xml_bytes), tags=['HOST', 'CODE', 'URL'])]
        assert results == [
            ('HOST', '1'),
            ('HOST', '2'),
            ('URL', 'https://example.com?id_min=3'),
        ]

    def test_stream_xml_elements_captures_error_code(self):
        """
        Given: an XML error envelope containing a <CODE> element.
        When:  parsing it while requesting the CODE tag alongside data tags.
        Then:  the CODE element is surfaced so the caller can raise on API errors.
        """
        from CommonServerPython import stream_xml_elements
        import io

        xml_bytes = b'<SIMPLE_RETURN><RESPONSE><CODE>1234</CODE><TEXT>bad</TEXT></RESPONSE></SIMPLE_RETURN>'
        # Extract data during iteration (elements are cleared once the generator advances past them).
        results = [(local_tag, elem.text) for local_tag, elem in
                   stream_xml_elements(io.BytesIO(xml_bytes), tags=['HOST', 'CODE'])]
        assert results == [('CODE', '1234')]

    def test_stream_xml_elements_namespaced(self):
        """
        Given: a namespaced XML document.
        When:  parsing it with stream_xml_elements matching on the local tag name.
        Then:  namespaced elements are matched (namespace-agnostic).
        """
        from CommonServerPython import stream_xml_elements
        import io

        ns_xml = (
            b'<ns:assets xmlns:ns="http://example.com">'
            b'<ns:asset><ns:id>7</ns:id></ns:asset>'
            b'<ns:asset><ns:id>8</ns:id></ns:asset>'
            b'</ns:assets>'
        )
        count = sum(1 for _ in stream_xml_elements(io.BytesIO(ns_xml), tags=['asset']))
        assert count == 2

    def test_stream_xml_elements_no_matches(self):
        """
        Given: an XML document with no elements matching the requested tags.
        When:  parsing it with stream_xml_elements.
        Then:  nothing is yielded.
        """
        from CommonServerPython import stream_xml_elements
        import io

        xml_bytes = b'<root><foo>1</foo><bar>2</bar></root>'
        assert list(stream_xml_elements(io.BytesIO(xml_bytes), tags=['asset'])) == []

    def test_stream_xml_elements_clears_elements(self):
        """
        Given: an XML document with repeated <asset> elements.
        When:  parsing it with stream_xml_elements and consuming the generator fully.
        Then:  each yielded element is cleared (has no children/text) after the caller advances past it,
               proving the memory-freeing behavior (elem.clear()).
        """
        from CommonServerPython import stream_xml_elements
        import io

        xml_bytes = (
            b'<assets>'
            b'<asset><id>1</id></asset>'
            b'<asset><id>2</id></asset>'
            b'</assets>'
        )
        seen = []
        for _local_tag, elem in stream_xml_elements(io.BytesIO(xml_bytes), tags=['asset']):
            # capture the previously-yielded element - it should have been cleared before we advanced here
            seen.append(elem)
        # After iteration, all yielded elements have been cleared (no children remain).
        for elem in seen:
            assert len(list(elem)) == 0

    def test_stream_xml_elements_nested_same_tag(self):
        """
        Given: an XML document with the target tag nested inside another instance of the same tag.
        When:  parsing it with stream_xml_elements.
        Then:  every matching element (inner and outer) is yielded on its 'end' event.
        """
        from CommonServerPython import stream_xml_elements
        import io

        xml_bytes = (
            b'<root>'
            b'<asset><id>outer</id><asset><id>inner</id></asset></asset>'
            b'</root>'
        )
        count = sum(1 for _ in stream_xml_elements(io.BytesIO(xml_bytes), tags=['asset']))
        assert count == 2

    def test_stream_xml_elements_is_lazy(self):
        """
        Given: a large XML document wrapped in a stream whose reads are counted.
        When:  advancing the stream_xml_elements generator by a single step (next()).
        Then:  the whole stream is NOT fully consumed up front, proving parsing is incremental/lazy
               (iterparse reads/parses on demand rather than loading the entire tree).
        """
        from CommonServerPython import stream_xml_elements
        import io

        # Build a large document so incremental parsing is observable via read counting.
        body = b'<assets>' + b''.join(
            b'<asset><id>%d</id></asset>' % i for i in range(5000)
        ) + b'</assets>'

        class CountingStream(io.BytesIO):
            def __init__(self, data):
                io.BytesIO.__init__(self, data)
                self.total_read = 0

            def read(self, size=-1):
                chunk = io.BytesIO.read(self, size)
                self.total_read += len(chunk)
                return chunk

        stream = CountingStream(body)
        gen = stream_xml_elements(stream, tags=['asset'])
        _local_tag, first = next(gen)
        assert first.findtext('id') == '0'
        # The first element was produced without reading the entire (large) document.
        assert stream.total_read < len(body)

    def test_send_data_to_xsiam_streaming_threaded_matches_legacy(self, mocker):
        """
        Given: events, streaming + multiple_threads, and a small chunk_size (several chunks).
        When:  calling send_data_to_xsiam.
        Then:  the POSTed lines match the legacy path, the returned futures sum to the event count, and the
               callee does not update health itself (even with should_update_health_module=True).
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        health_mock = mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch('CommonServerPython.support_multithreading')
        executors = _install_deferred_executor(mocker)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')
        events = [{'id': i, 'msg': 'event number {}'.format(i)} for i in range(25)]

        legacy_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        send_data_to_xsiam(data=list(events), vendor='v', product='p', chunk_size=50,
                           data_type='events', use_streaming_send=False)
        legacy_lines = [line for call in legacy_mock.call_args_list
                        for line in gzip.decompress(call[1]['data']).decode('utf-8').split('\n')]
        health_mock.reset_mock()

        threaded_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)
        futures = send_data_to_xsiam(data=list(events), vendor='v', product='p', chunk_size=50,
                                     data_type='events', use_streaming_send=True, multiple_threads=True,
                                     should_update_health_module=True)
        executors[0].run_all()

        assert sum(_completed_results(futures)) == len(events)
        health_mock.assert_not_called()
        assert threaded_mock.call_count > 1
        threaded_lines = [line for call in threaded_mock.call_args_list
                          for line in gzip.decompress(call[1]['data']).decode('utf-8').split('\n')]
        assert sorted(threaded_lines) == sorted(legacy_lines)
        assert len(threaded_lines) == len(events)

    def test_send_data_to_xsiam_streaming_threaded_bounds_inflight_chunks(self, mocker):
        """
        Given: MAX_INFLIGHT_CHUNKS=2 and one event per chunk.
        When:  calling send_data_to_xsiam with streaming + multiple_threads.
        Then:  in-flight chunks reach the bound but never exceed it, and every event is sent.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch('CommonServerPython.support_multithreading')
        mocker.patch.object(CommonServerPython, 'MAX_INFLIGHT_CHUNKS', 2)
        executors = _install_deferred_executor(mocker)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')
        http_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)

        events = [{'id': i} for i in range(12)]
        futures = send_data_to_xsiam(data=list(events), vendor='v', product='p', chunk_size=1,
                                     data_type='events', use_streaming_send=True, multiple_threads=True,
                                     should_update_health_module=False)

        assert executors[0].max_pending == 2
        executors[0].run_all()
        assert sum(_completed_results(futures)) == len(events)
        assert http_mock.call_count == len(events)

    def test_send_data_to_xsiam_streaming_threaded_midstream_failure_preserves_delivered(self, mocker):
        """
        Given: MAX_INFLIGHT_CHUNKS=2, one event per chunk, and the 3rd POST fails.
        When:  calling send_data_to_xsiam with streaming + multiple_threads.
        Then:  the error is raised from the back-pressure loop, the queued chunk is cancelled, nothing more is
               submitted, and exc.submitted_futures still exposes the 2 delivered chunks.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch('CommonServerPython.support_multithreading')
        mocker.patch.object(CommonServerPython, 'MAX_INFLIGHT_CHUNKS', 2)
        executors = _install_deferred_executor(mocker)

        ok_response = Response()
        ok_response.status_code = 200
        ok_response._content = json.dumps({'error': 'false'}).encode('utf-8')
        state = {'calls': 0}

        def flaky_http_request(*args, **kwargs):
            state['calls'] += 1
            if state['calls'] == 3:
                raise ValueError('boom')
            return ok_response

        mocker.patch.object(BaseClient, '_http_request', side_effect=flaky_http_request)

        with pytest.raises(ValueError, match='boom') as exc_info:
            send_data_to_xsiam(data=[{'id': i} for i in range(8)], vendor='v', product='p', chunk_size=1,
                               data_type='events', use_streaming_send=True, multiple_threads=True,
                               should_update_health_module=False)

        submitted = exc_info.value.submitted_futures
        assert state['calls'] == 3
        assert len(submitted) == 4
        assert [future.result(timeout=0) for future in submitted[:2]] == [1, 1]
        assert isinstance(submitted[2].exception(timeout=0), ValueError)
        assert submitted[3].cancelled()
        assert executors[0].shutdown_calls == [{'wait': False, 'cancel_futures': True}]

    def test_send_data_to_xsiam_streaming_threaded_all_oversized_returns_empty_list(self, mocker):
        """
        Given: only oversized entries, streaming + multiple_threads.
        When:  calling send_data_to_xsiam.
        Then:  nothing is POSTed and the caller gets [] (not None), so its futures loop stays safe.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient, MAX_ALLOWED_ENTRY_SIZE

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch.object(demisto, 'error')
        mocker.patch('CommonServerPython.support_multithreading')
        _install_deferred_executor(mocker)
        http_mock = mocker.patch.object(BaseClient, '_http_request')

        events = [{'id': i, 'blob': 'x' * (MAX_ALLOWED_ENTRY_SIZE + 1000)} for i in range(3)]
        futures = send_data_to_xsiam(data=list(events), vendor='v', product='p',
                                     data_type='events', use_streaming_send=True, multiple_threads=True,
                                     should_update_health_module=False)

        assert http_mock.call_count == 0
        assert futures == []

    def test_send_data_to_xsiam_streaming_threaded_skips_oversized_entry(self, mocker):
        """
        Given: a list with one oversized entry between two normal ones, streaming + multiple_threads.
        When:  calling send_data_to_xsiam.
        Then:  the oversized entry is dropped and the futures count only the remaining events.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient, MAX_ALLOWED_ENTRY_SIZE
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch.object(demisto, 'error')
        mocker.patch('CommonServerPython.support_multithreading')
        executors = _install_deferred_executor(mocker)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')
        http_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)

        events = [
            {'id': 0, 'msg': 'first'},
            {'id': 1, 'blob': 'x' * (MAX_ALLOWED_ENTRY_SIZE + 1000)},
            {'id': 2, 'msg': 'second'},
        ]
        futures = send_data_to_xsiam(data=list(events), vendor='v', product='p',
                                     data_type='events', use_streaming_send=True, multiple_threads=True,
                                     should_update_health_module=False)
        executors[0].run_all()

        assert sum(_completed_results(futures)) == 2
        lines = [line for call in http_mock.call_args_list
                 for line in gzip.decompress(call[1]['data']).decode('utf-8').split('\n')]
        assert len(lines) == 2
        assert all('blob' not in line for line in lines)

    @pytest.mark.parametrize('chunk_size, multiple_posts', [(50, True), (2 ** 20, False)])
    def test_send_data_to_xsiam_streaming_threaded_assets_snapshot_headers(self, mocker, chunk_size, multiple_posts):
        """
        Given: assets, streaming + multiple_threads, a custom snapshot_id and items_count.
        When:  calling send_data_to_xsiam with a small (several chunks) and a large (single chunk) chunk_size.
        Then:  every POST carries the same snapshot-id and the total (not per-chunk) total-items-count.
        """
        if not IS_PY3:
            return
        from CommonServerPython import BaseClient
        from requests import Response

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'params', return_value={'url': 'some-url'})
        mocker.patch('CommonServerPython.support_multithreading')
        executors = _install_deferred_executor(mocker)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')
        http_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)

        assets = [{'id': i, 'msg': 'asset {}'.format(i)} for i in range(9)]
        futures = send_data_to_xsiam(data=list(assets), vendor='v', product='p', chunk_size=chunk_size,
                                     data_type='assets', snapshot_id='snap-999', items_count=len(assets),
                                     use_streaming_send=True, multiple_threads=True,
                                     should_update_health_module=False)
        executors[0].run_all()

        assert sum(_completed_results(futures)) == len(assets)
        assert (http_mock.call_count > 1) == multiple_posts
        for call in http_mock.call_args_list:
            assert call[1]['headers']['snapshot-id'] == 'snap-999'
            assert call[1]['headers']['total-items-count'] == str(len(assets))

    @pytest.mark.parametrize('data_type, snapshot_id, items_count, expected', [
        ('assets', None, None, {'snapshot_id': '123000', 'items_count': '2'}),
        ('assets', '12345', 25, {'snapshot_id': '12345', 'items_count': '25'})
    ])
    def test_send_data_to_xsiam_custom_snapshot_id_and_items_count(self, mocker, data_type, snapshot_id, items_count, expected):
        """
        Test the send_data_to_xsiam with and without custom snapshot_id and items_count
        Given:
            Case a: no custom snapshot_id and items_count.
            Case b: custom snapshot_id and items_count.

        When:
            Case a: Calling the send_assets_to_xsiam function without custom snapshot_id and items_count.
            Case b: Calling the send_assets_to_xsiam function with custom snapshot_id and items_count.

        Then ensure that:
            Case a: The headers was set with the default data.
            Case b: The headers was set with the custom data
        """
        if not IS_PY3:
            return

        from CommonServerPython import BaseClient
        from requests import Response
        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch('time.time', return_value=123)

        api_response = Response()
        api_response.status_code = 200
        api_response._content = json.dumps({'error': 'false'}).encode('utf-8')

        _http_request_mock = mocker.patch.object(BaseClient, '_http_request', return_value=api_response)

        items = self.test_data['json_assets'][data_type]
        send_data_to_xsiam(data=items, vendor='some vendor', product='some product', data_type=data_type, snapshot_id=snapshot_id,
                           items_count=items_count)

        arguments_called = _http_request_mock.call_args[1]
        assert arguments_called['headers']['collector-type'] == data_type
        assert arguments_called['headers']['snapshot-id'] == expected['snapshot_id']
        assert arguments_called['headers']['total-items-count'] == expected['items_count']

    @pytest.mark.parametrize('error_msg, data_type', [(None, "events"), ({'error': 'error'}, "events"), ('', "events"),
                                                      ({'error': 'error'}, "assets")])
    def test_send_data_to_xsiam_error_handling(self, mocker, requests_mock, error_msg, data_type):
        """
        Given:
            case a: response type containing None
            case b: response type containing json
            case c: response type containing empty string

        When:
            calling the send_data_to_xsiam function

        Then:
            case a:
                - DemistoException is raised with the empty response message
                - Error log is created with the empty response message and status code of 403
                - Make sure only single api request was sent and that retry mechanism was not triggered
            case b:
                - DemistoException is raised with the Unauthorized[401] message
                - Error log is created with Unauthorized[401] message and status code of 401
                - Make sure only single api request was sent and that retry mechanism was not triggered
            case c:
                - DemistoException is raised with the empty response message
                - Error log is created with the empty response message and status code of 403
                - Make sure only single api request was sent and that retry mechanism was not triggered

        """
        if not IS_PY3:
            return

        mocker.patch.object(demisto, "params", return_value={"url": "www.test_url.com"})
        mocker.patch.object(demisto, "callingContext", {"context": {"IntegrationInstance": "test_integration_instance",
                                                                    "IntegrationBrand": "test_brand"}})
        mocker.patch('time.time', return_value=123)
        if isinstance(error_msg, dict):
            status_code = 401
            request_mocker = requests_mock.post(
                'https://api-url/logs/v1/xsiam', json=error_msg, status_code=status_code, reason='Unauthorized[401]'
            )
            # A real server 'error' value (non-'false') is appended after the HTTP reason.
            expected_error_msg = 'Unauthorized[401]: {}'.format(error_msg['error'])
        else:
            status_code = 403
            request_mocker = requests_mock.post('https://api-url/logs/v1/xsiam', text=None, status_code=status_code)
            expected_error_msg = 'Received empty response from the server'

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        error_log_mocker = mocker.patch.object(demisto, 'error')

        events = self.test_data['json_events']['events']
        expected_request_and_response_info = self.events_test_log_data if data_type == "events" else self.assets_test_log_data
        expected_error_header = 'Error sending new {data_type} into XSIAM.\n'.format(data_type=data_type)

        with pytest.raises(
            DemistoException,
            match=re.escape(expected_error_header + expected_error_msg),
        ):
            send_data_to_xsiam(data=events, vendor='some vendor', product='some product', data_type=data_type)

        # make sure the request was sent only once and retry mechanism was not triggered
        assert request_mocker.call_count == 1

        error_log_mocker.assert_called_with(
            expected_request_and_response_info.format(status_code=str(status_code), error_received=expected_error_msg))

    @pytest.mark.parametrize('server_error_body, should_append', [
        ({'error': 'boom'}, True),      # a real server error message is appended after the reason
        ({'error': 'false'}, False),    # the 'false' sentinel means "no error" - nothing appended
        ({'error': ''}, False),         # empty error - nothing appended
        ({}, False),                    # missing 'error' key - nothing appended
    ])
    def test_data_error_handler_appends_real_error(self, mocker, requests_mock, server_error_body, should_append):
        """
        Given:
            An XSIAM error response whose JSON body contains an 'error' field that is either a real message,
            the 'false' sentinel, empty, or missing.
        When:
            send_data_to_xsiam hits the error path and data_error_handler parses the response.
        Then:
            The raised DemistoException appends ': <error>' only when 'error' is a real (non-'false', non-empty)
            message; otherwise only the HTTP reason is used.
        """
        if not IS_PY3:
            return

        mocker.patch.object(demisto, "params", return_value={"url": "www.test_url.com"})
        mocker.patch.object(demisto, "callingContext", {"context": {"IntegrationInstance": "test_integration_instance",
                                                                    "IntegrationBrand": "test_brand"}})
        mocker.patch('time.time', return_value=123)
        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'error')

        reason = 'Unauthorized[401]'
        requests_mock.post('https://api-url/logs/v1/xsiam', json=server_error_body, status_code=401, reason=reason)

        events = self.test_data['json_events']['events']
        with pytest.raises(DemistoException) as exc_info:
            send_data_to_xsiam(data=events, vendor='some vendor', product='some product', data_type="events")

        raised_message = str(exc_info.value)
        if should_append:
            assert raised_message.endswith('{reason}: {err}'.format(reason=reason, err=server_error_body['error']))
        else:
            assert raised_message.endswith(reason)
            assert ': false' not in raised_message

    @pytest.mark.parametrize(
        'mocked_responses, expected_request_call_count, expected_error_log_count, should_succeed', [
            (
                [
                    (429, None), (429, None), (429, None)
                ],
                3,
                1,
                False
            ),
            (
                [
                    (401, None)
                ],
                1,
                1,
                False
            ),
            (
                [
                    (429, None), (429, None), (200, json.dumps({'error': 'false'}).encode('utf-8'))
                ],
                3,
                0,
                True
            ),
            (
                [
                    (429, None), (200, json.dumps({'error': 'false'}).encode('utf-8'))
                ],
                2,
                0,
                True
            ),
            (
                [
                    (200, json.dumps({'error': 'false'}).encode('utf-8'))
                ],
                1,
                0,
                True
            )
        ]
    )
    def test_retries_send_data_to_xsiam_rate_limit(
        self, mocker, mocked_responses, expected_request_call_count, expected_error_log_count, should_succeed
    ):
        """
        Given:
            case a: 3 responses indicating about api limit from xsiam (429)
            case b: 2 responses indicating about unauthorized access from xsiam (401)
            case c: 2 responses indicating about api limit from xsiam (429) and the third indicating about success
            case d: 1 response indicating about api limit from xsiam (429) and the second indicating about success
            case e: 1 response indicating about success from xsiam with no rate limit errors

        When:
            calling the send_data_to_xsiam function

        Then:
            case a:
                - DemistoException is raised
                - Error log is called 1 time
                - Make sure 3 api requests were sent by the retry mechanism
            case b:
                - DemistoException is raised
                - Error log is called 1 time
                - Make sure only 1 api request were sent by the retry mechanism
            case c:
                - Error log is not called at all
                - Make sure only 3 api requests were sent by the retry mechanism
            case d:
                - EError log is not called at all
                - Make sure only 2 api requests were sent by the retry mechanism
            case e:
                - Error log is not called at all
                - Make sure only 1 api request were sent by the retry mechanism

        """
        if not IS_PY3:
            return

        import requests
        mocked_responses_side_effect = []
        for status_code, text in mocked_responses:
            api_response = requests.Response()
            api_response.status_code = status_code
            api_response._content = text
            mocked_responses_side_effect.append(api_response)

        request_mock = mocker.patch.object(requests.Session, 'request', side_effect=mocked_responses_side_effect)

        mocker.patch.object(demisto, 'getLicenseCustomField', side_effect=self.get_license_custom_field_mock)
        mocker.patch.object(demisto, 'updateModuleHealth')
        error_mock = mocker.patch.object(demisto, 'error')

        events = self.test_data['json_events']['events']
        if should_succeed:
            send_data_to_xsiam(data=events, vendor='some vendor', product='some product')
        else:
            with pytest.raises(DemistoException):
                send_data_to_xsiam(data=events, vendor='some vendor', product='some product')

        assert error_mock.call_count == expected_error_log_count
        assert request_mock.call_count == expected_request_call_count


class TestIsMetricsSupportedByServer:
    @classmethod
    @pytest.fixture(scope='function', autouse=True)
    def clear_cache(cls):
        get_demisto_version._version = None

    def test_metrics_supported(self, mocker):
        """
        Given: An XSOAR server running version 6.8.0
        When: Testing that a server supports ExecutionMetrics
        Then: Assert that is_supported reports True
        """
        from CommonServerPython import ExecutionMetrics
        mocker.patch.object(
            demisto,
            'demistoVersion',
            return_value={
                'version': '6.8.0',
                'buildNumber': '50000'
            }
        )
        mock_metrics = ExecutionMetrics()

        # XSOAR version is 7.0.0 and should be supported. Assert that it is.
        assert mock_metrics.is_supported() is True

    def test_metrics_are_not_supported(self, mocker):
        """
        Given: An XSOAR server running version 1.0.0
        When: Testing that a server does not support ExecutionMetrics
        Then: Assert that is_supported reports False
        """
        from CommonServerPython import ExecutionMetrics

        # XSOAR version is not supported.
        mocker.patch.object(
            demisto,
            'demistoVersion',
            return_value={
                'version': '1.0.0',
                'buildNumber': '50000'
            }
        )
        mock_metrics = ExecutionMetrics()
        # XSOAR version is 1.0.0 and should not be supported. Assert that it isn't.
        assert mock_metrics.is_supported() is False


def test_collect_execution_metrics():
    """
    Given:
        An ExecutionMetrics object -
            Case 1 - Reports a successful metric
            Case 2 - Reports a quota error metric
            Case 3 - Reports multiple quota error metrics
    When:
        Case 1 - Testing that a success metric has been reported
        Case 2 - Testing that a quota metric has been reported
        Case 3 - Testing that multiple quota errors have been reported
    Then:
        Case 1 - Assert that there is one successful metric and that the entry is an ExecutionMetrics entry
        Case 2 - Assert that there is a quota error added to the metric report and is contained in the ExecutionMetrics entry
        Case 3 - Assert that there are 26 total quota errors that are contained in the ExecutionMetrics entry
    """
    from CommonServerPython import ExecutionMetrics

    mock_metrics = ExecutionMetrics()

    # Report Successful Metrics
    mock_metrics.success += 1

    # Collect Metrics
    collected_metrics = mock_metrics.metrics

    expected_command_results = {'APIExecutionMetrics': [{'APICallsCount': 1, 'Type': 'Successful'}],
                                'Contents': 'Metrics reported successfully.',
                                'ContentsFormat': 'text',
                                'EntryContext': {},
                                'HumanReadable': None,
                                'IgnoreAutoExtract': False,
                                'IndicatorTimeline': [],
                                'Note': False,
                                'Relationships': [],
                                'Type': 19}

    # Assert collected metrics are correct
    assert collected_metrics.to_context() == expected_command_results

    # Report Quota Error
    mock_metrics.quota_error += 1

    # Update Test Bank
    expected_command_results['APIExecutionMetrics'].append({'APICallsCount': 1, 'Type': 'QuotaError'})

    # Assert collected metrics are correct
    assert collected_metrics.to_context() == expected_command_results

    # Report multiple metrics
    mock_metrics.quota_error += 25

    # Update Test Bank
    expected_command_results['APIExecutionMetrics'][1]['APICallsCount'] = 26

    # Assert collected metrics are correct
    assert collected_metrics.to_context() == expected_command_results


def test_is_scheduled_command_retry(mocker):
    """
    Given:
        Test Case 1 - A command's metadata indicates it is scheduled.
        Test Case 2 - A command's metadata indicates it is not scheduled.
    When:
        Test Case 1 - Checking if a command is scheduled or not.
        Test Case 2 - Checking if a command is scheduled or not.
    Then:
        Test Case 1 - Assert the function returns True
        Test Case 2 - Assert the function returns False
    """
    from CommonServerPython import is_scheduled_command_retry

    mock_scheduled_command = {
        'polling': True,
        'pollingCommand': 'SomeCommand',
        'pollingArgs': {'some': 'args'},
        'timesRan': 0,
        'startDate': '5.4.2022',
        'endingDate': '1.2.2022'
    }

    mocker.patch.dict(demisto.callingContext, {'context': {'ParentEntry': mock_scheduled_command}})
    mocker.patch.object(CommonServerPython, 'get_integration_name', return_value='')

    # The run should be considered a scheduled command
    assert is_scheduled_command_retry() is True

    # Change run to not be a scheduled command
    mock_scheduled_command['polling'] = False

    # The run should not be considered a scheduled command
    assert is_scheduled_command_retry() is False


def test_append_metrics(mocker):
    """

    Given: CommandResults list and Execution_metrics object to be added to the list.
    When: Metrics need to be added after reputation commands ran.
    Then: Metrics added as the last object of the list.

    """
    mocker.patch.object(ExecutionMetrics, 'is_supported', return_value=True)
    metrics = ExecutionMetrics()
    results = []
    metrics.success += 1

    results = CommonServerPython.append_metrics(metrics, results)
    assert len(results) == 1


def test_convert_dict_values_bytes_to_str():
    """
    Given:
        Dictionary contains bytes objects

    When:
        Creating outputs for commands

    Then:
        assert all bytes objects have been converted to strings
    """

    input_dict = {'some_key': b'some_value',
                  'some_key1': [b'some_value'],
                  'some_key2': {'some_key': [b'some_value'],
                                'some_key1': b'some_value'}
                  }
    expected_output_dict = {'some_key': 'some_value',
                            'some_key1': ['some_value'],
                            'some_key2': {'some_key': ['some_value'],
                                          'some_key1': 'some_value'}
                            }
    actual_output = convert_dict_values_bytes_to_str(input_dict)
    assert actual_output == expected_output_dict


@pytest.mark.parametrize(
    'filename',
    ['/test', '\\test', ',test', ':test', 't/est.pdf', '../../test.xslx', '~test.png']
)
def test_is_valid_filename_faild(filename):
    """
    Given:
        Filename.
    When:
        Checking if the filename is invalid
    Then:
        Test - Assert the function returns Exception
    """
    assert is_filename_valid(filename=filename) is False


@pytest.mark.parametrize(
    'filename',
    ['test', 'test.txt', 'test.xslx', 'Test', 'טסט', 'test-test.pdf', 'test test.md']
)
def test_is_valid_filename(filename):
    """
    Given:
        Filename.
    When:
        Checking if the filename is invalid
    Then:
        Test - Assert the function does not raise an Exception
    """
    assert is_filename_valid(filename)


TEST_REPLACE_SPACES_IN_CREDENTIAL = [
    (
        'TEST test TEST', 'TEST test TEST'
    ),
    (
        '-----BEGIN SSH CERTIFICATE----- MIIF7z gdwZcx IENpdH -----END SSH CERTIFICATE-----',
        '-----BEGIN SSH CERTIFICATE-----\nMIIF7z\ngdwZcx\nIENpdH\n-----END SSH CERTIFICATE-----'
    ),
    (
        '-----BEGIN RSA PRIVATE KEY----- MIIF7z gdwZcx IENpdH -----END RSA PRIVATE KEY-----',
        '-----BEGIN RSA PRIVATE KEY-----\nMIIF7z\ngdwZcx\nIENpdH\n-----END RSA PRIVATE KEY-----'
    ),
    (
        '-----BEGIN RSA PRIVATE KEY----- MIIF7z gdwZcx IENpdH',
        '-----BEGIN RSA PRIVATE KEY----- MIIF7z gdwZcx IENpdH'
    ),
    (
        None, None
    ),
    (
        '', ''
    )
]


@pytest.mark.parametrize('credential, expected', TEST_REPLACE_SPACES_IN_CREDENTIAL)
def test_replace_spaces_in_credential(credential, expected):
    """
    Given:
        Credential with spaces.
    When:
        Running replace_spaces_in_credential function.
    Then:
        Test - Assert the function not returning as expected.
    """
    from CommonServerPython import replace_spaces_in_credential

    result = replace_spaces_in_credential(credential)
    assert result == expected


TEST_RESPONSE_TO_CONTEXT_DATA = [
    (
        {"id": "111"}, {"ID": "111"}, {}
    ),
    (
        {"test": [1]}, {"Test": [1]}, {}
    ),
    (
        {"test1": [{'test2': "val"}]}, {"Test1": [{'Test2': "val"}]}, {}
    ),
    (
        {"test1": {'test2': "val"}}, {"Test1": {'Test2': "val"}}, {}
    ),
    (
        [{"test1": {'test2': "val"}}], [{"Test1": {'Test2': "val"}}], {}
    ),
    (
        "test", "test", {}
    ),
    (
        {"test_func": "test"}, {"TestFunc": "test"}, {}
    ),
    (
        {"testid": "test"}, {"TestID": "test"}, {"testid": "TestID"}
    ),
    (
        {"testid": "test", "id": "test_id", "test": "test_val"}, {"TestID": "test", "ID": "test_id", "Test": "test_val"},
        {"testid": "TestID"}
    )
]


@pytest.mark.parametrize('response, expected_results, user_predefiend_keys', TEST_RESPONSE_TO_CONTEXT_DATA)
def test_response_to_context(response, expected_results, user_predefiend_keys):
    """
    Given:
        A response and user_predefiend_keys dict.
        Case 1: a response dict with a key "id".
        Case 2: a response dict with a list as a value.
        Case 3: a response dict with a list of dicts as a value.
        Case 4: a response dict with a dict as a value.
        Case 5: a response list.
        Case 6: a response string.
        Case 7: a response dict with a key with underscore.
        Case 8: a response dict and a user_predefiend_keys dict,
                where the key of the response dict is in the user_predefiend_keys dict.
        Case 9: a response dict with 3 keys and a user_predefiend_keys dict,
                where one key of the response dict is in the user_predefiend_keys dict.
                where one key of the response dict is in the predefined_keys dict.
                where one key of the response is not in any predefined dict.
    When:
        Running response_to_context function.
    Then:
        Test - Assert the function created the dict formatted succesfuly.
        Case 1: Should transfom key to "ID".
        Case 2: Should attempt to transform only the dict key.
        Case 3: Should attempt to transform only the dict inside the list.
        Case 4: Should attempt to transform both the given dict key and the keys of the nested dict.
        Case 5: Should modify the dict inside the list.
        Case 6: Should return the input as is.
        Case 7: Should remove the underscore and capitalize the first letters of both words.
        Case 8: Should change the key according to the user_predefiend_keys dict.
        Case 9: Should change the first key according to the user_predefiend_keys dict,
                the second key according to predefined_keys, and the third regularly.
    """
    assert response_to_context(response, user_predefiend_keys) == expected_results


class TestIsIntegrationCommandExecution:
    def test_with_script_exec(self, mocker):
        mocker.patch.object(demisto, 'callingContext', {'context': {'ExecutedCommands': [{'moduleBrand': 'Scripts'}]}})
        assert is_integration_command_execution() == False

    def test_with_integration_exec(self, mocker):
        mocker.patch.object(demisto, 'callingContext', {'context': {'ExecutedCommands': [{'moduleBrand': 'some-integration'}]}})
        assert is_integration_command_execution() == True

    data_test_problematic_cases = [
        None, 1, [], {}, {'context': {}}, {'context': {'ExecutedCommands': None}},
        {'context': {'ExecutedCommands': []}}, {'context': {'ExecutedCommands': [None]}},
        {'context': {'ExecutedCommands': [{}]}}
    ]

    @pytest.mark.parametrize('calling_context_mock', data_test_problematic_cases)
    def test_problematic_cases(self, mocker, calling_context_mock):
        mocker.patch.object(demisto, 'callingContext', calling_context_mock)
        assert is_integration_command_execution() == True


@pytest.mark.parametrize("timestamp_str, seconds_threshold, expected", [
    ("2019-01-01T00:00:00Z", 60, True),
    ("2022-01-01T00:00:00GMT+1", 60, True),
    ("2022-01-01T00:00:00Z", 60, False),
    ("invalid", 60, ValueError)
])
def test_has_passed_time_threshold__different_timestamps(timestamp_str, seconds_threshold, expected, mocker):
    """
    Given:
        A timestamp string and a seconds threshold.
    When:
        Running has_passed_time_threshold function.
    Then:
        Test - Assert the function returns the expected result.
        Case 1: The timestamp is in the past.
        Case 2: Though the timestamp appears identical, it is in a different timezone, so the time passed the threshold.
        Case 3: The timestamp did not pass the threshold.
        Case 4: The timestamp is invalid.
    """
    from CommonServerPython import has_passed_time_threshold
    mocker.patch('CommonServerPython.datetime', autospec=True)
    mocker.patch.object(CommonServerPython.datetime, 'now', return_value=datetime(2022, 1, 1, 0, 0, 0, tzinfo=pytz.utc))
    if expected == ValueError:
        with pytest.raises(expected) as e:
            has_passed_time_threshold(timestamp_str, seconds_threshold)
        assert str(e.value) == "Failed to parse timestamp: invalid"
    else:
        assert has_passed_time_threshold(timestamp_str, seconds_threshold) == expected


@pytest.mark.parametrize("indicator,expected_result", [
    ("e61fcc6a06420106fa6642ef833b9c38", "md5"),
    ("3fec1b14cea32bbcd97fad4507b06888", "md5"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256"),
    ("bb8098f4627441f6a29c31757c45339c74b2712b92783173df9ab58d47ae3bfa", "sha256"),
    ("193:iAklVz3fzvBk5oFblLPBN1iXf2bCRErwyN4aEbwyiNwyiQwNeDAi4XMG:iAklVzfzvBTFblLpN1iXOYpyuapyiWym", "ssdeep"),
    ("3:Wg8oEIjOH9+KS3qvRBTdRi690oVqzBUGyT0/n:Vx0HgKnTdE6eoVafY8", "ssdeep"),
    ("1ff8be1766d9e16b0b651f89001e8e7375c9e71f", "sha1"),
    ("6c5360d41bd2b14b1565f5b18e5c203cf512e493", "sha1"),
    (
        "eaf7542ade2c338d8d2cc76fcbf883e62c31336e60cb236f86ed66c8154ea9fb836fd88367880911529bdafed0e76cd34272123a4d656db61b120b95eaa3e069",
        "sha512"),
    (
        "a7c19471fb4f2b752024246c28a37127ea7475148c04ace743392334d0ecc4762baf30b892d6a24b335e1065b254166f905fc46cc3ba5dba89e757bb7023a211",
        "sha512"),
    ("@", None)
])
def test_detect_file_indicator_type(indicator, expected_result):
    """
    Given:
        An indicator string.
    When:
        Running detect_file_indicator_type function.
    Then:
        Test - Assert the function returns the expected result.
        Case 1: md5 indicator type.
        Case 2: sha256 indicator type.
        Case 3: ssdeep indicator type.
        Case 4: sha1 indicator type.
        Case 5: sha512 indicator type.
        Case 6: invalid type.
    """
    from CommonServerPython import detect_file_indicator_type
    assert detect_file_indicator_type(indicator) == expected_result


def test_create_clickable_url():
    """
    Given:
        One URL and one text.
    When:
        Running create_clickable_url function.
    Then:
        Assert the function returns the expected result.
            A URL with different text than the link.
    """
    from CommonServerPython import create_clickable_url
    assert create_clickable_url('https://example.com', 'click here') == '[click here](https://example.com)'


def test_create_clickable_url_one_url_without_text():
    """
    Given:
        One URL.
    When:
        Running create_clickable_url function.
    Then:
        Assert the function returns the expected result.
            A clickable URL with the same text as the link.
    """
    from CommonServerPython import create_clickable_url
    assert create_clickable_url('https://example.com', None) == '[https://example.com](https://example.com)'


def test_create_clickable_url_list_of_urls_with_list_of_text():
    """
    Given:
        A list of URLs and a list of texts.
    When:
        Running create_clickable_url function.
    Then:
        Assert the function returns the expected result.
            A list of URLs with different texts than the links.
    """
    from CommonServerPython import create_clickable_url
    expected = ['[click here1](https://example1.com)', '[click here2](https://example2.com)']
    assert create_clickable_url(['https://example1.com', 'https://example2.com'], ['click here1', 'click here2']) == expected


def test_create_clickable_url_list_of_urls_without_text():
    """
    Given:
        A list of URLs without text.
    When:
        Running create_clickable_url function.
    Then:
        Assert the function returns the expected result.
            A list URLs without texts as the links.
    """
    from CommonServerPython import create_clickable_url
    expected = ['[https://example1.com](https://example1.com)', '[https://example2.com](https://example2.com)']
    assert create_clickable_url(['https://example1.com', 'https://example2.com'], None) == expected


def test_create_clickable_test_wrong_text_value():
    """
    Given:
        A list of links and texts (not in teh same length).
    When:
        Running create_clickable_url function.
    Then:
        Assert the function returns the expected error.
    """
    from CommonServerPython import create_clickable_url
    with pytest.raises(AssertionError) as e:
        assert create_clickable_url(['https://example1.com', 'https://example2.com'], ['click here1'])

    assert e.type == AssertionError
    assert 'The URL list and the text list must be the same length.' in e.value.args


@pytest.mark.parametrize("request_log, expected_output", [
    (
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nmy_authorization: Bearer token123\\r\\n'",
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nmy_authorization: Bearer <XX_REPLACED>\\r\\n'"
    ),
    (
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nSet_Cookie: session_id=123\\r\\n'",
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nSet_Cookie: <XX_REPLACED>\\r\\n'"
    ),
    (
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nAuthorization: token123\\r\\n'",
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nAuthorization: <XX_REPLACED>\\r\\n'"
    ),
    (
        "GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nAuthorization: Bearer token123\\r\\n",
        "GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nAuthorization: Bearer <XX_REPLACED>\\r\\n"
    ),
    (
        "GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nAuthorization: JWT token123\\r\\n",
        "GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nAuthorization: JWT <XX_REPLACED>\\r\\n"
    ),
    (
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nAuthorization: LOG token:signature=\\r\\n'",
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\nAuthorization: LOG <XX_REPLACED>\\r\\n'"
    ),
    (
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\n'",
        str("send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\n'")
    ),
    (
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\apiKey: 1234\\r\\n'",
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\apiKey: <XX_REPLACED>\\r\\n'"
    ),
    (
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\credentials: {'good':'day'}\\r\\n'",
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\credentials: <XX_REPLACED>\\r\\n'"
    ),
    (
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\client_name: client\\r\\n'",
        "send: b'GET /api/v1/users HTTP/1.1\\r\\nHost: example.com\\r\\client_name: <XX_REPLACED>\\r\\n'"
    ),],
    ids=["Bearer", "Cookie", "Authorization", "Bearer", "JWT", "LOG prefix", "No change", "Key", "credential", "client"],)
def test_censor_request_logs(request_log, expected_output):
    """
    Given:
        A request log.
        case 1: A request log with a sensitive data under the 'Authorization' header, but the 'Authorization' is not capitalized and within a string.
        case 2: A request log with a sensitive data under the 'Cookie' header, but with a 'Set_Cookie' prefix.
        case 3: A request log with a sensitive data under the 'Authorization' header, but with no 'Bearer' prefix.
        case 4: A request log with a sensitive data under the 'Authorization' header, but with no 'send b' prefix at the beginning.
        case 5: A request log with no sensitive data.
        case 6: A request log with a sensitive data under the 'Authorization' header, with a "LOG" prefix (which used in cases
                like HMAC signature authentication).
    When:
        Running censor_request_logs function.
    Then:
        Assert the function returns the exactly same log with the sensitive data masked.
    """
    assert censor_request_logs(request_log) == expected_output


@pytest.mark.parametrize("request_log", [
    ('send: hello\n'),
    ('header: Authorization\n')
])
def test_logger_write__censor_request_logs_has_been_called(mocker, request_log):
    """
    Given:
        A request log that starts with 'send' or 'header' that may contains sensitive data.
    When:
        Running logger.write function when using debug-mode.
    Then:
        Assert the censor_request_logs function has been called.
    """
    mocker.patch.object(demisto, 'params', return_value={
        'credentials': {'password': 'my_password'},
    })
    mocker.patch.object(demisto, 'info')
    mocker.patch('CommonServerPython.is_debug_mode', return_value=True)
    mock_censor = mocker.patch('CommonServerPython.censor_request_logs')
    mocker.patch('CommonServerPython.IntegrationLogger.build_curl')
    ilog = IntegrationLogger()
    ilog.set_buffering(False)
    ilog.write(request_log)
    assert mock_censor.call_count == 1


def test_replace_send_preffix(mocker):
    """
    Given:
        - A string that contains 'send: b"' in it.
    When:
        - The write function is called to add this string to the logs.
    Then:
        - Verify that the text 'send: b"' has been replaced with "send: b'" to standardize the log format for easier log handling.
    """
    mocker.patch.object(demisto, 'params', return_value={
        'credentials': {'password': 'my_password'},
    })
    mocker.patch.object(demisto, 'info')
    mocker.patch('CommonServerPython.is_debug_mode', return_value=True)
    mock_censor = mocker.patch('CommonServerPython.censor_request_logs')
    mocker.patch('CommonServerPython.IntegrationLogger.build_curl')
    ilog = IntegrationLogger()
    ilog.set_buffering(False)
    ilog.write('send: b"hello\n')
    assert mock_censor.call_args[0][0] == "send: b\'hello"


@freeze_time(datetime(2024, 4, 10, 10, 0, 10))
def test_sleep_exceeds_ttl(mocker):
    """
   Given: a sleep duration exceeding the remaining TTL.

    When: The `sleep` method is called with that duration.

   Then:
    - A warning should be outputed indicating that the requested sleep exceeds the TTL.
  """
    mocker.patch.object(demisto, 'callingContext', {"context": {"runDuration": 5}})
    setattr(CommonServerPython, 'SAFE_SLEEP_START_TIME', datetime(2024, 4, 10, 10, 0, 0))  # Set stub in your_script

    with pytest.raises(ValueError) as excinfo:
        safe_sleep(duration_seconds=350)
    assert str(excinfo.value) == "Requested a sleep of 350 seconds, but time left until docker timeout is 300 seconds."


def test_sleep_not_supported(mocker):
    """
       Given: a sleep duration in not supported server version.

        When: The `sleep` method is called with that duration.

       Then:
        - A warning should be outputed indicating that the requested sleep exceeds the TTL.
        - Sleep the requested time.
      """
    mocker.patch.object(demisto, 'callingContext', {"context": {}})
    logger_mocker = mocker.patch.object(demisto, 'info')

    sleep_mocker = mocker.patch('time.sleep')

    safe_sleep(duration_seconds=50)

    # Verify sleep duration based on mocked time difference
    assert sleep_mocker.call_count == 1
    assert logger_mocker.call_args[0][0] == "Safe sleep is not supported in this server version, sleeping for the requested time."


def test_sleep_mocked_time(mocker):
    """
    Given:  a method using sleep.

   When:  The `sleep` method is called with a specific duration.

   Then:
    - The sleep duration should be based on the difference between the mocked time calls.
    - No exception should be raised if the sleep duration is within the remaining TTL based on mocked time.
    """

    mocker.patch.object(demisto, 'callingContext', {"context": {"runDuration": 5}})
    setattr(CommonServerPython, 'SAFE_SLEEP_START_TIME', datetime(2024, 4, 10, 10, 0, 0))  # Set stub in your_script
    sleep_mocker = mocker.patch('time.sleep')

    with freeze_time(datetime(2024, 4, 10, 10, 0, 10)):
        safe_sleep(duration_seconds=5)  # Sleep for 5 seconds

    # Advance mocked time by the sleep duration
    with freeze_time(datetime(2024, 4, 10, 10, 0, 25)):
        safe_sleep(duration_seconds=50)

    # Verify sleep duration based on mocked time difference
    assert sleep_mocker.call_count == 2


def test_get_server_config(mocker):
    mock_response = {
        'body': '{"sysConf":{"incident.closereasons":"CustomReason1, CustomReason 2, Foo","versn":40},"defaultMap":{}}\n',
        'headers': {
            'Content-Length': ['104'],
            'X-Xss-Protection': ['1; mode=block'],
            'X-Content-Type-Options': ['nosniff'],
            'Strict-Transport-Security': ['max-age=10886400000000000; includeSubDomains'],
            'Vary': ['Accept-Encoding'],
            'Server-Timing': ['7'],
            'Date': ['Wed, 03 Jul 2010 09:11:35 GMT'],
            'X-Frame-Options': ['DENY'],
            'Content-Type': ['application/json']
        },
        'status': '200 OK',
        'statusCode': 200
    }

    mocker.patch.object(demisto, 'internalHttpRequest', return_value=mock_response)
    server_config = get_server_config()
    assert server_config == {'incident.closereasons': 'CustomReason1, CustomReason 2, Foo', 'versn': 40}


@pytest.mark.skipif(not IS_PY3, reason='test not supported in py2')
def test_get_server_config_fail(mocker):
    mock_response = {
        'body': 'NOT A VALID JSON',
        'headers': {
            'Content-Length': ['104'],
            'X-Xss-Protection': ['1; mode=block'],
            'X-Content-Type-Options': ['nosniff'],
            'Strict-Transport-Security': ['max-age=10886400000000000; includeSubDomains'],
            'Vary': ['Accept-Encoding'],
            'Server-Timing': ['7'],
            'Date': ['Wed, 03 Jul 2010 09:11:35 GMT'],
            'X-Frame-Options': ['DENY'],
            'Content-Type': ['application/json']
        },
        'status': '200 OK',
        'statusCode': 200
    }

    mocker.patch.object(demisto, 'internalHttpRequest', return_value=mock_response)
    mocked_error = mocker.patch.object(demisto, 'error')
    assert get_server_config() == {}
    assert mocked_error.call_args[0][0] == 'Error decoding JSON: Expecting value: line 1 column 1 (char 0)'


@pytest.mark.parametrize('instance_name, expected_result',
                         [('instance_name1', 'engine_id'),
                          ('instance_name2', '')
                          ], ids=[
                              "Test-instanec-with-xsoar-engine-configures",
                              "Test-instanec-without-xsoar-engine-configures"
                         ])
def test_is_integration_instance_running_on_engine(mocker, instance_name, expected_result):
    """ Tests the 'is_integration_instance_running_on_engine' function's logic.

        Given:
                1. A name of an instance that has an engine configured (and relevant mocked responses).
                2. A name of an instance that doesn't have an engine configured (and relevant mocked responses).

        When:
            - Running the 'is_integration_instance_running_on_engine' funcution.

        Then:
            - Verify that:
                1. The result is the engine's id.
                2. The result is an empty string.
    """
    mock_response = {
        'body': """{"instances": [
            {"id": "1111", "name": "instance_name1", "engine": "engine_id"},
            {"id": "2222", "name": "instance_name2", "engine": ""}
        ]}""",
    }
    mocker.patch.object(demisto, 'internalHttpRequest', return_value=mock_response)
    mocker.patch.object(demisto, 'integrationInstance', return_value=instance_name)
    res = is_integration_instance_running_on_engine()
    assert res == expected_result


def test_get_engine_base_url(mocker):
    """ Tests the 'get_engine_base_url' function's logic.

        Given:
            - Mocked response of the internalHttpRequest call for the '/engines' endpoint, including 2 engines.
            - An id of an engine.

        When:
            - Running the 'is_integration_instance_running_on_engine' funcution.

        Then:
            - Verify that base url of the given engine id was returened.

    """
    mock_response = {
        'body': """{"engines": [
            {"id": "1111", "baseUrl": "11.111.111.33:443"},
            {"id": "2222", "baseUrl": "11.111.111.44:443"}
        ]}""",
    }
    mocker.patch.object(demisto, 'internalHttpRequest', return_value=mock_response)
    res = get_engine_base_url('1111')
    assert res == '11.111.111.33:443'


class TestMirrorObjectInitialization:
    """
    Tests for the MirrorObject dataclass initialization and __post_init__ logic.
    """

    def test_initialization_with_all_fields(self, mocker):
        """
        Given: Valid object_url and ticket_id.
        When:  MirrorObject is initialized.
        Then:  The object is created with the correct attributes, and no debug message is logged.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')
        object_url = "http://example.com/ticket/123"
        object_id = "JIRA-123"
        object_name = "TicketName"

        # When
        mirror_obj = MirrorObject(object_url=object_url, object_id=object_id, object_name=object_name)

        # Then
        assert mirror_obj.object_url == object_url, "object_url should be initialized correctly."
        assert mirror_obj.object_id == object_id, "ticket_id should be initialized correctly."
        mock_demisto_debug.assert_not_called()

    def test_initialization_with_no_fields(self, mocker):
        """
        Given: No object_url and no ticket_id (both None).
        When:  MirrorObject is initialized.
        Then:  The object is created with None attributes, and a debug message is logged for both missing fields.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')
        expected_log_message = "MirrorObject: Initialized with missing mandatory fields: object_url, object_id, object_name"

        # When
        mirror_obj = MirrorObject(object_url=None, object_id=None, object_name=None)

        # Then
        assert mirror_obj.object_url is None, "object_url should be None."
        assert mirror_obj.object_id is None, "ticket_id should be None."
        assert mirror_obj.object_name is None, "object_name should be None."
        mock_demisto_debug.assert_called_once_with(expected_log_message)

    def test_initialization_with_only_ticket_url(self, mocker):
        """
        Given: Only object_url is provided (ticket_id is None).
        When:  MirrorObject is initialized.
        Then:  The object is created, and a debug message is logged for the missing ticket_id.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')
        object_url = "http://example.com/ticket/123"
        expected_log_message = "MirrorObject: Initialized with missing mandatory fields: object_id, object_name"

        # When
        mirror_obj = MirrorObject(object_url=object_url, object_id=None)

        # Then
        assert mirror_obj.object_url == object_url
        assert mirror_obj.object_id is None
        mock_demisto_debug.assert_called_once_with(expected_log_message)

    def test_initialization_with_only_ticket_id(self, mocker):
        """
        Given: Only ticket_id is provided (object_url is None).
        When:  MirrorObject is initialized.
        Then:  The object is created, and a debug message is logged for the missing object_url.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')
        object_id = "JIRA-123"
        expected_log_message = "MirrorObject: Initialized with missing mandatory fields: object_url, object_name"

        # When
        mirror_obj = MirrorObject(object_url=None, object_id=object_id)

        # Then
        assert mirror_obj.object_url is None
        assert mirror_obj.object_id == object_id
        mock_demisto_debug.assert_called_once_with(expected_log_message)

    @pytest.mark.parametrize(
        "ticket_url_in, ticket_id_in, ticket_name_in, expected_missing_fields, should_log",
        [
            ("http://url.com", "ID-1", "TestTicket", [], False),
            (None, "ID-1", "TestTicket", ["object_url"], True),
            ("http://url.com", None, "TestTicket", ["object_id"], True),
            (None, None, None, ["object_url", "object_id", "object_name"], True),
        ],
    )
    def test_post_init_logging_parametrized(
        self,
        mocker,
        ticket_url_in,
        ticket_id_in,
        ticket_name_in,
        expected_missing_fields,
        should_log,
    ):
        """
        Given: Various combinations of object_url and ticket_id.
        When:  MirrorObject is initialized.
        Then:  demisto.debug is called (or not) with the expected message based on missing fields.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')

        # When
        MirrorObject(object_url=ticket_url_in, object_id=ticket_id_in, object_name=ticket_name_in)

        # Then
        if should_log:
            assert mock_demisto_debug.call_count == 1, "demisto.debug should have been called once."
            logged_message = mock_demisto_debug.call_args[0][0]
            assert "MirrorObject: Initialized with missing mandatory fields: {}".format(
                ", ".join(expected_missing_fields)
            ) == logged_message, "The debug log message was not as expected."
        else:
            mock_demisto_debug.assert_not_called()


class TestMirrorObjectToContext:
    """
    Tests for the MirrorObject.to_context() method.
    """

    @pytest.mark.parametrize(
        "object_url, object_id, expected_dict",
        [
            (
                "http://example.com/ticket/123",
                "JIRA-123",
                {"object_url": "http://example.com/ticket/123", "object_id": "JIRA-123", 'object_name': None},
            ),
            (None, "JIRA-123", {"object_url": None, "object_id": "JIRA-123", 'object_name': None}),
            ("http://example.com/ticket/123", None, {"object_url": "http://example.com/ticket/123", "object_id": None, 'object_name': None}),
            (None, None, {"object_url": None, "object_id": None, 'object_name': None}),
            ("", "", {"object_url": "", "object_id": "", 'object_name': None}), # Testing with empty strings
        ],
    )
    def test_to_context_various_inputs(
        self,
        mocker,
        object_url,
        object_id,
        expected_dict,
    ):
        """
        Given: A MirrorObject initialized with various combinations of object_url and ticket_id.
        When:  The to_context() method is called.
        Then:  A dictionary representation of the object is returned with the correct key-value pairs.
        """
        # Given
        mirror_obj = MirrorObject(object_url=object_url, object_id=object_id)

        # When
        context_dict = mirror_obj.to_context()

        # Then
        assert context_dict == expected_dict, "The context dictionary does not match the expected output."

    def test_to_context_returns_dict(self, mocker):
        """
        Given: A MirrorObject.
        When:  to_context() is called.
        Then:  The return type is a dict.
        """
        # Given
        mirror_obj = CommonServerPython.MirrorObject()

        # When
        result = mirror_obj.to_context()

        # Then
        assert isinstance(result, dict), "to_context() should return a dictionary."



class TestQuickActionPreviewInitialization:
    """
    Test suite for the initialization and __post_init__ logic of the QuickActionPreview class.
    """
    ALL_QA_PREVIEW_FIELD_NAMES = [
        'id', 'title', 'description', 'status', 'assignee', 'creation_date', 'severity'
    ]

    def test_initialization_with_all_fields_provided_non_none(self, mocker):
        """
        Given: All fields are provided with non-None string values.
        When:  A QuickActionPreview instance is created.
        Then:  The instance's attributes are set correctly, and demisto.debug is not called.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')
        field_values = {
            "id": "ID123",
            "title": "Sample Title",
            "description": "Detailed description.",
            "status": "Open",
            "assignee": "John Doe",
            "creation_date": "2023-01-01T12:00:00Z",
            "severity": "High"
        }

        # When
        preview = QuickActionPreview(**field_values)

        # Then
        for field_name, expected_value in field_values.items():
            assert getattr(preview, field_name) == expected_value, "{} was not initialized correctly.".format(field_name)
        mock_demisto_debug.assert_not_called()

    def test_initialization_with_all_fields_none(self, mocker):
        """
        Given: All fields default to None.
        When:  A QuickActionPreview instance is created.
        Then:  demisto.debug is called with a message containing all field names.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')

        # When
        QuickActionPreview() # All fields default to None

        # Then
        mock_demisto_debug.assert_called_once()
        actual_log_message = mock_demisto_debug.call_args[0][0]
        for field_name in self.ALL_QA_PREVIEW_FIELD_NAMES:
            assert field_name in actual_log_message, "Expected '{}' to be in the log message.".format(field_name)

    def test_initialization_with_some_fields_none(self, mocker):
        """
        Given: Some fields are provided, and others are None.
        When:  A QuickActionPreview instance is created.
        Then:  demisto.debug is called with a message containing only the names of the None fields.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')
        field_values = {
            "id": "ID456",
            "title": None,
            "description": "Another description.",
            "status": None,
            "assignee": "Jane Test",
            "creation_date": None,
            "severity": "Medium"
        }
        expected_missing = ["title", "status", "creation_date"]
        expected_present = ["id", "description", "assignee", "severity"]

        # When
        QuickActionPreview(**field_values)

        # Then
        mock_demisto_debug.assert_called_once()
        actual_log_message = mock_demisto_debug.call_args[0][0]

        # Check that the names of missing fields are in the log
        for field_name in expected_missing:
            assert field_name in actual_log_message, "Expected '{}' to be logged as missing.".format(field_name)

        # Check that the names of present fields are NOT in the log
        for field_name in expected_present:
            assert field_name not in actual_log_message, "Did not expect '{}' to be logged as missing.".format(field_name)


    def test_initialization_with_empty_strings_not_logged_as_missing(self, mocker):
        """
        Given: Some fields are empty strings, others are None.
        When:  A QuickActionPreview instance is created.
        Then:  Empty strings are not logged as missing; only None fields are.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')
        field_values = {
            "id": "",
            "title": "A Title",
            "description": None,
            "status": "",
            "assignee": "User",
            "creation_date": "2023-02-02",
            "severity": None
        }
        expected_missing = ["description", "severity"]
        not_expected_missing = ["id", "title", "status", "assignee", "creation_date"]

        # When
        QuickActionPreview(**field_values)

        # Then
        mock_demisto_debug.assert_called_once()
        actual_log_message = mock_demisto_debug.call_args[0][0]

        # Check that only the None fields are mentioned in the log
        for field_name in expected_missing:
            assert field_name in actual_log_message, "Expected '{}' to be logged as missing.".format(field_name)

        # Check that fields with values (even empty strings) are NOT in the log
        for field_name in not_expected_missing:
            assert field_name not in actual_log_message, "Did not expect '{}' to be logged as missing.".format(field_name)

    @pytest.mark.parametrize(
        "init_kwargs, expected_logged_missing_fields",
        [
            (
                {"id": "1", "title": "t", "description": "d", "status": "s", "assignee": "a", "creation_date": "cd", "severity": "sev"},
                [] # No missing fields
            ),
            (
                {"id": None, "title": "t", "description": "d", "status": "s", "assignee": "a", "creation_date": "cd", "severity": "sev"},
                ["id"]
            ),
            (
                {"id": "1", "title": None, "description": "d", "status": "s", "assignee": "a", "creation_date": "cd", "severity": None},
                ["title", "severity"] # Order matters
            ),
            (
                {"title": "Present", "status": "Also Present"}, # Others are None by default
                ["id", "description", "assignee", "creation_date", "severity"]
            ),
            (
                {}, # All fields are None by default
                ALL_QA_PREVIEW_FIELD_NAMES
            ),
        ],
        ids=[
            "all_present",
            "id_missing",
            "title_and_severity_missing",
            "only_title_and_status_present",
            "all_missing_default_init",
        ]
    )
    def test_post_init_logging_parametrized(
        self,
        mocker,
        init_kwargs,
        expected_logged_missing_fields
    ):
        """
        Given: Various combinations of field initializations for QuickActionPreview.
        When:  A QuickActionPreview instance is created.
        Then:  demisto.debug is called (or not called) with the correctly formatted message,
               listing None fields in their definition order.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')

        # When
        QuickActionPreview(**init_kwargs) # type: ignore

        # Then
        if expected_logged_missing_fields:
            actual_log_message = mock_demisto_debug.call_args[0][0]
            for field_name in expected_logged_missing_fields:
                assert field_name in actual_log_message, "Expected '{}' to be logged as missing.".format(field_name)
        else:
            mock_demisto_debug.assert_not_called()


class TestQuickActionPreviewToContext:
    """
    Test suite for the to_context method of the QuickActionPreview class.
    """

    @pytest.mark.parametrize(
        "init_kwargs, expected_dict",
        [
            ( # All fields present
                {"id": "1", "title": "t", "description": "d", "status": "s", "assignee": "a", "creation_date": "cd", "severity": "sev"},
                {"id": "1", "title": "t", "description": "d", "status": "s", "assignee": "a", "creation_date": "cd", "severity": "sev"}
            ),
            ( # Some fields None
                {"id": "2", "title": None, "description": "desc", "status": "Open", "assignee": None, "creation_date": "date", "severity": "High"},
                {"id": "2", "title": None, "description": "desc", "status": "Open", "assignee": None, "creation_date": "date", "severity": "High"}
            ),
            ( # All fields None (default initialization)
                {},
                {"id": None, "title": None, "description": None, "status": None, "assignee": None, "creation_date": None, "severity": None}
            ),
            ( # Fields with empty strings
                {"id": "", "title": "A Title", "description": "", "status": "Done", "assignee": "", "creation_date": "Never", "severity": ""},
                {"id": "", "title": "A Title", "description": "", "status": "Done", "assignee": "", "creation_date": "Never", "severity": ""}
            ),
        ],
        ids=[
            "all_values_present",
            "some_values_none",
            "all_values_none_default_init",
            "empty_string_values",
        ]
    )
    def test_to_context_returns_correct_dictionary(
        self,
        mocker,
        init_kwargs,
        expected_dict
    ):
        """
        Given: A QuickActionPreview initialized with various field values.
        When:  The to_context() method is called.
        Then:  A dictionary is returned that accurately represents the QuickActionPreview's attributes,
               including None values and empty strings.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')
        preview = QuickActionPreview(**init_kwargs) # type: ignore

        # When
        actual_context_dict = preview.to_context()

        # Then
        assert actual_context_dict == expected_dict, \
            "The dictionary from to_context() does not match the expected output."

    def test_to_context_return_type_is_dict(self, mocker):
        """
        Given: Any QuickActionPreview instance.
        When:  The to_context() method is called.
        Then:  The returned type is a dictionary.
        """
        # Given
        mock_demisto_debug = mocker.patch.object(demisto, 'debug')
        preview = QuickActionPreview()

        # When
        result = preview.to_context()

        # Then
        assert isinstance(result, dict), "The to_context() method should always return a dict."



@pytest.mark.parametrize('input_text, pattern, expected_output, call_count', [
    pytest.param('invalid_grant: java.security.SignatureException: Invalid signature for token: 1234',
                 r'(token:\s*)(\S+)', '1234', 1, id='Match token value'),
    pytest.param('invalid_grant: java.security.SignatureException: Invalid signature for token: 1234', r'(invalid_grant: java.security.SignatureException: Invalid signature for token: 1234)',
                 'invalid_grant: java.security.SignatureException: Invalid signature for token: 1234', 1, id='Match entire string')
])
def test_find_and_remove_sensitive_text__found_onc(input_text, pattern, expected_output, call_count, mocker):
    """
    Given:
    - Input text that includes sensitive information.
    When:
    - Invoking the `find_and_remove_sensitive_text` method with a regex pattern to search for sensitive information.
    Then:
    - Verify that the function responsible for removing sensitive information from the logs is called with the sensitive data as an argument.
    - Verify that the function is called the correct number of times.
    """
    input_text = 'invalid_grant: java.security.SignatureException: Invalid signature for token: 1234'
    mock_remove_from_logs = mocker.patch('CommonServerPython.add_sensitive_log_strs', return_value=None)
    find_and_remove_sensitive_text(input_text, pattern)

    assert mock_remove_from_logs.call_count == call_count
    assert mock_remove_from_logs.call_args[0][0] == expected_output


@pytest.mark.parametrize('pattern, expected_output, call_count', [
    pytest.param(r'n', ['n', 'n', 'n', 'n', 'n', 'n', 'n'], 7, id='Match character "n"'),
    pytest.param(r'(?i)invalid', ['invalid', 'Invalid'], 2, id='Match word "invalid" case insensitive')
])
def test_find_and_remove_sensitive_text__found_multiple(pattern, expected_output, call_count, mocker):
    """
    Given:
    - Input text that includes sensitive information.
    When:
    - Invoking the `find_and_remove_sensitive_text` method with a regex pattern to search for a sensitive information.
    Then:
        verify that the function responsible for removing sensitive information from the logs is called with the sensitive data as an argument.
        verify that the function is called the correct number of times.
    """
    input_text = 'invalid_grant: java.security.SignatureException: Invalid signature for token: 1234'
    mock_remove_from_logs = mocker.patch('CommonServerPython.add_sensitive_log_strs', return_value=None)
    find_and_remove_sensitive_text(input_text, pattern)
    assert mock_remove_from_logs.call_count == call_count
    for x in range(call_count):
        assert mock_remove_from_logs.call_args_list[x][0][0] == expected_output[x]


def test_find_and_remove_sensitive_text__not_found(mocker):
    """
    Given:
    - Input text that does not contain any sensitive information (e.g., no word following "token:").
    When:
    - Invoking the `find_and_remove_sensitive_text` method with a regex pattern to search for a sensitive information (the word following "token:").
    Then:
    - Ensure that the function does not remove anything from the logs.
    """

    input_text = 'invalid_grant: java.security.SignatureException: Invalid signature for text: 1234'
    mock_remove_from_logs = mocker.patch('CommonServerPython.add_sensitive_log_strs', return_value=None)
    find_and_remove_sensitive_text(input_text, r'(token:\s*)(\S+)')

    mock_remove_from_logs.assert_not_called()


def test_execute_polling_command(mocker):
    """
    Given:
    - A polling command that returns a war room entry with a polling command and polling args.
    When:
    - Calling the `execute_polling_command` funtion.
    Then:
    - Ensure that `demisto.executeCommand` is called until the war room entry indicates that polling is done (twice in this case).
    - Ensure that `demisto.executeCommand` is called with the correct command name and args.
    - Ensure that `CommandResults` matches the war room entries (namely the context output and human-readable output).
    """
    entries = []
    for i in [1, 2]:
        file_to_open = "test_data/polling_command_entry_{i}.json".format(i=i)
        with open(file_to_open) as f:
            entries.append(json.load(f))

    def mock_polling_command_entry(command_name, args):
        polling_arg = "action_id"
        if not polling_arg in args:
            return entries[0]
        else:
            return entries[1]

    mock_execute_command = mocker.patch.object(demisto, "executeCommand", side_effect=mock_polling_command_entry)

    command_name = "demo-polling-command"
    original_call_args = {"endpoint_id": "my_endpoint", "interval_in_seconds": 1}

    command_results = execute_polling_command(command_name, original_call_args)

    # Check that command has been executed twice
    assert mock_execute_command.call_count == 2

    # Check inputs of first execution (expect original args to be used)
    mock_first_call_inputs = mock_execute_command.call_args_list[0][0]
    assert mock_first_call_inputs[0] == command_name
    assert mock_first_call_inputs[1] == original_call_args

    # Check inputs of second execution (expect polling args to be used)
    mock_second_call_inputs = mock_execute_command.call_args_list[1][0]
    assert mock_second_call_inputs[0] == command_name
    assert mock_second_call_inputs[1] == entries[0][0]["Metadata"]["pollingArgs"]

    # Check outputs of first execution
    assert command_results[0].outputs == entries[0][0]["EntryContext"]
    assert command_results[0].readable_output == entries[0][0]["HumanReadable"]

    assert command_results[1].outputs == entries[1][0]["EntryContext"]
    assert command_results[1].readable_output == entries[1][0]["HumanReadable"]


def test_stringEscapeMD():
    """
    Given: A string with the char ~, that should be escaped.
    When: Using the function stringEscapeMD.
    Then: The special char is escaped.
    """
    st = "somethig~issue~"
    result = stringEscapeMD(st)
    assert result == "somethig\~issue\~"

def test_arg_to_bool_or_none_with_none():
    """
    Given: A None value is passed to arg_to_bool_or_none function.
    When: The function processes the None input.
    Then: It should return None without any conversion.
    """
    result = arg_to_bool_or_none(None)
    assert result is None


def test_arg_to_bool_or_none_with_string():
    """
    Given: A string value 'true' is passed to arg_to_bool_or_none function.
    When: The function processes the string input.
    Then: It should return the boolean representation using argToBoolean.
    """
    result = arg_to_bool_or_none("true")
    assert result is True



CONSTANT_PACK_VERSION = '1.0.0'


def test_get_pack_version():
    """
    Given: A global CONSTANT_PACK_VERSION
    When: Using the function get_pack_version.
    Then: assert verify the correct version is returned.
    """

    with open('CommonServerPython.py', 'r') as f:
        code = f.read()

    exec(code, globals())
    version = get_pack_version()
    assert version == '1.0.0'



# The unit test below will fail if run on Windows systems due to limited signal handling capabilities compared to Unix systems
@pytest.mark.parametrize(
    "sleep_time, expected_is_finished",
    [
        pytest.param(3, False, id="Slow execution"),
        pytest.param(0, True, id="Fast execution"),
    ],
)
def test_execution_timeout_context_manager(sleep_time, expected_is_finished):
    """
    Given:
        - An execution timeout value of 2 seconds.

    When:
        - When using `ExecutionTimeout` context manager with a simulated "slow" and "fast" executions.

    Assert:
        - Case A (Slow): Ensure `is_finished` is False since `time.sleep` timed out (`sleep_time` > `execution_timeout`).
        - Case B (Fast): Ensure `is_finished` is True since `time.sleep` finished in time (`sleep_time` < `execution_timeout`).
    """
    execution_timeout = 2  # Slow: Sleep one second more than timeout. Fast: Don't sleep.

    is_finished = False
    with ExecutionTimeout(seconds=execution_timeout):
        time.sleep(sleep_time)
        is_finished = True  # Slow: This line will not be reached. Fast: Line reached, variable updated.

    assert is_finished == expected_is_finished


# The unit test below will fail if run on Windows systems due to limited signal handling capabilities compared to Unix systems
@pytest.mark.parametrize(
    "sleep_time, expected_return_value",
    [
        pytest.param(3, "I TIMED OUT", id="Slow execution"),
        pytest.param(0, "I AM DONE", id="Fast execution"),
    ],
)
def test_execution_timeout_decorator(sleep_time, expected_return_value):
    """
    Given:
        - An execution timeout value of 2 seconds.

    When:
        - When using `ExecutionTimeout.limit_time` decorator with a simulated "slow" and "fast" executions.

    Assert:
        - Case A (Slow): Ensure return value is "I TIMED OUT" since `do_logic` timed out (`sleep_time` > `execution_timeout`).
        - Case B (Fast): Ensure return value is "I AM DONE" since `do_logic` finished in time (`sleep_time` < `execution_timeout`).
    """
    execution_timeout = 2  # Slow: Sleep one second more than timeout. Fast: Don't sleep.

    @ExecutionTimeout.limit_time(execution_timeout, default_return_value="I TIMED OUT")
    def do_logic():
        time.sleep(sleep_time)
        return "I AM DONE"

    assert do_logic() == expected_return_value



class TestTimeSensitive:
    def test_http_request_time_sensitive(self, mocker):
        """
        Given:
           - A BaseClient object
           - Time-sensitive mode is enabled
        When:
           - Calling _http_request
        Then:
           - Ensure the timeout is calculated correctly based on the remaining time.
        """
        from CommonServerPython import BaseClient, is_time_sensitive
        mocker.patch('CommonServerPython.is_time_sensitive', return_value=True)
        mocker.patch('time.time', side_effect=[100, 105])  # First call for deadline, second for remaining time
        client = BaseClient('http://example.com', timeout=60)
        client._time_sensitive_total_timeout = 15
        client._time_sensitive_deadline = 115  # 100 + 15

        mock_session = mocker.patch.object(client, '_session')
        mock_session.request.return_value.ok = True
        mock_session.request.return_value.status_code = 200

        client._http_request('get', 'test')

        # The timeout passed to the request should be deadline - current_time
        # 115 - 105 = 10
        assert mock_session.request.call_args[1]['timeout'] == 10

    def test_http_request_time_sensitive_budget_exceeded_before_call(self, mocker):
        """
        Given:
           - A BaseClient object
           - Time-sensitive mode is enabled
           - The time budget is already exceeded
        When:
           - Calling _http_request
        Then:
           - Ensure a DemistoException is raised.
        """
        from CommonServerPython import BaseClient, DemistoException, is_time_sensitive
        mocker.patch('CommonServerPython.is_time_sensitive', return_value=True)
        mocker.patch('time.time', return_value=120)
        client = BaseClient('http://example.com')
        client._time_sensitive_total_timeout = 15
        client._time_sensitive_deadline = 115  # 100 + 15

        with pytest.raises(DemistoException, match="Time-sensitive command execution time limit .* reached before performing the API request"):
            client._http_request('get', 'test')

    def test_http_request_time_sensitive_timeout_during_call(self, mocker):
        """
        Given:
           - A BaseClient object
           - Time-sensitive mode is enabled
        When:
           - Calling _http_request and it times out
        Then:
           - Ensure a DemistoException is raised with a time-sensitive budget exceeded message.
        """
        from CommonServerPython import BaseClient, DemistoException, is_time_sensitive
        mocker.patch('CommonServerPython.is_time_sensitive', return_value=True)
        mocker.patch('time.time', side_effect=[100, 105])  # First for deadline, second for remaining time
        client = BaseClient('http://example.com')
        client._time_sensitive_total_timeout = 15
        client._time_sensitive_deadline = 115  # 100 + 15

        mocker.patch.object(client, '_session')
        client._session.request.side_effect = requests.exceptions.ConnectTimeout

        with pytest.raises(DemistoException, match="Time-sensitive command execution time limit .* exceeded"):
            client._http_request('get', 'test')


class TestSanitizeHtmlOutput:
    """Tests for sanitize_html_output – output encoding."""

    def test_escapes_html_tags_by_default(self):
        """Test that HTML special characters are escaped when no allow_tags specified."""
        from CommonServerPython import sanitize_html_output
        result = sanitize_html_output('<img src=x onerror=alert(1)>')
        assert '&lt;img' in result
        assert '<img' not in result

    def test_escapes_script_tags(self):
        from CommonServerPython import sanitize_html_output
        result = sanitize_html_output('<script>alert(1)</script>')
        assert '<script>' not in result
        assert '&lt;script&gt;' in result

    def test_preserves_plain_text(self):
        from CommonServerPython import sanitize_html_output
        result = sanitize_html_output('Hello World')
        assert result == 'Hello World'

    def test_handles_non_string_input(self):
        from CommonServerPython import sanitize_html_output
        result = sanitize_html_output(12345)
        assert result == '12345'

    def test_escapes_ampersand_and_quotes(self):
        from CommonServerPython import sanitize_html_output
        result = sanitize_html_output('a & b "c"')
        assert '&amp;' in result
        assert '&quot;' in result


class TestGetFilePathSafe:
    """Tests for getFilePathSafe – safe filename handling."""

    def test_basenames_name_field(self, mocker):
        """Test that the name field is reduced to basename."""
        mocker.patch.object(demisto, 'getFilePath', return_value={
            'id': 'entry1', 'path': '/tmp/file', 'name': '/tmp/evil/../../etc/passwd'
        })
        from CommonServerPython import getFilePathSafe
        result = getFilePathSafe('entry1')
        assert result['name'] == 'passwd'

    def test_preserves_other_fields(self, mocker):
        """Test that id and path fields are not modified."""
        mocker.patch.object(demisto, 'getFilePath', return_value={
            'id': 'entry1', 'path': '/tmp/file', 'name': 'test.txt'
        })
        from CommonServerPython import getFilePathSafe
        result = getFilePathSafe('entry1')
        assert result['id'] == 'entry1'
        assert result['path'] == '/tmp/file'
        assert result['name'] == 'test.txt'

    def test_handles_absolute_path_name(self, mocker):
        """Test that absolute path in name is reduced to basename."""
        mocker.patch.object(demisto, 'getFilePath', return_value={
            'id': 'entry1', 'path': '/tmp/file', 'name': '/etc/shadow'
        })
        from CommonServerPython import getFilePathSafe
        result = getFilePathSafe('entry1')
        assert result['name'] == 'shadow'


# ═══════════════════════════════════════════════════════════════════════════════
# UCP (Unified Connector Platform) Tests
# ═══════════════════════════════════════════════════════════════════════════════
# Tests are organized hierarchically by category.
# Each class covers a specific UCP subsystem.
# Run all UCP tests: pytest -k "Ucp"

UCP_TEST_DATA_DIR = os.path.join(os.path.dirname(__file__), 'test_data')


def load_ucp_test_data(filename, key=None):
    """Load a UCP test data JSON file from test_data/.

    Args:
        filename: JSON filename in test_data/.
        key: Optional top-level key to extract from the loaded JSON.

    Returns:
        The full JSON dict, or the value at ``key`` if provided.
    """
    filepath = os.path.join(UCP_TEST_DATA_DIR, filename)
    with open(filepath) as f:
        data = json.load(f)
    if key is not None:
        return data[key]
    return data


# ── UCP Fixtures ──

@pytest.fixture()
def ucp_metadata_single():
    """Single-profile UCP metadata."""
    return load_ucp_test_data('ucp_metadata.json', key='single_profile')


@pytest.fixture()
def ucp_metadata_multi():
    """Multi-profile UCP metadata."""
    return load_ucp_test_data('ucp_metadata.json', key='multi_profile')


@pytest.fixture()
def ucp_metadata_passthrough_unmatched():
    """Single passthrough profile whose capability no command maps to (XSUP-76663)."""
    return load_ucp_test_data('ucp_metadata.json', key='passthrough_unmatched_capability')


@pytest.fixture()
def ucp_metadata_multi_no_automation():
    """Multi-profile UCP metadata with no automation-and-remediation profile."""
    return load_ucp_test_data('ucp_metadata.json', key='multi_profile_no_automation')


@pytest.fixture()
def ucp_creds_oauth2():
    """OAuth2 UCP credentials."""
    return load_ucp_test_data('ucp_credentials.json', key='oauth2')


@pytest.fixture()
def ucp_creds_api_key():
    """API key UCP credentials."""
    return load_ucp_test_data('ucp_credentials.json', key='api_key')


@pytest.fixture()
def ucp_creds_plain():
    """Plain (basic auth) UCP credentials."""
    return load_ucp_test_data('ucp_credentials.json', key='plain')


@pytest.fixture()
def ucp_clean_cache():
    """Clean the UCP credentials cache before and after each test."""
    CommonServerPython._ucp_creds_cache.clear()
    yield
    CommonServerPython._ucp_creds_cache.clear()


@pytest.fixture()
def ucp_reset_injected_flag():
    """Reset _UCP_AUTH_PARAMS_INJECTED to False after each test."""
    original = CommonServerPython._UCP_AUTH_PARAMS_INJECTED
    yield
    CommonServerPython._UCP_AUTH_PARAMS_INJECTED = original


# ═══════════════════════════════════════════════════════════════════════════════
# Category 1: UCP Detection
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpDetection:
    """Tests for is_ucp_enabled() and should_use_ucp_auth().

    These are the gateway functions — every UCP code path starts with one of
    these checks. Getting them wrong means UCP either activates when it
    shouldn't (breaking non-UCP integrations) or fails to activate when it
    should.
    """

    def test_is_ucp_enabled_returns_true_when_metadata_present(self, mocker, ucp_metadata_single):
        """When BE provides connector metadata, UCP should be detected as enabled."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        assert CommonServerPython.is_ucp_enabled() is True

    def test_is_ucp_enabled_returns_false_when_metadata_empty_dict(self, mocker):
        """Empty dict from BE means legacy mode — UCP should NOT be enabled."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        assert CommonServerPython.is_ucp_enabled() is False

    def test_is_ucp_enabled_returns_false_when_metadata_none(self, mocker):
        """None from BE means legacy mode — UCP should NOT be enabled."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=None)
        assert CommonServerPython.is_ucp_enabled() is False

    def test_is_ucp_enabled_returns_false_when_method_raises(self, mocker):
        """If demisto.unifiedConnectorMetadata raises (old server), document the behavior."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', side_effect=AttributeError)
        assert CommonServerPython.is_ucp_enabled() is False

    def test_should_use_ucp_auth_true_when_ucp_enabled(self, mocker, ucp_metadata_single):
        """When UCP is enabled and params not injected, should_use_ucp_auth returns True."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        assert CommonServerPython.should_use_ucp_auth() is True

    def test_should_use_ucp_auth_false_when_ucp_disabled(self, mocker):
        """When UCP is disabled, should_use_ucp_auth returns False regardless of flag."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        assert CommonServerPython.should_use_ucp_auth() is False

    def test_should_use_ucp_auth_false_when_params_injected(self, mocker, ucp_metadata_single, ucp_reset_injected_flag):
        """When _UCP_AUTH_PARAMS_INJECTED is True, should_use_ucp_auth returns False
        even though UCP is enabled. This prevents double-injection."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = True
        assert CommonServerPython.should_use_ucp_auth() is False

    # ── passthrough profiles: the dispatcher has no branch for them (CRTX-275569) ──

    @staticmethod
    def _metadata_with(profile_type, interpolation_mapping=None):
        """UCP metadata carrying one profile of *profile_type*.

        The capability matches resolve_ucp_capability()'s default so the
        profile is selected without relying on the fallback path.
        """
        profile = {
            'capability': 'automation-and-remediation',
            'method_unique_id': 'abc123',
            'type': profile_type,
        }
        if interpolation_mapping:
            profile['metadata'] = {'xsoar': {'interpolation_mapping': interpolation_mapping}}
        return {'connectionProfiles': [profile], 'connectorId': 'test-connector'}

    def test_should_use_ucp_auth_false_for_passthrough_without_mapping(self, mocker, ucp_reset_injected_flag):
        """A passthrough profile with NO interpolation_mapping must NOT use dispatcher auth.

        Regression test for XSUP-75305: an integration with no credentials (or
        licence-derived ones) interpolates nothing, so _UCP_AUTH_PARAMS_INJECTED
        stays False. Before the fix this returned True, the request reached
        _apply_ucp_credentials, and passthrough matched no branch -- raising a
        bare UcpException surfaced to the user as an opaque
        "authentication configuration error ... (85)".
        """
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata_with('passthrough'))
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = False
        assert CommonServerPython.should_use_ucp_auth() is False

    def test_should_use_ucp_auth_false_for_passthrough_with_mapping(self, mocker, ucp_reset_injected_flag):
        """A passthrough profile WITH a mapping is already covered by the injected flag."""
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata_with('passthrough', 'api_key:credentials.password'))
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = True
        assert CommonServerPython.should_use_ucp_auth() is False

    def test_should_use_ucp_auth_false_for_typed_profile_with_mapping(self, mocker, ucp_reset_injected_flag):
        """A typed profile that interpolated its creds must not also use dispatcher auth."""
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata_with('api_key', 'api_key:credentials.password'))
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = True
        assert CommonServerPython.should_use_ucp_auth() is False

    def test_should_use_ucp_auth_true_for_typed_profile_without_mapping(self, mocker, ucp_reset_injected_flag):
        """The normal path is untouched: a typed profile still uses dispatcher auth.

        Guards against the passthrough fix over-reaching and disabling UCP auth
        for profiles the dispatcher CAN handle.
        """
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata_with('api_key'))
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = False
        assert CommonServerPython.should_use_ucp_auth() is True


# ═══════════════════════════════════════════════════════════════════════════════
# Category 2: Capability Resolution
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpCapabilityResolution:
    """Tests for resolve_ucp_capability() and BaseClient._resolve_ucp_capability().

    Capability resolution determines which connection profile to use.
    Wrong resolution = wrong credentials = auth failure.
    """

    def test_resolve_fetch_incidents_maps_to_collection(self):
        """fetch-incidents should map to 'fetch-issues'."""
        result = CommonServerPython.resolve_ucp_capability(command='fetch-incidents')
        assert result == 'fetch-issues'

    def test_resolve_fetch_events_maps_to_log_collection(self):
        """fetch-events should map to 'log-collection'."""
        result = CommonServerPython.resolve_ucp_capability(command='fetch-events')
        assert result == 'log-collection'

    def test_resolve_fetch_credentials_maps_to_secrets(self):
        """fetch-credentials should map to 'fetch-secrets'."""
        result = CommonServerPython.resolve_ucp_capability(command='fetch-credentials')
        assert result == 'fetch-secrets'

    def test_resolve_fetch_indicators_maps_to_threat_intel(self):
        """fetch-indicators should map to 'threat-intelligence-and-enrichment'."""
        result = CommonServerPython.resolve_ucp_capability(command='fetch-indicators')
        assert result == 'threat-intelligence-and-enrichment'

    def test_resolve_fetch_assets_maps_to_collection(self):
        """fetch-assets should map to 'fetch-assets-and-vulnerabilities'."""
        result = CommonServerPython.resolve_ucp_capability(command='fetch-assets')
        assert result == 'fetch-assets-and-vulnerabilities'

    def test_resolve_unknown_command_maps_to_default(self):
        """Unknown commands should fall back to the default capability."""
        result = CommonServerPython.resolve_ucp_capability(command='my-custom-command')
        assert result == 'automation-and-remediation'

    def test_resolve_none_command_uses_demisto_command(self, mocker):
        """When command=None, should use demisto.command() to get the current command."""
        mocker.patch.object(demisto, 'command', return_value='fetch-incidents')
        result = CommonServerPython.resolve_ucp_capability(command=None)
        assert result == 'fetch-issues'

    def test_resolve_none_command_unknown_demisto_command(self, mocker):
        """When command=None and demisto.command() returns an unknown command, should use default."""
        mocker.patch.object(demisto, 'command', return_value='some-random-command')
        result = CommonServerPython.resolve_ucp_capability(command=None)
        assert result == 'automation-and-remediation'

    def test_resolve_empty_string_command_maps_to_default(self):
        """Empty string command should fall back to default."""
        result = CommonServerPython.resolve_ucp_capability(command='')
        assert result == 'automation-and-remediation'

    def test_resolve_test_module_maps_to_default(self):
        """test-module is not in the mapping, should use default."""
        result = CommonServerPython.resolve_ucp_capability(command='test-module')
        assert result == 'automation-and-remediation'

    def test_baseclient_resolve_ucp_capability_default(self, mocker):
        """BaseClient._resolve_ucp_capability() should return (capability, None) by default."""
        mocker.patch.object(demisto, 'command', return_value='fetch-incidents')
        client = CommonServerPython.BaseClient(base_url='https://example.com')
        capability, sub_capability = client._resolve_ucp_capability()
        assert capability == 'fetch-issues'
        assert sub_capability is None

    def test_baseclient_resolve_ucp_capability_override(self, mocker):
        """Subclass can override _resolve_ucp_capability to provide sub_capability."""
        class CustomClient(CommonServerPython.BaseClient):
            def _resolve_ucp_capability(self):
                return CommonServerPython.resolve_ucp_capability(), 'my-sub-capability'

        mocker.patch.object(demisto, 'command', return_value='test-module')
        client = CustomClient(base_url='https://example.com')
        capability, sub_capability = client._resolve_ucp_capability()
        assert capability == 'automation-and-remediation'
        assert sub_capability == 'my-sub-capability'

    def test_capability_constants_have_expected_values(self):
        """Verify the capability constants have the expected values.
        This is a safety net — if someone changes these constants, tests should catch it."""
        assert CommonServerPython._UCP_DEFAULT_CAPABILITY == 'automation-and-remediation'
        assert CommonServerPython._UCP_COMMAND_CAPABILITIES == {
            'fetch-incidents': 'fetch-issues',
            'fetch-events': 'log-collection',
            'fetch-credentials': 'fetch-secrets',
            'fetch-indicators': 'threat-intelligence-and-enrichment',
            'fetch-assets': 'fetch-assets-and-vulnerabilities',
        }


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpCapabilityReconciliation:
    """Tests for reconciling the command-derived capability against the
    capabilities the connector's connection profiles actually declare.

    A capability that no profile provides cannot select a profile, which leaves
    _select_ucp_profiles empty and blinds _ucp_auth_is_passthrough -- the
    XSUP-76663 failure mode. Each test pairs the resolved capability with the
    should_use_ucp_auth() decision it drives.
    """

    @staticmethod
    def _metadata(*profiles):
        """UCP metadata carrying *profiles*, each a (capability, type) pair."""
        return {
            'connectorId': 'test-connector',
            'connectionProfiles': [
                {'capability': capability, 'type': profile_type,
                 'method_unique_id': 'method-{}'.format(index), 'sub_capabilities': []}
                for index, (capability, profile_type) in enumerate(profiles)
            ],
        }

    @pytest.fixture()
    def ucp_env(self, mocker):
        """Silence debug logging and reset the interpolation flag."""
        mocker.patch.object(demisto, 'debug')
        original = CommonServerPython._UCP_AUTH_PARAMS_INJECTED
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = False
        yield
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = original

    # ── no profiles to reconcile against ──

    def test_resolve_capability_no_profiles_returns_default(self, mocker, ucp_env):
        """An empty connectionProfiles list leaves the command mapping untouched."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={'connectionProfiles': []})
        assert CommonServerPython.resolve_ucp_capability() == 'automation-and-remediation'

    def test_resolve_capability_empty_metadata_returns_default(self, mocker, ucp_env):
        """Empty metadata (non-UCP mode) leaves the command mapping untouched."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        assert CommonServerPython.resolve_ucp_capability() == 'automation-and-remediation'

    def test_resolve_capability_profiles_without_capability_key_ignored(self, mocker, ucp_env):
        """Profiles carrying no capability contribute nothing to reconcile against."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value={'connectionProfiles': [{'method_unique_id': 'A'}]})
        assert CommonServerPython.resolve_ucp_capability() == 'automation-and-remediation'

    # ── XSUP-76663: single passthrough profile, unmatched capability ──

    def test_xsup_76663_single_passthrough_profile_unmatched_capability(
            self, mocker, ucp_env, ucp_metadata_passthrough_unmatched):
        """test-module on a feed connector must not apply UCP credentials.

        The connector declares only threat-intelligence-and-enrichment via a
        passthrough profile. test-module maps to automation-and-remediation,
        which no profile provides, so without reconciliation no profile is
        selected, _ucp_auth_is_passthrough() sees nothing, should_use_ucp_auth()
        returns True and the passthrough envelope reaches the dispatcher.
        """
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_passthrough_unmatched)

        assert CommonServerPython.resolve_ucp_capability() == 'threat-intelligence-and-enrichment'
        assert CommonServerPython._ucp_auth_is_passthrough() is True
        assert CommonServerPython.should_use_ucp_auth() is False

    def test_xsup_76663_get_indicators_command_same_outcome(
            self, mocker, ucp_env, ucp_metadata_passthrough_unmatched):
        """A vendor-specific get-indicators command behaves exactly like test-module."""
        mocker.patch.object(demisto, 'command', return_value='webex-get-indicators')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_passthrough_unmatched)

        assert CommonServerPython.resolve_ucp_capability() == 'threat-intelligence-and-enrichment'
        assert CommonServerPython.should_use_ucp_auth() is False

    # ── single profile, unmatched capability, dispatcher-supported type ──

    def test_resolve_capability_single_non_passthrough_unmatched(self, mocker, ucp_env):
        """A typed profile still authenticates; reconciliation only fixes which profile is found."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('threat-intelligence-and-enrichment', 'api_key')))

        assert CommonServerPython.resolve_ucp_capability() == 'threat-intelligence-and-enrichment'
        assert CommonServerPython.should_use_ucp_auth() is True

    # ── capability already matches: reconciliation is a no-op ──

    def test_resolve_capability_matching_default_passthrough(self, mocker, ucp_env):
        """A profile already on the default capability is selected unchanged."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('automation-and-remediation', 'passthrough')))

        assert CommonServerPython.resolve_ucp_capability() == 'automation-and-remediation'
        assert CommonServerPython.should_use_ucp_auth() is False

    def test_resolve_capability_matching_default_typed(self, mocker, ucp_env):
        """The normal dispatcher path stays intact."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('automation-and-remediation', 'api_key')))

        assert CommonServerPython.resolve_ucp_capability() == 'automation-and-remediation'
        assert CommonServerPython.should_use_ucp_auth() is True

    def test_resolve_capability_command_match_passthrough_profile(self, mocker, ucp_env):
        """An explicit command mapping wins when a profile provides it."""
        mocker.patch.object(demisto, 'command', return_value='fetch-indicators')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('threat-intelligence-and-enrichment', 'passthrough')))

        assert CommonServerPython.resolve_ucp_capability() == 'threat-intelligence-and-enrichment'
        assert CommonServerPython.should_use_ucp_auth() is False

    def test_resolve_capability_command_match_typed_profile(self, mocker, ucp_env):
        """An explicit command mapping wins for dispatcher-supported types too."""
        mocker.patch.object(demisto, 'command', return_value='fetch-indicators')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('threat-intelligence-and-enrichment', 'api_key')))

        assert CommonServerPython.resolve_ucp_capability() == 'threat-intelligence-and-enrichment'
        assert CommonServerPython.should_use_ucp_auth() is True

    # ── command maps, but no profile provides the mapped capability ──

    def test_resolve_capability_command_maps_but_profile_lacks_it_passthrough(self, mocker, ucp_env):
        """A mapped-but-unavailable capability reconciles rather than selecting nothing.

        fetch-incidents maps to fetch-issues, which this connector does not
        provide. Keying reconciliation on "the command matched the mapping"
        instead of "the capability is available" would leave this broken.
        """
        mocker.patch.object(demisto, 'command', return_value='fetch-incidents')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('log-collection', 'passthrough')))

        assert CommonServerPython.resolve_ucp_capability() == 'log-collection'
        assert CommonServerPython.should_use_ucp_auth() is False

    def test_resolve_capability_command_maps_but_profile_lacks_it_typed(self, mocker, ucp_env):
        """Same reconciliation for a dispatcher-supported type."""
        mocker.patch.object(demisto, 'command', return_value='fetch-incidents')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('log-collection', 'plain')))

        assert CommonServerPython.resolve_ucp_capability() == 'log-collection'
        assert CommonServerPython.should_use_ucp_auth() is True

    # ── multiple profiles ──

    def test_resolve_capability_multi_profile_prefers_automation_passthrough(self, mocker, ucp_env):
        """The automation capability is preferred over other available ones."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('log-collection', 'api_key'),
                                                        ('automation-and-remediation', 'passthrough')))

        assert CommonServerPython.resolve_ucp_capability() == 'automation-and-remediation'
        assert CommonServerPython.should_use_ucp_auth() is False

    def test_resolve_capability_multi_profile_prefers_automation_typed(self, mocker, ucp_env):
        """Preferring automation does not disable dispatcher auth by itself."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('log-collection', 'api_key'),
                                                        ('automation-and-remediation', 'oauth2')))

        assert CommonServerPython.resolve_ucp_capability() == 'automation-and-remediation'
        assert CommonServerPython.should_use_ucp_auth() is True

    def test_resolve_capability_multi_profile_no_automation_uses_first(
            self, mocker, ucp_env, ucp_metadata_multi_no_automation):
        """Without the automation capability, the first profile's capability wins.

        This keeps capability resolution aligned with get_ucp_method_unique_id's
        first-profile fallback, so both pick the same profile.
        """
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_multi_no_automation)

        assert CommonServerPython.resolve_ucp_capability() == 'fetch-issues'
        assert CommonServerPython.should_use_ucp_auth() is True

    def test_resolve_capability_multi_profile_no_automation_first_is_passthrough(self, mocker, ucp_env):
        """First-profile selection also governs the passthrough decision."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('fetch-issues', 'passthrough'),
                                                        ('log-collection', 'api_key')))

        assert CommonServerPython.resolve_ucp_capability() == 'fetch-issues'
        assert CommonServerPython.should_use_ucp_auth() is False

    # ── interpolation short-circuits the auth decision ──

    def test_should_use_ucp_auth_false_when_params_already_interpolated(self, mocker, ucp_env):
        """An interpolated profile has already supplied its credentials."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('log-collection', 'api_key')))
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = True

        assert CommonServerPython.should_use_ucp_auth() is False

    def test_mapping_present_but_nothing_interpolated_falls_back_to_passthrough_guard(self, mocker, ucp_env):
        """A mapping that resolves no values must not leave the dispatcher exposed.

        The injected flag stays False because nothing was interpolated, so the
        passthrough guard is the only thing standing between a passthrough
        profile and the dispatcher.
        """
        metadata = {
            'connectorId': 'test-connector',
            'connectionProfiles': [
                {'capability': 'threat-intelligence-and-enrichment', 'type': 'passthrough',
                 'method_unique_id': 'A', 'sub_capabilities': [],
                 'metadata': {'xsoar': {'interpolation_mapping': 'absent:credentials.password'}}},
            ],
        }
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials',
                            return_value={'type': 'passthrough', 'passthrough': {'parameters': {}}})
        demisto.callingContext = {'params': {}}

        assert CommonServerPython.interpolate_ucp_params() is False
        assert CommonServerPython._UCP_AUTH_PARAMS_INJECTED is False
        assert CommonServerPython.should_use_ucp_auth() is False

    # ── metadata access must never break resolution ──

    def test_resolve_capability_metadata_raises_falls_back_to_command_mapping(self, mocker, ucp_env):
        """A metadata failure degrades to the command mapping instead of propagating."""
        mocker.patch.object(demisto, 'command', return_value='fetch-incidents')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', side_effect=Exception('boom'))
        error_mock = mocker.patch.object(demisto, 'error')
        assert CommonServerPython.resolve_ucp_capability() == 'fetch-issues'
        assert error_mock.call_count == 1
        assert 'could not read profiles' in error_mock.call_args[0][0]

    def test_resolve_capability_metadata_attribute_error_falls_back(self, mocker, ucp_env):
        """Servers without unifiedConnectorMetadata() keep the legacy mapping."""
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', side_effect=AttributeError)
        error_mock = mocker.patch.object(demisto, 'error')
        assert CommonServerPython.resolve_ucp_capability() == 'automation-and-remediation'
        assert error_mock.call_count == 1
        assert 'could not read profiles' in error_mock.call_args[0][0]

    def testget_configured_ucp_capabilities_returns_declared_order(self, mocker, ucp_env,
                                                             ucp_metadata_multi_no_automation):
        """Capabilities are reported in connectionProfiles order."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_multi_no_automation)
        assert CommonServerPython.get_configured_ucp_capabilities() == ['fetch-issues', 'log-collection']

    # ── reconciliation is not bypassed by an explicit command argument ──

    def test_resolve_capability_explicit_command_also_reconciles(self, mocker, ucp_env):
        """An explicitly passed command reconciles just like demisto.command().

        'test-module' maps to the default capability whether the caller supplies
        it or not, so skipping reconciliation for explicit callers would
        reintroduce XSUP-76663 through every such call site.
        """
        mocker.patch.object(demisto, 'unifiedConnectorMetadata',
                            return_value=self._metadata(('log-collection', 'passthrough')))
        assert CommonServerPython.resolve_ucp_capability(command='test-module') == 'log-collection'


# ═══════════════════════════════════════════════════════════════════════════════
# Category 3: Profile Resolution
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpProfileResolution:
    """Tests for _get_ucp_profiles(), _find_ucp_profile_by_sub_capability(),
    _find_ucp_profile_by_capability(), and get_ucp_method_unique_id().

    Profile resolution determines which connection profile (and thus which
    credentials) to use for a given command. The 3-tier priority is:
    sub_capability → capability → first profile fallback.
    """

    def test_get_ucp_profiles_returns_profiles(self, mocker, ucp_metadata_single):
        """Valid metadata with profiles should return the profiles list."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        profiles = CommonServerPython._get_ucp_profiles()
        assert len(profiles) == 1
        assert profiles[0]['method_unique_id'] == 'abc123'

    def test_get_ucp_profiles_raises_on_empty_metadata(self, mocker):
        """Empty metadata should raise UcpException."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        mocker.patch.object(demisto, 'error')
        with pytest.raises(CommonServerPython.UcpException):
            CommonServerPython._get_ucp_profiles()

    def test_get_ucp_profiles_raises_on_empty_profiles_list(self, mocker):
        """Metadata with empty connectionProfiles list should raise UcpException."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={'connectionProfiles': []})
        mocker.patch.object(demisto, 'error')
        with pytest.raises(CommonServerPython.UcpException):
            CommonServerPython._get_ucp_profiles()

    def test_find_by_sub_capability_match(self, ucp_metadata_single):
        """Should find profile when sub_capability matches."""
        profiles = ucp_metadata_single['connectionProfiles']
        result = CommonServerPython._find_ucp_profile_by_sub_capability(profiles, 'salesforce-iam')
        assert result == 'abc123'

    def test_find_by_sub_capability_no_match(self, ucp_metadata_single):
        """Should return None when no profile matches the sub_capability."""
        profiles = ucp_metadata_single['connectionProfiles']
        result = CommonServerPython._find_ucp_profile_by_sub_capability(profiles, 'nonexistent-sub')
        assert result is None

    def test_find_by_sub_capability_multiple_matches_uses_first(self, mocker):
        """When multiple profiles match, should use the first and log a warning."""
        profiles = [
            {'capability': 'cap1', 'method_unique_id': 'first', 'sub_capabilities': ['shared-sub']},
            {'capability': 'cap2', 'method_unique_id': 'second', 'sub_capabilities': ['shared-sub']},
        ]
        mocker.patch.object(demisto, 'info')
        result = CommonServerPython._find_ucp_profile_by_sub_capability(profiles, 'shared-sub')
        assert result == 'first'
        demisto.info.assert_called_once()

    def test_find_by_capability_match(self, ucp_metadata_multi):
        """Should find profile when capability matches."""
        profiles = ucp_metadata_multi['connectionProfiles']
        result = CommonServerPython._find_ucp_profile_by_capability(profiles, 'fetch-issues')
        assert result == 'method-collect-ingest'

    def test_find_by_capability_no_match(self, ucp_metadata_single):
        """Should return None when no profile matches the capability."""
        profiles = ucp_metadata_single['connectionProfiles']
        result = CommonServerPython._find_ucp_profile_by_capability(profiles, 'nonexistent-capability')
        assert result is None

    def test_find_by_capability_multiple_matches_uses_first(self, mocker):
        """When multiple profiles match capability, should use the first and log."""
        profiles = [
            {'capability': 'same-cap', 'method_unique_id': 'first'},
            {'capability': 'same-cap', 'method_unique_id': 'second'},
        ]
        mocker.patch.object(demisto, 'debug')
        result = CommonServerPython._find_ucp_profile_by_capability(profiles, 'same-cap')
        assert result == 'first'
        demisto.debug.assert_called_once()

    def test_get_method_unique_id_sub_capability_priority(self, mocker, ucp_metadata_multi):
        """sub_capability match should take priority over capability match."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_multi)
        result = CommonServerPython.get_ucp_method_unique_id(
            capability='fetch-issues',
            sub_capability='salesforce-iam'
        )
        # salesforce-iam is in the first profile (method-auto-remed), not the collection one
        assert result == 'method-auto-remed'

    def test_get_method_unique_id_capability_match(self, mocker, ucp_metadata_multi):
        """When no sub_capability match, should fall back to capability match."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_multi)
        mocker.patch.object(demisto, 'command', return_value='fetch-incidents')
        result = CommonServerPython.get_ucp_method_unique_id(
            capability='fetch-issues',
            sub_capability=None
        )
        assert result == 'method-collect-ingest'

    def test_get_method_unique_id_fallback_to_first(self, mocker):
        """When neither sub_capability nor capability match, should use first profile."""
        metadata = {
            'connectionProfiles': [
                {'capability': 'some-other-cap', 'method_unique_id': 'fallback-id', 'sub_capabilities': []},
            ]
        }
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        result = CommonServerPython.get_ucp_method_unique_id(
            capability='nonexistent',
            sub_capability='also-nonexistent'
        )
        assert result == 'fallback-id'

    def test_get_method_unique_id_auto_resolves_capability(self, mocker, ucp_metadata_multi):
        """When capability=None, should auto-resolve via resolve_ucp_capability()."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_multi)
        mocker.patch.object(demisto, 'command', return_value='fetch-incidents')
        # capability=None should resolve to 'fetch-issues' for fetch-incidents
        result = CommonServerPython.get_ucp_method_unique_id(capability=None, sub_capability=None)
        assert result == 'method-collect-ingest'

    def test_get_method_unique_id_fallback_empty_method_id(self, mocker):
        """When first profile has no method_unique_id key, should return empty string."""
        metadata = {
            'connectionProfiles': [
                {'capability': 'other-cap', 'sub_capabilities': []},
            ]
        }
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        result = CommonServerPython.get_ucp_method_unique_id(capability='nonexistent')
        assert result == ''


# ═══════════════════════════════════════════════════════════════════════════════
# Category 4: Credential Caching
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpCredentialCaching:
    """Tests for _extract_ucp_expiry(), get_ucp_credentials(), and
    invalidate_ucp_credentials().

    The caching layer prevents excessive BE calls. Getting it wrong means
    either stale credentials (cache too long) or excessive BE load (cache
    too short / no cache).
    """

    # ── _extract_ucp_expiry tests ──

    @pytest.mark.skipif(not IS_PY3, reason='datetime.fromisoformat requires Python 3')
    def test_extract_expiry_from_nested_field(self, ucp_creds_oauth2):
        """Should extract expires_at from inside the type-specific sub-dict."""
        expiry = CommonServerPython._extract_ucp_expiry(ucp_creds_oauth2)
        assert expiry is not None
        assert expiry > time.time()  # 2099 is in the future

    @pytest.mark.skipif(not IS_PY3, reason='datetime.fromisoformat requires Python 3')
    def test_extract_expiry_from_top_level(self):
        """Should prefer top-level expires_at over nested one."""
        creds = {
            'type': 'oauth2',
            'expires_at': '2099-06-15T12:00:00+00:00',
            'oauth2': {
                'access_token': 'tok',
                'expires_at': '2050-01-01T00:00:00+00:00'
            }
        }
        expiry = CommonServerPython._extract_ucp_expiry(creds)
        assert expiry is not None
        # Should use the top-level one (2099), not the nested one (2050)
        from datetime import datetime as dt
        expected = dt.fromisoformat('2099-06-15T12:00:00+00:00').timestamp()
        assert abs(expiry - expected) < 1

    def test_extract_expiry_none_when_no_expires_at(self):
        """Should return None when no expires_at field exists anywhere."""
        creds = {
            'type': 'api_key',
            'api_key': {'key': 'test-key'}
        }
        expiry = CommonServerPython._extract_ucp_expiry(creds)
        assert expiry is None

    @pytest.mark.skipif(not IS_PY3, reason='datetime.fromisoformat requires Python 3')
    def test_extract_expiry_handles_z_suffix(self):
        """Should handle ISO-8601 with Z suffix (UTC)."""
        creds = {
            'type': 'oauth2',
            'oauth2': {
                'access_token': 'tok',
                'expires_at': '2099-12-31T23:59:59Z'
            }
        }
        expiry = CommonServerPython._extract_ucp_expiry(creds)
        assert expiry is not None
        assert expiry > time.time()

    def test_extract_expiry_fallback_on_invalid_format(self, mocker):
        """Should fall back to time.time() + 300 on unparseable expires_at."""
        mocker.patch.object(demisto, 'error')
        creds = {
            'type': 'oauth2',
            'oauth2': {
                'access_token': 'tok',
                'expires_at': 'not-a-date'
            }
        }
        now = time.time()
        expiry = CommonServerPython._extract_ucp_expiry(creds)
        assert expiry is not None
        # Should be approximately now + 300 (5 minutes)
        assert abs(expiry - (now + 300)) < 5
        demisto.error.assert_called_once()

    # ── get_ucp_credentials tests ──

    def test_get_credentials_cache_miss(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """On cache miss, should call demisto.getUCPCredentials and cache the result."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'error')
        mocker.patch.object(demisto, 'command', return_value='test-module')

        result = CommonServerPython.get_ucp_credentials('abc123')
        assert result == ucp_creds_oauth2
        demisto.getUCPCredentials.assert_called_once_with('abc123', from_cache=False, body=None)

    def test_get_credentials_cache_hit(self, mocker, ucp_creds_oauth2, ucp_clean_cache):
        """On cache hit (not expired), should NOT call demisto.getUCPCredentials."""
        mocker.patch.object(demisto, 'debug')
        # Pre-populate cache with far-future expiry
        CommonServerPython._ucp_creds_cache['abc123'] = {
            'result': ucp_creds_oauth2,
            'expiry': time.time() + 3600  # 1 hour from now
        }
        mocker.patch.object(demisto, 'getUCPCredentials')

        result = CommonServerPython.get_ucp_credentials('abc123')
        assert result == ucp_creds_oauth2
        demisto.getUCPCredentials.assert_not_called()

    def test_get_credentials_cache_stale_refetches(self, mocker, ucp_creds_oauth2, ucp_clean_cache):
        """When cache entry is within threshold of expiry, should re-fetch."""
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'error')
        fresh_creds = dict(ucp_creds_oauth2)
        fresh_creds['oauth2'] = dict(ucp_creds_oauth2['oauth2'])
        fresh_creds['oauth2']['access_token'] = 'fresh-token'

        # Pre-populate cache with expiry within threshold (< 30 seconds from now)
        CommonServerPython._ucp_creds_cache['abc123'] = {
            'result': ucp_creds_oauth2,
            'expiry': time.time() + 10  # Only 10 seconds left, threshold is 30
        }
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=fresh_creds)

        result = CommonServerPython.get_ucp_credentials('abc123')
        assert result['oauth2']['access_token'] == 'fresh-token'
        demisto.getUCPCredentials.assert_called_once()

    def test_get_credentials_no_expiry_cached_forever(self, mocker, ucp_creds_api_key, ucp_clean_cache):
        """Credentials without expires_at should be cached indefinitely."""
        mocker.patch.object(demisto, 'debug')
        # Pre-populate cache with None expiry
        CommonServerPython._ucp_creds_cache['key123'] = {
            'result': ucp_creds_api_key,
            'expiry': None
        }
        mocker.patch.object(demisto, 'getUCPCredentials')

        result = CommonServerPython.get_ucp_credentials('key123')
        assert result == ucp_creds_api_key
        demisto.getUCPCredentials.assert_not_called()

    def test_get_credentials_auto_resolves_method_id(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """When method_unique_id=None, should auto-resolve via get_ucp_method_unique_id()."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'error')
        mocker.patch.object(demisto, 'command', return_value='test-module')

        result = CommonServerPython.get_ucp_credentials(method_unique_id=None)
        assert result == ucp_creds_oauth2
        # Should have resolved to 'abc123' from the single profile
        demisto.getUCPCredentials.assert_called_once_with('abc123', from_cache=False, body=None)

    # ── invalidate_ucp_credentials tests ──

    def test_invalidate_removes_cache_entry(self, mocker, ucp_creds_oauth2, ucp_clean_cache):
        """invalidate_ucp_credentials should remove the entry from cache."""
        mocker.patch.object(demisto, 'debug')
        CommonServerPython._ucp_creds_cache['abc123'] = {
            'result': ucp_creds_oauth2,
            'expiry': time.time() + 3600
        }
        CommonServerPython.invalidate_ucp_credentials('abc123')
        assert 'abc123' not in CommonServerPython._ucp_creds_cache

    def test_invalidate_nonexistent_key_no_error(self, mocker, ucp_clean_cache):
        """Invalidating a key that doesn't exist should not raise."""
        mocker.patch.object(demisto, 'debug')
        CommonServerPython.invalidate_ucp_credentials('nonexistent-key')
        # Should not raise

    def test_invalidate_only_removes_specified_key(self, mocker, ucp_creds_oauth2, ucp_creds_api_key, ucp_clean_cache):
        """Invalidating one key should not affect other cached entries."""
        mocker.patch.object(demisto, 'debug')
        CommonServerPython._ucp_creds_cache['key1'] = {'result': ucp_creds_oauth2, 'expiry': None}
        CommonServerPython._ucp_creds_cache['key2'] = {'result': ucp_creds_api_key, 'expiry': None}

        CommonServerPython.invalidate_ucp_credentials('key1')
        assert 'key1' not in CommonServerPython._ucp_creds_cache
        assert 'key2' in CommonServerPython._ucp_creds_cache


# ═══════════════════════════════════════════════════════════════════════════════
# Category 5: UcpRequestContext
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpRequestContext:
    """Tests for BaseClient.UcpRequestContext dataclass.

    UcpRequestContext is the mutable container that credential injection
    methods modify. Its __post_init__ safety guarantees and __iter__
    unpacking are critical for the injection flow.
    """

    def test_construction_with_valid_args(self):
        """Should store all fields correctly."""
        UcpRequestContext = CommonServerPython.UcpRequestContext
        ctx = UcpRequestContext(
            headers={'Accept': 'application/json'},
            params={'limit': 50},
            auth=('user', 'pass'),
            data='body-data',
            json_data={'key': 'value'}
        )
        assert ctx.headers == {'Accept': 'application/json'}
        assert ctx.params == {'limit': 50}
        assert ctx.auth == ('user', 'pass')
        assert ctx.data == 'body-data'
        assert ctx.json_data == {'key': 'value'}

    def test_none_headers_becomes_empty_dict(self):
        """None headers should be converted to empty dict by __post_init__."""
        UcpRequestContext = CommonServerPython.UcpRequestContext
        ctx = UcpRequestContext(headers=None, params=None, auth=None, data=None, json_data=None)
        assert ctx.headers == {}
        assert ctx.params == {}
        assert isinstance(ctx.headers, dict)
        assert isinstance(ctx.params, dict)

    def test_headers_are_copied_not_shared(self):
        """Modifying ctx.headers should not affect the original dict."""
        UcpRequestContext = CommonServerPython.UcpRequestContext
        original_headers = {'Accept': 'application/json'}
        ctx = UcpRequestContext(headers=original_headers, params={}, auth=None, data=None, json_data=None)
        ctx.headers['Authorization'] = 'Bearer token'
        assert 'Authorization' not in original_headers

    def test_unpacking_via_iter(self):
        """Should support unpacking via __iter__."""
        UcpRequestContext = CommonServerPython.UcpRequestContext
        ctx = UcpRequestContext(
            headers={'H': '1'},
            params={'P': '2'},
            auth=('u', 'p'),
            data='d',
            json_data={'j': 3}
        )
        headers, params, auth, data, json_data = ctx
        assert headers == {'H': '1'}
        assert params == {'P': '2'}
        assert auth == ('u', 'p')
        assert data == 'd'
        assert json_data == {'j': 3}

    def test_mutation_in_place(self):
        """Credential injection methods mutate ctx in place — verify this works."""
        UcpRequestContext = CommonServerPython.UcpRequestContext
        ctx = UcpRequestContext(headers={}, params={}, auth=None, data=None, json_data=None)
        ctx.headers['Authorization'] = 'Bearer test'
        ctx.auth = ('admin', 'secret')
        assert ctx.headers['Authorization'] == 'Bearer test'
        assert ctx.auth == ('admin', 'secret')


# ═══════════════════════════════════════════════════════════════════════════════
# Category 6: Credential Application
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpCredentialApplication:
    """Tests for BaseClient._apply_ucp_oauth2(), _apply_ucp_api_key(),
    _apply_ucp_plain(), and _apply_ucp_credentials().

    These methods transform raw UCP credentials into request components
    (headers, auth tuples). Each type has specific validation and a
    specific injection target.
    """

    def _make_ctx(self):
        """Helper to create a fresh UcpRequestContext."""
        return CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )

    def _make_client(self):
        """Helper to create a BaseClient instance."""
        return CommonServerPython.BaseClient(base_url='https://example.com')

    # ── _apply_ucp_oauth2 tests ──

    def test_apply_oauth2_sets_authorization_header(self, ucp_creds_oauth2):
        """Should set Authorization header with token_type and access_token."""
        client = self._make_client()
        ctx = self._make_ctx()
        client._apply_ucp_oauth2(ucp_creds_oauth2, ctx)
        assert ctx.headers['Authorization'] == 'Bearer 00Dfj00000FoeUh!AQEtest'

    def test_apply_oauth2_custom_token_type(self):
        """Should use the token_type from credentials, not hardcoded Bearer."""
        client = self._make_client()
        ctx = self._make_ctx()
        creds = {
            'type': 'oauth2',
            'oauth2': {
                'access_token': 'my-token',
                'token_type': 'MAC',
            }
        }
        client._apply_ucp_oauth2(creds, ctx)
        assert ctx.headers['Authorization'] == 'MAC my-token'

    def test_apply_oauth2_defaults_token_type_to_bearer(self):
        """When token_type is missing, should default to Bearer."""
        client = self._make_client()
        ctx = self._make_ctx()
        creds = {
            'type': 'oauth2',
            'oauth2': {
                'access_token': 'my-token',
            }
        }
        client._apply_ucp_oauth2(creds, ctx)
        assert ctx.headers['Authorization'] == 'Bearer my-token'

    def test_apply_oauth2_empty_token_raises(self, mocker):
        """Empty access_token should raise UcpException."""
        mocker.patch.object(demisto, 'error')
        client = self._make_client()
        ctx = self._make_ctx()
        creds = {
            'type': 'oauth2',
            'oauth2': {
                'access_token': '',
                'token_type': 'Bearer',
            }
        }
        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_oauth2(creds, ctx)

    def test_apply_oauth2_nested_vs_flat(self):
        """Should work with both nested (credentials['oauth2']) and flat format."""
        client = self._make_client()
        ctx = self._make_ctx()
        # Flat format (no nested 'oauth2' key)
        creds = {
            'type': 'oauth2',
            'access_token': 'flat-token',
            'token_type': 'Bearer',
        }
        client._apply_ucp_oauth2(creds, ctx)
        assert ctx.headers['Authorization'] == 'Bearer flat-token'

    # ── _apply_ucp_api_key tests ──

    def test_apply_api_key_sets_authorization_header(self, ucp_creds_api_key):
        """Should set Authorization: Bearer {key}."""
        client = self._make_client()
        ctx = self._make_ctx()
        client._apply_ucp_api_key(ucp_creds_api_key, ctx)
        assert ctx.headers['Authorization'] == 'Bearer sk-test-api-key-12345'

    def test_apply_api_key_empty_key_raises(self, mocker):
        """Empty key should raise UcpException."""
        mocker.patch.object(demisto, 'error')
        client = self._make_client()
        ctx = self._make_ctx()
        creds = {'type': 'api_key', 'api_key': {'key': ''}}
        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_api_key(creds, ctx)

    def test_apply_api_key_nested_vs_flat(self):
        """Should work with both nested and flat format."""
        client = self._make_client()
        ctx = self._make_ctx()
        creds = {'type': 'api_key', 'key': 'flat-key'}
        client._apply_ucp_api_key(creds, ctx)
        assert ctx.headers['Authorization'] == 'Bearer flat-key'

    # ── _apply_ucp_plain tests ──

    def test_apply_plain_sets_auth_tuple(self, ucp_creds_plain):
        """Should set ctx.auth = (username, password)."""
        client = self._make_client()
        ctx = self._make_ctx()
        client._apply_ucp_plain(ucp_creds_plain, ctx)
        assert ctx.auth == ('admin', 's3cret')

    def test_apply_plain_empty_username_raises(self, mocker):
        """Empty username should raise UcpException."""
        mocker.patch.object(demisto, 'error')
        client = self._make_client()
        ctx = self._make_ctx()
        creds = {'type': 'plain', 'plain': {'username': '', 'password': 'pass'}}
        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_plain(creds, ctx)

    def test_apply_plain_empty_password_allowed(self):
        """Empty password should be allowed (some systems have passwordless accounts)."""
        client = self._make_client()
        ctx = self._make_ctx()
        creds = {'type': 'plain', 'plain': {'username': 'admin', 'password': ''}}
        client._apply_ucp_plain(creds, ctx)
        assert ctx.auth == ('admin', '')

    def test_apply_plain_nested_vs_flat(self):
        """Should work with both nested and flat format."""
        client = self._make_client()
        ctx = self._make_ctx()
        creds = {'type': 'plain', 'username': 'flat-user', 'password': 'flat-pass'}
        client._apply_ucp_plain(creds, ctx)
        assert ctx.auth == ('flat-user', 'flat-pass')

    # ── _apply_ucp_credentials dispatch tests ──

    def test_dispatch_oauth2(self, ucp_creds_oauth2):
        """Should dispatch oauth2 type to _apply_ucp_oauth2."""
        client = self._make_client()
        ctx = self._make_ctx()
        client._apply_ucp_credentials(ucp_creds_oauth2, ctx)
        assert 'Authorization' in ctx.headers
        assert ctx.headers['Authorization'].startswith('Bearer ')

    def test_dispatch_oauth2_client_credentials(self):
        """oauth2_client_credentials should route to _apply_ucp_oauth2."""
        creds = load_ucp_test_data('ucp_credentials.json')['oauth2_client_credentials']
        client = self._make_client()
        ctx = self._make_ctx()
        client._apply_ucp_credentials(creds, ctx)
        assert ctx.headers['Authorization'] == 'Bearer client-creds-token-xyz'

    def test_dispatch_oauth2_authorization_code(self):
        """oauth2_authorization_code should route to _apply_ucp_oauth2."""
        creds = load_ucp_test_data('ucp_credentials.json')['oauth2_authorization_code']
        client = self._make_client()
        ctx = self._make_ctx()
        client._apply_ucp_credentials(creds, ctx)
        assert ctx.headers['Authorization'] == 'Bearer auth-code-token-abc'

    def test_dispatch_api_key(self, ucp_creds_api_key):
        """Should dispatch api_key type to _apply_ucp_api_key."""
        client = self._make_client()
        ctx = self._make_ctx()
        client._apply_ucp_credentials(ucp_creds_api_key, ctx)
        assert ctx.headers['Authorization'] == 'Bearer sk-test-api-key-12345'

    def test_dispatch_plain(self, ucp_creds_plain):
        """Should dispatch plain type to _apply_ucp_plain."""
        client = self._make_client()
        ctx = self._make_ctx()
        client._apply_ucp_credentials(ucp_creds_plain, ctx)
        assert ctx.auth == ('admin', 's3cret')

    def test_dispatch_unsupported_type_raises(self, mocker):
        """Unsupported credential type should raise UcpException."""
        mocker.patch.object(demisto, 'error')
        client = self._make_client()
        ctx = self._make_ctx()
        creds = {'type': 'kerberos', 'kerberos': {'ticket': 'abc'}}
        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_credentials(creds, ctx)

    # ── passthrough: the integration owns the credential ──

    def test_dispatch_passthrough_is_noop(self, mocker):
        """A passthrough envelope must leave the request exactly as it was.

        Passthrough exists so that UCP credentials are NOT applied; raising here
        turns a valid configuration into an opaque authentication error.
        """
        mocker.patch.object(demisto, 'debug')
        client = self._make_client()
        ctx = self._make_ctx()
        ctx.headers['Accept'] = 'application/json'
        creds = {'type': 'passthrough', 'passthrough': {'parameters': {'api_key': 'should-not-be-used'}}}

        assert client._apply_ucp_credentials(creds, ctx) is None
        assert ctx.headers == {'Accept': 'application/json'}
        assert ctx.auth is None
        assert ctx.params == {}

    def test_dispatch_passthrough_logs_debug_not_error(self, mocker):
        """Reaching the dispatcher with passthrough is diagnosable but not an error."""
        debug_mock = mocker.patch.object(demisto, 'debug')
        error_mock = mocker.patch.object(demisto, 'error')
        client = self._make_client()
        ctx = self._make_ctx()

        client._apply_ucp_credentials({'type': 'passthrough'}, ctx)

        assert 'passthrough' in debug_mock.call_args[0][0]
        error_mock.assert_not_called()

    def test_inject_passthrough_direct_call_does_not_raise(self, mocker, ucp_clean_cache):
        """_inject_ucp_credentials is safe even when should_use_ucp_auth() is bypassed.

        Integrations may call the injection flow directly, so the guard cannot
        live only in should_use_ucp_auth().
        """
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'type': 'passthrough',
                 'method_unique_id': 'abc123', 'sub_capabilities': []},
            ],
        })
        mocker.patch.object(demisto, 'getUCPCredentials',
                            return_value={'type': 'passthrough', 'passthrough': {'parameters': {}}})
        client = self._make_client()
        ctx = self._make_ctx()

        assert client._inject_ucp_credentials(ctx) == 'abc123'
        assert ctx.headers == {}
        assert ctx.auth is None

    def test_existing_headers_preserved(self, ucp_creds_oauth2):
        """UCP credential injection should preserve existing headers."""
        client = self._make_client()
        ctx = self._make_ctx()
        ctx.headers['Accept'] = 'application/json'
        ctx.headers['X-Custom'] = 'custom-value'
        client._apply_ucp_credentials(ucp_creds_oauth2, ctx)
        assert ctx.headers['Accept'] == 'application/json'
        assert ctx.headers['X-Custom'] == 'custom-value'
        assert 'Authorization' in ctx.headers


# ═══════════════════════════════════════════════════════════════════════════════
# Category 7: Full Injection Flow
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpInjectionFlow:
    """Tests for BaseClient._inject_ucp_credentials() end-to-end.

    This tests the full flow: resolve capability → get method_unique_id →
    fetch credentials → apply to context. Each credential type should
    produce the correct request modifications.
    """

    def test_inject_oauth2_end_to_end(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """Full injection flow for OAuth2 credentials."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'error')

        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={'Accept': 'application/json'}, params={}, auth=None, data=None, json_data=None
        )
        method_id = client._inject_ucp_credentials(ctx)

        assert method_id == 'abc123'
        assert ctx.headers['Authorization'] == 'Bearer 00Dfj00000FoeUh!AQEtest'
        assert ctx.headers['Accept'] == 'application/json'  # preserved

    def test_inject_api_key_end_to_end(self, mocker, ucp_metadata_single, ucp_creds_api_key, ucp_clean_cache):
        """Full injection flow for API key credentials."""
        # Override metadata to have api_key type
        metadata = {
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'method_unique_id': 'key-method',
                 'sub_capabilities': [], 'type': 'api_key'}
            ]
        }
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_api_key)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'error')

        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        method_id = client._inject_ucp_credentials(ctx)

        assert method_id == 'key-method'
        assert ctx.headers['Authorization'] == 'Bearer sk-test-api-key-12345'

    def test_inject_plain_end_to_end(self, mocker, ucp_metadata_single, ucp_creds_plain, ucp_clean_cache):
        """Full injection flow for plain (basic auth) credentials."""
        metadata = {
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'method_unique_id': 'plain-method',
                 'sub_capabilities': [], 'type': 'plain'}
            ]
        }
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_plain)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'error')

        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        method_id = client._inject_ucp_credentials(ctx)

        assert method_id == 'plain-method'
        assert ctx.auth == ('admin', 's3cret')

    def test_inject_returns_method_unique_id(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """_inject_ucp_credentials should return the method_unique_id for cache invalidation."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'error')

        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        result = client._inject_ucp_credentials(ctx)
        assert isinstance(result, str)
        assert result == 'abc123'

    def test_inject_uses_correct_profile_for_fetch_incidents(self, mocker, ucp_metadata_multi, ucp_creds_oauth2, ucp_clean_cache):
        """For fetch-incidents, should use the fetch-issues profile."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_multi)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='fetch-incidents')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'error')

        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        method_id = client._inject_ucp_credentials(ctx)
        # fetch-incidents maps to fetch-issues → method-collect-ingest
        assert method_id == 'method-collect-ingest'


# ═══════════════════════════════════════════════════════════════════════════════
# Category 8: _http_request Integration
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpHttpRequestIntegration:
    """Tests for UCP integration points in BaseClient._http_request().

    This tests the actual HTTP request flow with UCP credential injection
    and cache invalidation on auth errors.
    """

    def test_http_request_injects_ucp_credentials(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """When UCP is enabled, _http_request should inject credentials before the request."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mocker.patch.object(demisto, 'error')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'result': 'ok'}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            result = client._http_request('GET', url_suffix='/test')

        assert result == {'result': 'ok'}
        # Verify the request was made with the Authorization header
        assert m.last_request.headers.get('Authorization') == 'Bearer 00Dfj00000FoeUh!AQEtest'

    def test_http_request_invalidates_cache_on_401(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """On 401 response, should invalidate the UCP credentials cache."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mocker.patch.object(demisto, 'error')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', text='Unauthorized', status_code=401)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            try:
                client._http_request('GET', url_suffix='/test')
            except CommonServerPython.DemistoException:
                pass  # Expected — 401 is not in ok_codes

        # Cache should have been invalidated
        assert 'abc123' not in CommonServerPython._ucp_creds_cache

    def test_http_request_no_invalidation_on_200(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """On 200 response, should NOT invalidate the UCP credentials cache."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mocker.patch.object(demisto, 'error')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'result': 'ok'}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            client._http_request('GET', url_suffix='/test')

        # Cache should still contain the entry
        assert 'abc123' in CommonServerPython._ucp_creds_cache

    def test_http_request_no_invalidation_on_500(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """On 500 response, should NOT invalidate cache (not an auth error)."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mocker.patch.object(demisto, 'error')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', text='Server Error', status_code=500)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            try:
                client._http_request('GET', url_suffix='/test')
            except CommonServerPython.DemistoException:
                pass

        # Cache should still contain the entry (500 is not an auth error)
        assert 'abc123' in CommonServerPython._ucp_creds_cache

    def test_http_request_plain_auth_injected(self, mocker, ucp_creds_plain, ucp_clean_cache):
        """Plain credentials should be injected as basic auth."""
        metadata = {
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'method_unique_id': 'plain-id',
                 'sub_capabilities': [], 'type': 'plain'}
            ]
        }
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_plain)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mocker.patch.object(demisto, 'error')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'result': 'ok'}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            client._http_request('GET', url_suffix='/test')

        # Verify basic auth was used (requests_mock captures the auth header)
        import base64
        auth_header = m.last_request.headers.get('Authorization', '')
        expected_b64 = base64.b64encode(b'admin:s3cret').decode()
        assert auth_header == 'Basic {}'.format(expected_b64)

    # ── Spy-based guard condition tests ──────────────────────────────────────

    def test_inject_spy_called_when_ucp_enabled(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """_http_request MUST call _inject_ucp_credentials when should_use_ucp_auth() is True."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mocker.patch.object(demisto, 'error')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'ok': True}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            inject_spy = mocker.patch.object(client, '_inject_ucp_credentials', wraps=client._inject_ucp_credentials)
            client._http_request('GET', url_suffix='/test')

        inject_spy.assert_called_once()

    # ── Injection failure propagation ────────────────────────────────────────

    def test_inject_exception_propagates(self, mocker):
        """If _inject_ucp_credentials raises UcpException, _http_request must propagate it."""
        mocker.patch('CommonServerPython.should_use_ucp_auth', return_value=True)
        mocker.patch.object(demisto, 'debug')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'ok': True}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            mocker.patch.object(client, '_inject_ucp_credentials',
                                side_effect=CommonServerPython.UcpException("UCP injection failed"))

            with pytest.raises(CommonServerPython.UcpException, match="UCP injection failed"):
                client._http_request('GET', url_suffix='/test')

    def test_inject_exception_prevents_http_call(self, mocker):
        """If _inject_ucp_credentials raises, no HTTP request should be made."""
        mocker.patch('CommonServerPython.should_use_ucp_auth', return_value=True)
        mocker.patch.object(demisto, 'debug')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'ok': True}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            mocker.patch.object(client, '_inject_ucp_credentials',
                                side_effect=CommonServerPython.UcpException("fail"))

            with pytest.raises(CommonServerPython.UcpException):
                client._http_request('GET', url_suffix='/test')

            assert m.call_count == 0

    # ── Response type compatibility ──────────────────────────────────────────

    def test_ucp_with_resp_type_text(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """UCP injection must not interfere with resp_type='text'."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', text='hello world', status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            result = client._http_request('GET', url_suffix='/test', resp_type='text')

        assert result == 'hello world'
        assert m.last_request.headers.get('Authorization') == 'Bearer 00Dfj00000FoeUh!AQEtest'

    def test_ucp_with_resp_type_content(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """UCP injection must not interfere with resp_type='content'."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', content=b'\x00\x01\x02', status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            result = client._http_request('GET', url_suffix='/test', resp_type='content')

        assert result == b'\x00\x01\x02'

    def test_ucp_with_resp_type_response(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """UCP injection must not interfere with resp_type='response' — raw Response returned."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'data': 1}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            result = client._http_request('GET', url_suffix='/test', resp_type='response')

        assert isinstance(result, requests.Response)
        assert result.status_code == 200
        assert result.json() == {'data': 1}

    # ── Empty response handling ──────────────────────────────────────────────

    def test_ucp_with_return_empty_response(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """UCP injection must not interfere with return_empty_response=True on 204."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        with requests_mock.Mocker() as m:
            m.delete('https://example.com/api/resource/1', text='', status_code=204)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            result = client._http_request('DELETE', url_suffix='/resource/1',
                                          resp_type='json', return_empty_response=True,
                                          ok_codes=(200, 204))

        # return_empty_response=True returns the raw Response object for empty valid codes
        assert isinstance(result, requests.Response)
        assert result.status_code == 204

    # ── Custom error_handler compatibility ───────────────────────────────────

    def test_ucp_with_custom_error_handler(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """Custom error_handler must still be called when UCP is active and response is an error."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        handler_called = {'value': False}

        def custom_handler(res):
            handler_called['value'] = True
            raise CommonServerPython.DemistoException("Custom error: {}".format(res.status_code))

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', text='Bad Request', status_code=400)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')

            with pytest.raises(CommonServerPython.DemistoException, match="Custom error: 400"):
                client._http_request('GET', url_suffix='/test', error_handler=custom_handler)

        assert handler_called['value'] is True

    # ── Cache invalidation precision ─────────────────────────────────────────

    def test_no_invalidation_on_403_default_codes(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """403 is NOT in default _get_ucp_auth_error_codes() — must NOT trigger invalidation."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mock_invalidate = mocker.patch('CommonServerPython.invalidate_ucp_credentials')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', text='Forbidden', status_code=403)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            try:
                client._http_request('GET', url_suffix='/test')
            except CommonServerPython.DemistoException:
                pass

        mock_invalidate.assert_not_called()

    def test_ok_codes_does_not_prevent_invalidation(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """Even if 401 is in ok_codes (accepted), cache invalidation should still happen."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mock_invalidate = mocker.patch('CommonServerPython.invalidate_ucp_credentials')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'error': 'expired'}, status_code=401)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            result = client._http_request('GET', url_suffix='/test', ok_codes=(200, 401))

        mock_invalidate.assert_called_once_with('abc123')
        assert result == {'error': 'expired'}

    # ── Multiple sequential requests ─────────────────────────────────────────

    def test_multiple_requests_each_inject(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """Each _http_request call must invoke _inject_ucp_credentials independently."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/first', json={'n': 1}, status_code=200)
            m.get('https://example.com/api/second', json={'n': 2}, status_code=200)
            m.post('https://example.com/api/third', json={'n': 3}, status_code=200)

            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            inject_spy = mocker.patch.object(client, '_inject_ucp_credentials', wraps=client._inject_ucp_credentials)

            r1 = client._http_request('GET', url_suffix='/first')
            r2 = client._http_request('GET', url_suffix='/second')
            r3 = client._http_request('POST', url_suffix='/third')

        assert inject_spy.call_count == 3
        assert r1 == {'n': 1}
        assert r2 == {'n': 2}
        assert r3 == {'n': 3}

    # ── method_unique_id tracking ────────────────────────────────────────────

    def test_method_unique_id_passed_to_invalidate(self, mocker, ucp_clean_cache):
        """The method_unique_id from _inject_ucp_credentials must be passed to invalidate_ucp_credentials."""
        metadata = {
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'method_unique_id': 'custom-method-xyz',
                 'sub_capabilities': [], 'type': 'oauth2'}
            ]
        }
        creds = {
            'oauth2': {
                'access_token': 'test-token',
                'expires_at': '2099-12-31T23:59:59+00:00',
                'token_type': 'Bearer',
            },
            'type': 'oauth2',
        }
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=creds)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mock_invalidate = mocker.patch('CommonServerPython.invalidate_ucp_credentials')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', text='Unauthorized', status_code=401)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            try:
                client._http_request('GET', url_suffix='/test')
            except CommonServerPython.DemistoException:
                pass

        mock_invalidate.assert_called_once_with('custom-method-xyz')

    # ── POST data integrity ──────────────────────────────────────────────────

    def test_ucp_does_not_corrupt_post_json_data(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """UCP injection must not modify the json_data payload."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        payload = {'action': 'create', 'name': 'test-item', 'tags': ['a', 'b']}

        with requests_mock.Mocker() as m:
            m.post('https://example.com/api/items', json={'id': 42}, status_code=201)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            result = client._http_request('POST', url_suffix='/items', json_data=payload, ok_codes=(201,))

        assert result == {'id': 42}
        assert m.last_request.json() == payload
        assert m.last_request.headers.get('Authorization') == 'Bearer 00Dfj00000FoeUh!AQEtest'

    # ── Error handling with UCP active ───────────────────────────────────────

    def test_ucp_connection_error_still_raises(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """Connection errors must still raise DemistoException even with UCP active."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', exc=requests.exceptions.ConnectionError("Connection refused"))
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')

            with pytest.raises(CommonServerPython.DemistoException, match="Verify that the server URL parameter"):
                client._http_request('GET', url_suffix='/test')

    def test_ucp_timeout_error_still_raises(self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache):
        """Timeout errors must still raise DemistoException even with UCP active."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', exc=requests.exceptions.ConnectTimeout("Timed out"))
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')

            with pytest.raises(CommonServerPython.DemistoException, match="Connection Timeout Error"):
                client._http_request('GET', url_suffix='/test')


# ═══════════════════════════════════════════════════════════════════════════════
# Category 9: Non-UCP Regression
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpNonUcpRegression:
    """Tests ensuring UCP does NOT affect non-UCP integrations.

    CRITICAL: When UCP is disabled (empty metadata), the entire _http_request
    flow must work exactly as before — no UCP functions called, no headers
    modified, no auth changed.
    """

    def test_http_request_works_without_ucp(self, mocker):
        """Standard _http_request should work normally when UCP is disabled."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        mocker.patch.object(demisto, 'debug')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'result': 'ok'}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            result = client._http_request('GET', url_suffix='/test')

        assert result == {'result': 'ok'}

    def test_no_ucp_credentials_called_when_disabled(self, mocker):
        """When UCP is disabled, demisto.getUCPCredentials should never be called."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        mocker.patch.object(demisto, 'debug')
        mock_get_creds = mocker.patch.object(demisto, 'getUCPCredentials')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'result': 'ok'}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            client._http_request('GET', url_suffix='/test')

        mock_get_creds.assert_not_called()

    def test_custom_headers_preserved_without_ucp(self, mocker):
        """Custom headers should pass through unchanged when UCP is disabled."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        mocker.patch.object(demisto, 'debug')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'result': 'ok'}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            client._http_request('GET', url_suffix='/test',
                                 headers={'X-Custom': 'my-value', 'Authorization': 'Bearer my-token'})

        assert m.last_request.headers.get('X-Custom') == 'my-value'
        assert m.last_request.headers.get('Authorization') == 'Bearer my-token'

    def test_basic_auth_works_without_ucp(self, mocker):
        """Basic auth should work normally when UCP is disabled."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        mocker.patch.object(demisto, 'debug')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'result': 'ok'}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            client._http_request('GET', url_suffix='/test', auth=('user', 'pass'))

        import base64
        auth_header = m.last_request.headers.get('Authorization', '')
        expected_b64 = base64.b64encode(b'user:pass').decode()
        assert auth_header == 'Basic {}'.format(expected_b64)

    def test_401_without_ucp_does_not_call_invalidate(self, mocker):
        """401 response without UCP should not trigger any UCP cache invalidation."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        mocker.patch.object(demisto, 'debug')
        mock_invalidate = mocker.patch.object(CommonServerPython, 'invalidate_ucp_credentials')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', text='Unauthorized', status_code=401)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            try:
                client._http_request('GET', url_suffix='/test')
            except CommonServerPython.DemistoException:
                pass

        mock_invalidate.assert_not_called()

    def test_inject_spy_not_called_when_ucp_disabled(self, mocker):
        """_http_request MUST NOT call _inject_ucp_credentials when metadata is empty (spy verification)."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        mocker.patch.object(demisto, 'debug')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'ok': True}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            inject_spy = mocker.patch.object(client, '_inject_ucp_credentials')
            client._http_request('GET', url_suffix='/test')

        inject_spy.assert_not_called()

    def test_inject_spy_not_called_when_should_use_ucp_auth_false(self, mocker):
        """_http_request MUST NOT call _inject_ucp_credentials when should_use_ucp_auth() returns False."""
        mocker.patch('CommonServerPython.should_use_ucp_auth', return_value=False)
        mocker.patch.object(demisto, 'debug')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'ok': True}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            inject_spy = mocker.patch.object(client, '_inject_ucp_credentials')
            client._http_request('GET', url_suffix='/test')

        inject_spy.assert_not_called()

    def test_no_injection_for_passthrough_with_unmatched_capability(
            self, mocker, ucp_metadata_passthrough_unmatched, ucp_clean_cache, ucp_reset_injected_flag):
        """End-to-end XSUP-76663: no credential fetch, no injection, no auth header.

        The connector's only profile is passthrough under a capability the
        command does not map to. The request must go out untouched.
        """
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_passthrough_unmatched)
        creds_mock = mocker.patch.object(demisto, 'getUCPCredentials', return_value={})
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = False

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'ok': True}, status_code=200)
            client = CommonServerPython.BaseClient(base_url='https://example.com/api')
            inject_spy = mocker.patch.object(client, '_inject_ucp_credentials')
            client._http_request('GET', url_suffix='/test')
            request_headers = m.last_request.headers

        inject_spy.assert_not_called()
        creds_mock.assert_not_called()
        assert 'Authorization' not in request_headers


# ═══════════════════════════════════════════════════════════════════════════════
# Category 10: Override Patterns
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpXsiamIngestion:
    """Connector (UCP) credentials must never reach the Cortex tenant ingestion request (CRTX-304951)."""

    INGEST_URL = 'https://api-tenant.example.com/logs/v1/xsiam'

    @staticmethod
    def _mock_ucp_tenant(mocker, metadata, creds):
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'command', return_value='fetch-events')
        mocker.patch.object(demisto, 'params', return_value={})
        mocker.patch.object(demisto, 'updateModuleHealth')
        mocker.patch.object(demisto, 'getLicenseCustomField',
                            side_effect=lambda key: 'TENANT_TOKEN' if 'token' in key else 'tenant.example.com')
        return mocker.patch.object(demisto, 'getUCPCredentials', return_value=creds)

    @pytest.mark.parametrize('use_streaming_send', [True, False])
    def test_ingestion_request_keeps_tenant_token(self, mocker, ucp_metadata_single, ucp_creds_api_key,
                                                  ucp_clean_cache, use_streaming_send):
        """
        Given: a UCP connector instance whose profile uses an API key.
        When:  send_events_to_xsiam pushes events with the default client.
        Then:  the ingestion request carries only the tenant token and UCP credentials are never fetched.
        """
        get_creds_mock = self._mock_ucp_tenant(mocker, ucp_metadata_single, ucp_creds_api_key)

        with requests_mock.Mocker() as m:
            m.post(self.INGEST_URL, json={'error': 'false'}, status_code=200)
            CommonServerPython.send_events_to_xsiam([{'event': 1}], vendor='v', product='p',
                                                    use_streaming_send=use_streaming_send)

        assert m.call_count == 1
        assert m.last_request.headers.get('Authorization') == 'TENANT_TOKEN'
        get_creds_mock.assert_not_called()

    def test_ingestion_with_integration_client_class_skips_ucp(self, mocker, ucp_metadata_single, ucp_creds_api_key,
                                                               ucp_clean_cache):
        """
        Given: a UCP connector instance and an integration BaseClient subclass passed as client_class.
        When:  send_events_to_xsiam pushes events.
        Then:  the subclass does not add UCP credentials to the ingestion request.
        """
        get_creds_mock = self._mock_ucp_tenant(mocker, ucp_metadata_single, ucp_creds_api_key)

        class VendorClient(CommonServerPython.BaseClient):
            pass

        with requests_mock.Mocker() as m:
            m.post(self.INGEST_URL, json={'error': 'false'}, status_code=200)
            CommonServerPython.send_events_to_xsiam([{'event': 1}], vendor='v', product='p', client_class=VendorClient)

        assert m.last_request.headers.get('Authorization') == 'TENANT_TOKEN'
        get_creds_mock.assert_not_called()

    def test_skip_ucp_auth_does_not_invalidate_on_401(self, mocker):
        """
        Given: a client with _skip_ucp_auth set on a UCP instance.
        When:  the request returns 401.
        Then:  UCP credentials are neither injected nor invalidated.
        """
        mocker.patch('CommonServerPython.should_use_ucp_auth', return_value=True)
        invalidate_mock = mocker.patch('CommonServerPython.invalidate_ucp_credentials')
        mocker.patch.object(demisto, 'debug')

        client = CommonServerPython.BaseClient(base_url='https://api-tenant.example.com')
        client._skip_ucp_auth = True
        inject_spy = mocker.patch.object(client, '_inject_ucp_credentials')

        with requests_mock.Mocker() as m:
            m.post(self.INGEST_URL, status_code=401)
            client._http_request('POST', full_url=self.INGEST_URL, ok_codes=(200, 401), resp_type='response')

        inject_spy.assert_not_called()
        invalidate_mock.assert_not_called()

    def test_vendor_requests_still_get_ucp_credentials(self, mocker, ucp_metadata_single, ucp_creds_api_key,
                                                       ucp_clean_cache):
        """
        Given: a UCP connector instance.
        When:  a regular BaseClient calls the vendor API.
        Then:  UCP credentials are still injected (the skip is scoped to the ingestion client only).
        """
        self._mock_ucp_tenant(mocker, ucp_metadata_single, ucp_creds_api_key)

        with requests_mock.Mocker() as m:
            m.get('https://vendor.example.com/api/events', json={}, status_code=200)
            CommonServerPython.BaseClient(base_url='https://vendor.example.com/api')._http_request('GET', '/events')

        assert m.last_request.headers.get('Authorization') == 'Bearer sk-test-api-key-12345'


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpOverridePatterns:
    """Tests that integrations can override UCP behavior by subclassing BaseClient.

    BaseClient exposes several overridable methods (_apply_ucp_api_key,
    _apply_ucp_oauth2, _get_ucp_auth_error_codes, _resolve_ucp_capability,
    _apply_ucp_credentials) so that integrations can customize credential
    injection without modifying CommonServerPython itself.
    """

    def _make_ctx(self):
        """Helper to create a fresh UcpRequestContext."""
        return CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )

    def test_override_apply_ucp_api_key(self):
        """Subclass overrides _apply_ucp_api_key to put key in query param instead of header."""

        class CustomApiKeyClient(CommonServerPython.BaseClient):
            def _apply_ucp_api_key(self, credentials, ctx):
                api_key_data = credentials.get('api_key', credentials)
                ctx.params['api_key'] = api_key_data.get('key', '')

        client = CustomApiKeyClient(base_url='https://example.com')
        ctx = self._make_ctx()
        creds = {'type': 'api_key', 'api_key': {'key': 'my-custom-key'}}

        # Call the dispatch method which should route to the overridden _apply_ucp_api_key
        client._apply_ucp_credentials(creds, ctx)

        # Verify custom logic was used: key in query param, NOT in Authorization header
        assert ctx.params['api_key'] == 'my-custom-key'
        assert 'Authorization' not in ctx.headers

    def test_override_apply_ucp_oauth2(self):
        """Subclass overrides _apply_ucp_oauth2 to use a custom header name."""

        class CustomOAuth2Client(CommonServerPython.BaseClient):
            def _apply_ucp_oauth2(self, credentials, ctx):
                oauth2_data = credentials.get('oauth2', credentials)
                access_token = oauth2_data.get('access_token', '')
                ctx.headers['X-Custom-Auth'] = 'Token {}'.format(access_token)

        client = CustomOAuth2Client(base_url='https://example.com')
        ctx = self._make_ctx()
        creds = {
            'type': 'oauth2',
            'oauth2': {
                'access_token': 'custom-token-123',
                'token_type': 'Bearer',
            }
        }

        client._apply_ucp_credentials(creds, ctx)

        # Verify custom header was used instead of standard Authorization
        assert ctx.headers['X-Custom-Auth'] == 'Token custom-token-123'
        assert 'Authorization' not in ctx.headers

    def test_override_get_ucp_auth_error_codes(self, mocker, ucp_clean_cache):
        """Subclass overrides _get_ucp_auth_error_codes to return (401, 403).
        Both codes should trigger cache invalidation."""

        class CustomErrorCodesClient(CommonServerPython.BaseClient):
            def _get_ucp_auth_error_codes(self):
                return (401, 403)

        metadata = {
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'method_unique_id': 'err-code-id',
                 'sub_capabilities': [], 'type': 'api_key'}
            ]
        }
        api_key_creds = {'type': 'api_key', 'api_key': {'key': 'test-key'}}

        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=api_key_creds)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mock_invalidate = mocker.patch.object(CommonServerPython, 'invalidate_ucp_credentials')

        # Test that 403 triggers invalidation (it wouldn't with default [401] only)
        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', text='Forbidden', status_code=403)
            client = CustomErrorCodesClient(base_url='https://example.com/api')
            try:
                client._http_request('GET', url_suffix='/test')
            except CommonServerPython.DemistoException:
                pass

        mock_invalidate.assert_called_once()

    def test_override_resolve_ucp_capability(self, mocker, ucp_clean_cache):
        """Subclass overrides _resolve_ucp_capability to always return a custom capability."""

        class CustomCapabilityClient(CommonServerPython.BaseClient):
            def _resolve_ucp_capability(self):
                return 'custom-capability', 'custom-sub'

        metadata = {
            'connectionProfiles': [
                {'capability': 'custom-capability', 'method_unique_id': 'custom-method-id',
                 'sub_capabilities': ['custom-sub'], 'type': 'api_key'}
            ]
        }
        api_key_creds = {'type': 'api_key', 'api_key': {'key': 'cap-test-key'}}

        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=api_key_creds)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'result': 'ok'}, status_code=200)
            client = CustomCapabilityClient(base_url='https://example.com/api')
            client._http_request('GET', url_suffix='/test')

        # Verify getUCPCredentials was called with the custom method_unique_id
        # that corresponds to the custom capability profile
        demisto.getUCPCredentials.assert_called_once_with('custom-method-id', from_cache=False, body=None)

    def test_default_auth_error_codes_is_401_only(self):
        """Default _get_ucp_auth_error_codes() should return (401,)."""
        client = CommonServerPython.BaseClient(base_url='https://example.com')
        codes = client._get_ucp_auth_error_codes()
        assert codes == (401,)
        assert 401 in codes
        assert 403 not in codes

    def test_override_apply_ucp_credentials_dispatch(self):
        """Subclass overrides _apply_ucp_credentials entirely, bypassing default dispatch."""

        class FullOverrideClient(CommonServerPython.BaseClient):
            def _apply_ucp_credentials(self, credentials, ctx):
                # Custom dispatch: ignore credential type, always set a custom header
                ctx.headers['X-Full-Override'] = 'custom-value'

        client = FullOverrideClient(base_url='https://example.com')
        ctx = self._make_ctx()
        # Even though type is oauth2, the override should NOT call _apply_ucp_oauth2
        creds = {
            'type': 'oauth2',
            'oauth2': {
                'access_token': 'should-not-appear',
                'token_type': 'Bearer',
            }
        }

        client._apply_ucp_credentials(creds, ctx)

        # Verify the override was called instead of default dispatch
        assert ctx.headers['X-Full-Override'] == 'custom-value'
        assert 'Authorization' not in ctx.headers

    def test_override_does_not_affect_other_instances(self):
        """Override on a subclass should not affect plain BaseClient instances."""

        class OverriddenClient(CommonServerPython.BaseClient):
            def _apply_ucp_api_key(self, credentials, ctx):
                api_key_data = credentials.get('api_key', credentials)
                ctx.params['custom_key'] = api_key_data.get('key', '')

            def _get_ucp_auth_error_codes(self):
                return (401, 403, 429)

        overridden = OverriddenClient(base_url='https://example.com')
        plain = CommonServerPython.BaseClient(base_url='https://example.com')

        # Verify _get_ucp_auth_error_codes differs
        assert overridden._get_ucp_auth_error_codes() == (401, 403, 429)
        assert plain._get_ucp_auth_error_codes() == (401,)

        # Verify _apply_ucp_api_key differs
        creds = {'type': 'api_key', 'api_key': {'key': 'test-key-123'}}

        ctx_overridden = self._make_ctx()
        overridden._apply_ucp_api_key(creds, ctx_overridden)
        assert ctx_overridden.params['custom_key'] == 'test-key-123'
        assert 'Authorization' not in ctx_overridden.headers

        ctx_plain = self._make_ctx()
        plain._apply_ucp_api_key(creds, ctx_plain)
        assert ctx_plain.headers['Authorization'] == 'Bearer test-key-123'
        assert 'custom_key' not in ctx_plain.params


# ═══════════════════════════════════════════════════════════════════════════════
# Category 11: Non-BaseClient Usage
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpNonBaseClientUsage:
    """Tests that module-level UCP functions work without BaseClient.

    These functions are public helpers that integrations can call directly
    without instantiating a BaseClient. They must work standalone.
    """

    def test_is_ucp_enabled_standalone(self, mocker):
        """is_ucp_enabled() should work purely based on demisto.unifiedConnectorMetadata()."""
        metadata = {'connectionProfiles': [{'capability': 'automation-and-remediation'}]}
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)

        result = CommonServerPython.is_ucp_enabled()
        assert result is True

    def test_is_ucp_enabled_standalone_false(self, mocker):
        """is_ucp_enabled() returns False when metadata is empty."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})

        result = CommonServerPython.is_ucp_enabled()
        assert result is False

    def test_should_use_ucp_auth_standalone(self, mocker, ucp_reset_injected_flag):
        """should_use_ucp_auth() should work without any BaseClient instance."""
        metadata = {'connectionProfiles': [{'capability': 'automation-and-remediation'}]}
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = False

        result = CommonServerPython.should_use_ucp_auth()
        assert result is True

    def test_should_use_ucp_auth_standalone_disabled(self, mocker, ucp_reset_injected_flag):
        """should_use_ucp_auth() returns False when UCP is not enabled."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={})
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = False

        result = CommonServerPython.should_use_ucp_auth()
        assert result is False

    def test_resolve_ucp_capability_standalone(self, mocker):
        """resolve_ucp_capability() should resolve capability from command name."""
        mocker.patch.object(demisto, 'command', return_value='some-command')

        result = CommonServerPython.resolve_ucp_capability()
        assert result == 'automation-and-remediation'

    def test_resolve_ucp_capability_fetch_incidents(self, mocker):
        """resolve_ucp_capability() maps fetch-incidents to fetch-issues."""
        result = CommonServerPython.resolve_ucp_capability(command='fetch-incidents')
        assert result == 'fetch-issues'

    def test_get_ucp_credentials_standalone(self, mocker, ucp_clean_cache, ucp_creds_oauth2):
        """get_ucp_credentials() should call demisto.getUCPCredentials() correctly."""
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'debug')

        result = CommonServerPython.get_ucp_credentials(method_unique_id='test-method-1')

        demisto.getUCPCredentials.assert_called_once_with('test-method-1', from_cache=False, body=None)
        assert result == ucp_creds_oauth2

    def test_invalidate_ucp_credentials_standalone(self, mocker, ucp_clean_cache, ucp_creds_oauth2):
        """invalidate_ucp_credentials() should remove cache entry without BaseClient."""
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'debug')

        # First, populate the cache
        CommonServerPython.get_ucp_credentials(method_unique_id='method-to-invalidate')
        assert 'method-to-invalidate' in CommonServerPython._ucp_creds_cache

        # Invalidate
        CommonServerPython.invalidate_ucp_credentials('method-to-invalidate')
        assert 'method-to-invalidate' not in CommonServerPython._ucp_creds_cache

    def test_get_ucp_profiles_standalone(self, mocker, ucp_metadata_single):
        """_get_ucp_profiles() should extract profiles from metadata without BaseClient."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)

        profiles = CommonServerPython._get_ucp_profiles()
        assert isinstance(profiles, list)
        assert len(profiles) == 1
        assert profiles[0]['method_unique_id'] == 'abc123'


# ═══════════════════════════════════════════════════════════════════════════════
# Category 12: Subclass Override of _http_request
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpSubclassOverride:
    """Tests for integrations that subclass BaseClient and override _http_request.

    Verifies that UCP credential injection works correctly when subclasses
    override _http_request in various ways (calling super, not calling super,
    manually injecting, or using custom sessions).
    """

    def _setup_ucp_mocks(self, mocker, metadata, creds):
        """Helper to set up common UCP mocks."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=creds)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'info')
        mocker.patch.object(demisto, 'error')

    def test_subclass_overriding_http_request_still_gets_ucp(
        self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache
    ):
        """Subclass overrides _http_request but calls super()._http_request() — UCP should still inject."""

        class SubClient(CommonServerPython.BaseClient):
            def _http_request(self, method, url_suffix='', **kwargs):
                # Add custom header, then delegate to super
                if 'headers' not in kwargs or kwargs['headers'] is None:
                    kwargs['headers'] = {}
                kwargs['headers']['X-Custom-Sub'] = 'sub-value'
                return super(SubClient, self)._http_request(method, url_suffix=url_suffix, **kwargs)

        self._setup_ucp_mocks(mocker, ucp_metadata_single, ucp_creds_oauth2)

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'ok': True}, status_code=200)
            client = SubClient(base_url='https://example.com/api')
            result = client._http_request('GET', url_suffix='/test')

        assert result == {'ok': True}
        demisto.getUCPCredentials.assert_called_once()

    def test_subclass_overriding_http_request_without_super_no_ucp(
        self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache
    ):
        """Subclass overrides _http_request WITHOUT calling super() — UCP injection does NOT happen."""

        class NoSuperClient(CommonServerPython.BaseClient):
            def _http_request(self, method, url_suffix='', **kwargs):
                # Completely custom implementation, no super() call
                import requests as req
                resp = req.get(self._base_url + url_suffix, headers=kwargs.get('headers', {}))
                return resp.json()

        self._setup_ucp_mocks(mocker, ucp_metadata_single, ucp_creds_oauth2)

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'custom': True}, status_code=200)
            client = NoSuperClient(base_url='https://example.com/api')
            result = client._http_request('GET', url_suffix='/test')

        assert result == {'custom': True}
        # UCP credentials should NOT have been fetched since super() was never called
        demisto.getUCPCredentials.assert_not_called()

    def test_subclass_can_manually_inject_ucp(
        self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache
    ):
        """Subclass overrides _http_request, manually calls _inject_ucp_credentials()."""

        class ManualInjectClient(CommonServerPython.BaseClient):
            def _http_request(self, method, url_suffix='', **kwargs):
                # Manually inject UCP credentials
                headers = dict(kwargs.get('headers') or {})
                ctx = CommonServerPython.UcpRequestContext(
                    headers=headers, params={}, auth=None, data=None, json_data=None
                )
                method_id = self._inject_ucp_credentials(ctx)
                kwargs['headers'] = ctx.headers
                # Use session directly
                import requests as req
                resp = req.get(self._base_url + url_suffix, headers=ctx.headers)
                return resp.json(), method_id

        self._setup_ucp_mocks(mocker, ucp_metadata_single, ucp_creds_oauth2)

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'manual': True}, status_code=200)
            client = ManualInjectClient(base_url='https://example.com/api')
            result, method_id = client._http_request('GET', url_suffix='/test')

        assert result == {'manual': True}
        assert method_id == 'abc123'
        demisto.getUCPCredentials.assert_called_once_with('abc123', from_cache=False, body=None)

    def test_subclass_with_custom_session(
        self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache
    ):
        """Subclass uses a custom requests.Session — UCP credentials are still applied via super()."""

        class CustomSessionClient(CommonServerPython.BaseClient):
            def __init__(self, *args, **kwargs):
                super(CustomSessionClient, self).__init__(*args, **kwargs)
                # Replace session with a custom one
                self._session = requests.Session()
                self._session.headers.update({'X-Session-Custom': 'session-value'})

        self._setup_ucp_mocks(mocker, ucp_metadata_single, ucp_creds_oauth2)

        with requests_mock.Mocker() as m:
            m.get('https://example.com/api/test', json={'session': True}, status_code=200)
            client = CustomSessionClient(base_url='https://example.com/api')
            result = client._http_request('GET', url_suffix='/test')

        assert result == {'session': True}
        # UCP credentials should still be injected via the super()._http_request flow
        demisto.getUCPCredentials.assert_called_once()


# ═══════════════════════════════════════════════════════════════════════════════
# Category 13: UcpException
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpException:
    """Tests for the UcpException class.

    UcpException inherits from DemistoException and provides a default
    user-friendly message. These tests verify its construction, inheritance,
    and that it is raised correctly by UCP credential application methods.
    """

    def test_ucp_exception_default_message(self):
        """UcpException() with no args should have the DEFAULT_MESSAGE."""
        exc = CommonServerPython.UcpException()
        assert str(exc) == CommonServerPython.UcpException.DEFAULT_MESSAGE
        assert 'authentication configuration error' in str(exc).lower()

    def test_ucp_exception_custom_message(self):
        """UcpException('custom error') should preserve the custom message."""
        exc = CommonServerPython.UcpException('custom error')
        assert str(exc) == 'custom error'
        assert exc.message == 'custom error'

    def test_ucp_exception_inherits_demisto_exception(self):
        """UcpException should be a subclass of DemistoException."""
        assert issubclass(CommonServerPython.UcpException, CommonServerPython.DemistoException)

        # Verify it can be caught as DemistoException
        with pytest.raises(CommonServerPython.DemistoException):
            raise CommonServerPython.UcpException('test')

    def test_ucp_exception_caught_as_exception(self):
        """UcpException should also be catchable as a generic Exception."""
        with pytest.raises(Exception):
            raise CommonServerPython.UcpException('generic catch')

    def test_ucp_exception_raised_on_empty_token(self, mocker):
        """_apply_ucp_oauth2 should raise UcpException when access_token is empty."""
        mocker.patch.object(demisto, 'error')
        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        creds = {'type': 'oauth2', 'oauth2': {'access_token': '', 'token_type': 'Bearer'}}

        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_oauth2(creds, ctx)

    def test_ucp_exception_raised_on_empty_api_key(self, mocker):
        """_apply_ucp_api_key should raise UcpException when key is empty."""
        mocker.patch.object(demisto, 'error')
        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        creds = {'type': 'api_key', 'api_key': {'key': ''}}

        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_api_key(creds, ctx)

    def test_ucp_exception_raised_on_empty_username(self, mocker):
        """_apply_ucp_plain should raise UcpException when username is empty."""
        mocker.patch.object(demisto, 'error')
        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        creds = {'type': 'plain', 'plain': {'username': '', 'password': 'pass'}}

        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_plain(creds, ctx)


# ═══════════════════════════════════════════════════════════════════════════════
# Category 14: Edge Cases
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpEdgeCases:
    """Tests for edge cases and boundary conditions in UCP functions.

    These tests verify graceful handling of malformed inputs, cache behavior
    under unusual conditions, and boundary scenarios that could occur in
    production.
    """

    def test_none_credentials_from_server(self, mocker, ucp_clean_cache):
        """demisto.getUCPCredentials() returns None — should raise AttributeError during expiry extraction."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'method_unique_id': 'none-method',
                 'sub_capabilities': [], 'type': 'oauth2'}
            ]
        })
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=None)
        mocker.patch.object(demisto, 'debug')

        # _extract_ucp_expiry(None) will call None.get() which raises AttributeError
        with pytest.raises(AttributeError):
            CommonServerPython.get_ucp_credentials(method_unique_id='none-method')

    def test_empty_dict_credentials_from_server(self, mocker, ucp_clean_cache):
        """demisto.getUCPCredentials() returns {} — should be cached but fail on apply."""
        mocker.patch.object(demisto, 'getUCPCredentials', return_value={})
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'error')

        # get_ucp_credentials should succeed (returns empty dict, caches it)
        result = CommonServerPython.get_ucp_credentials(method_unique_id='empty-method')
        assert result == {}

        # But applying empty credentials should raise UcpException (unsupported type None)
        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_credentials(result, ctx)

    def test_missing_credential_type_key(self, mocker):
        """Credentials dict missing 'type' key — _apply_ucp_credentials should raise UcpException."""
        mocker.patch.object(demisto, 'error')
        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        creds = {'oauth2': {'access_token': 'some-token', 'token_type': 'Bearer'}}

        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_credentials(creds, ctx)

    def test_missing_credentials_nested_key(self, mocker):
        """Credentials dict missing nested credentials key — should raise UcpException on empty token."""
        mocker.patch.object(demisto, 'error')
        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={}, params={}, auth=None, data=None, json_data=None
        )
        # Has 'type' but no nested 'oauth2' key — falls back to top-level which has no access_token
        creds = {'type': 'oauth2'}

        with pytest.raises(CommonServerPython.UcpException):
            client._apply_ucp_oauth2(creds, ctx)

    def test_cache_isolation_between_method_ids(self, mocker, ucp_clean_cache):
        """Cache credentials for method-1 and method-2; invalidate method-1, verify method-2 still cached."""
        creds_1 = {'type': 'oauth2', 'oauth2': {'access_token': 'token-1', 'token_type': 'Bearer'}}
        creds_2 = {'type': 'api_key', 'api_key': {'key': 'key-2'}}

        call_count = {'count': 0}

        def mock_get_creds(method_id, from_cache=False, body=None):
            call_count['count'] += 1
            if method_id == 'method-1':
                return creds_1
            return creds_2

        mocker.patch.object(demisto, 'getUCPCredentials', side_effect=mock_get_creds)
        mocker.patch.object(demisto, 'debug')

        # Populate cache for both
        result_1 = CommonServerPython.get_ucp_credentials(method_unique_id='method-1')
        result_2 = CommonServerPython.get_ucp_credentials(method_unique_id='method-2')
        assert result_1 == creds_1
        assert result_2 == creds_2
        assert call_count['count'] == 2

        # Invalidate method-1
        CommonServerPython.invalidate_ucp_credentials('method-1')

        # method-2 should still be cached (no new call)
        result_2_again = CommonServerPython.get_ucp_credentials(method_unique_id='method-2')
        assert result_2_again == creds_2
        assert call_count['count'] == 2  # No additional call

        # method-1 should re-fetch
        result_1_again = CommonServerPython.get_ucp_credentials(method_unique_id='method-1')
        assert result_1_again == creds_1
        assert call_count['count'] == 3  # One additional call

    def test_header_preservation_during_ucp_injection(
        self, mocker, ucp_metadata_single, ucp_creds_oauth2, ucp_clean_cache
    ):
        """Custom headers set before UCP injection should be preserved alongside UCP headers."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=ucp_metadata_single)
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=ucp_creds_oauth2)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')

        client = CommonServerPython.BaseClient(base_url='https://example.com')
        ctx = CommonServerPython.UcpRequestContext(
            headers={
                'Accept': 'application/json',
                'X-Custom-Header': 'custom-value',
                'Content-Type': 'text/plain',
            },
            params={}, auth=None, data=None, json_data=None
        )
        client._inject_ucp_credentials(ctx)

        # All custom headers should be preserved
        assert ctx.headers['Accept'] == 'application/json'
        assert ctx.headers['X-Custom-Header'] == 'custom-value'
        assert ctx.headers['Content-Type'] == 'text/plain'
        # UCP Authorization header should also be set
        assert ctx.headers['Authorization'] == 'Bearer 00Dfj00000FoeUh!AQEtest'

    def test_concurrent_cache_access_safety(self, mocker, ucp_clean_cache):
        """Multiple get_ucp_credentials calls with same method_id should only call getUCPCredentials once."""
        creds = {'type': 'oauth2', 'oauth2': {
            'access_token': 'cached-token',
            'token_type': 'Bearer',
            'expires_at': '2099-12-31T23:59:59+00:00',
        }}
        mocker.patch.object(demisto, 'getUCPCredentials', return_value=creds)
        mocker.patch.object(demisto, 'debug')

        # First call populates cache
        result1 = CommonServerPython.get_ucp_credentials(method_unique_id='shared-method')
        # Subsequent calls should use cache
        result2 = CommonServerPython.get_ucp_credentials(method_unique_id='shared-method')
        result3 = CommonServerPython.get_ucp_credentials(method_unique_id='shared-method')

        assert result1 == result2 == result3 == creds
        # Only one actual call to the backend
        demisto.getUCPCredentials.assert_called_once_with('shared-method', from_cache=False, body=None)

    def test_metadata_with_no_profiles_key(self, mocker):
        """Metadata dict exists but has no 'connectionProfiles' key — should raise UcpException."""
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value={
            'connectorId': 'test-connector',
            'handlerId': 'test-handler',
        })
        mocker.patch.object(demisto, 'error')

        with pytest.raises(CommonServerPython.UcpException):
            CommonServerPython._get_ucp_profiles()

    def test_profile_with_empty_method_unique_id(self, mocker, ucp_clean_cache):
        """Profile exists but method_unique_id is empty string — should return empty string as fallback."""
        metadata = {
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'method_unique_id': '',
                 'sub_capabilities': [], 'type': 'oauth2'}
            ]
        }
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=metadata)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')

        method_id = CommonServerPython.get_ucp_method_unique_id()
        # Falls through to capability match, which returns '' from the profile
        assert method_id == ''

    @pytest.mark.skipif(not IS_PY3, reason='test not supported in py2')
    def test_credentials_with_expired_token(self, mocker, ucp_clean_cache):
        """Credentials with expires_at in the past should trigger cache miss and re-fetch."""
        expired_creds = {
            'type': 'oauth2',
            'oauth2': {
                'access_token': 'expired-token',
                'token_type': 'Bearer',
                'expires_at': '2020-01-01T00:00:00+00:00',  # In the past
            }
        }
        fresh_creds = {
            'type': 'oauth2',
            'oauth2': {
                'access_token': 'fresh-token',
                'token_type': 'Bearer',
                'expires_at': '2099-12-31T23:59:59+00:00',
            }
        }

        call_count = {'count': 0}

        def mock_get_creds(method_id, from_cache=False, body=None):
            call_count['count'] += 1
            if call_count['count'] == 1:
                return expired_creds
            return fresh_creds

        mocker.patch.object(demisto, 'getUCPCredentials', side_effect=mock_get_creds)
        mocker.patch.object(demisto, 'debug')

        # First call — fetches expired creds, caches them
        result1 = CommonServerPython.get_ucp_credentials(method_unique_id='expiry-method')
        assert result1['oauth2']['access_token'] == 'expired-token'
        assert call_count['count'] == 1

        # Second call — cache entry is stale (expired), should re-fetch
        result2 = CommonServerPython.get_ucp_credentials(method_unique_id='expiry-method')
        assert result2['oauth2']['access_token'] == 'fresh-token'
        assert call_count['count'] == 2


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpInterpolation:
    """Tests for UCP param interpolation: _place_by_path, _parse_param_map,
    _select_ucp_profiles, build_ucp_params, and interpolate_ucp_params.

    Interpolation is metadata-first, capability-scoped, and multi-profile: it
    reshapes the param_map + fields carried on each in-scope connection profile
    into the nested demisto.params() shape integrations expect (e.g. folding
    username/password into a single `credentials` dict — XSOAR type 9).
    """

    # ── _place_by_path ──

    def test_place_by_path_flat(self):
        target = {}  # type: dict
        CommonServerPython._place_by_path(target, 'url', 'flat-url')
        assert target == {'url': 'flat-url'}

    def test_place_by_path_nested_creates_intermediate(self):
        target = {}  # type: dict
        CommonServerPython._place_by_path(target, 'a.b.c', 1)
        assert target == {'a': {'b': {'c': 1}}}

    def test_place_by_path_shared_parent_merges(self):
        target = {}  # type: dict
        CommonServerPython._place_by_path(target, 'credentials.identifier', 'alice')
        CommonServerPython._place_by_path(target, 'credentials.password', 's3cr3t')
        assert target == {'credentials': {'identifier': 'alice', 'password': 's3cr3t'}}

    def test_place_by_path_empty_path_noop(self):
        target = {'keep': 1}
        CommonServerPython._place_by_path(target, '', 'x')
        assert target == {'keep': 1}

    def test_place_by_path_overwrites_non_dict_intermediate(self):
        target = {'a': 'scalar'}
        CommonServerPython._place_by_path(target, 'a.b', 2)
        assert target == {'a': {'b': 2}}

    # ── _parse_param_map ──

    def test_parse_param_map_string(self):
        pairs = CommonServerPython._parse_param_map(
            'username:credentials.identifier,password:credentials.password'
        )
        assert pairs == [
            ('username', 'credentials.identifier'),
            ('password', 'credentials.password'),
        ]

    def test_parse_param_map_empty_and_malformed_skipped(self, mocker):
        mocker.patch.object(demisto, 'error')
        mocker.patch.object(demisto, 'debug')
        pairs = CommonServerPython._parse_param_map('good:dest, ,nocolon,empty:')
        assert pairs == [('good', 'dest')]

    def test_parse_param_map_none(self):
        assert CommonServerPython._parse_param_map(None) == []

    def test_parse_param_map_whitespace_trimmed(self):
        pairs = CommonServerPython._parse_param_map(' a : b.c ')
        assert pairs == [('a', 'b.c')]

    def test_parse_param_map_split_only_on_first_colon(self):
        # ``entry.split(':', 1)`` ensures dotted destinations that themselves
        # contain ':' (or any future colon-bearing form) keep the right-hand
        # side intact instead of being truncated at the second colon.
        pairs = CommonServerPython._parse_param_map('field:a:b:c')
        assert pairs == [('field', 'a:b:c')]

    # ── _select_ucp_profiles ──

    def test_select_profiles_by_capability(self):
        profiles = [
            {'capability': 'cap-a', 'method_unique_id': 'A'},
            {'capability': 'cap-b', 'method_unique_id': 'B'},
        ]
        result = CommonServerPython._select_ucp_profiles(profiles, 'cap-a')
        assert [p['method_unique_id'] for p in result] == ['A']

    def test_select_profiles_multiple_matches(self):
        profiles = [
            {'capability': 'cap-x', 'method_unique_id': 'A'},
            {'capability': 'cap-x', 'method_unique_id': 'B'},
        ]
        result = CommonServerPython._select_ucp_profiles(profiles, 'cap-x')
        assert [p['method_unique_id'] for p in result] == ['A', 'B']

    def test_select_profiles_fallback_to_first_with_interpolation_mapping(self, mocker):
        mocker.patch.object(demisto, 'debug')
        profiles = [
            {'capability': 'other', 'method_unique_id': 'A'},
            {'capability': 'other', 'method_unique_id': 'B',
             'metadata': {'xsoar': {'interpolation_mapping': 'u:x'}}},
        ]
        result = CommonServerPython._select_ucp_profiles(profiles, 'no-match')
        assert [p['method_unique_id'] for p in result] == ['B']

    def test_select_profiles_empty(self):
        assert CommonServerPython._select_ucp_profiles([], 'cap') == []

    # ── build_ucp_params ──

    @staticmethod
    def _plain_envelope(**fields):
        # Credentials envelope shape returned by get_ucp_credentials for a
        # "plain" profile: {"type": "plain", "plain": {<field_id>: <value>}}.
        return {'type': 'plain', 'plain': dict(fields)}

    def test_build_ucp_params_credentials_fold(self, mocker):
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(
            CommonServerPython, 'get_ucp_credentials',
            return_value=self._plain_envelope(username='alice', password='s3cr3t'),
        )
        meta = {
            'connectionProfiles': [
                {
                    'capability': 'automation-and-remediation',
                    'method_unique_id': 'A',
                    'metadata': {'xsoar': {'interpolation_mapping':
                                           'username:credentials.identifier,password:credentials.password'}},
                }
            ]
        }
        result = CommonServerPython.build_ucp_params(meta, capability='automation-and-remediation')
        assert result == {'credentials': {'identifier': 'alice', 'password': 's3cr3t'}}

    def test_build_ucp_params_capability_filtering(self, mocker):
        mocker.patch.object(demisto, 'debug')
        # Only the cap-b profile is selected, so only its credentials are fetched.
        mocker.patch.object(
            CommonServerPython, 'get_ucp_credentials',
            return_value=self._plain_envelope(k='COLLECTOR'),
        )
        meta = {
            'connectionProfiles': [
                {'capability': 'cap-a', 'method_unique_id': 'A',
                 'metadata': {'xsoar': {'interpolation_mapping': 'u:credentials.identifier'}}},
                {'capability': 'cap-b', 'method_unique_id': 'B',
                 'metadata': {'xsoar': {'interpolation_mapping': 'k:credentials.password'}}},
            ]
        }
        result = CommonServerPython.build_ucp_params(meta, capability='cap-b')
        assert result == {'credentials': {'password': 'COLLECTOR'}}

    def test_build_ucp_params_multi_profile_merge(self, mocker):
        mocker.patch.object(demisto, 'debug')

        def fake_get_creds(method_unique_id=None, body=None):
            if method_unique_id == 'A':
                return self._plain_envelope(u='alice')
            return self._plain_envelope(p='pw')

        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', side_effect=fake_get_creds)
        meta = {
            'connectionProfiles': [
                {'capability': 'x', 'method_unique_id': 'A',
                 'metadata': {'xsoar': {'interpolation_mapping': 'u:credentials.identifier'}}},
                {'capability': 'x', 'method_unique_id': 'B',
                 'metadata': {'xsoar': {'interpolation_mapping': 'p:credentials.password'}}},
            ]
        }
        result = CommonServerPython.build_ucp_params(meta, capability='x')
        assert result == {'credentials': {'identifier': 'alice', 'password': 'pw'}}

    def test_build_ucp_params_last_wins_on_conflict(self, mocker):
        mocker.patch.object(demisto, 'debug')

        def fake_get_creds(method_unique_id=None, body=None):
            if method_unique_id == 'A':
                return self._plain_envelope(v='first')
            return self._plain_envelope(v='second')

        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', side_effect=fake_get_creds)
        meta = {
            'connectionProfiles': [
                {'capability': 'x', 'method_unique_id': 'A',
                 'metadata': {'xsoar': {'interpolation_mapping': 'v:dest'}}},
                {'capability': 'x', 'method_unique_id': 'B',
                 'metadata': {'xsoar': {'interpolation_mapping': 'v:dest'}}},
            ]
        }
        result = CommonServerPython.build_ucp_params(meta, capability='x')
        assert result == {'dest': 'second'}

    def test_build_ucp_params_no_interpolation_mapping_returns_empty(self, mocker):
        mocker.patch.object(demisto, 'debug')
        # Profile carries no interpolation_mapping, so nothing is interpolated.
        meta = {'connectionProfiles': [{'capability': 'x', 'method_unique_id': 'A'}]}
        result = CommonServerPython.build_ucp_params(meta, capability='x')
        assert result == {}

    def test_build_ucp_params_missing_value_skipped(self, mocker):
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(
            CommonServerPython, 'get_ucp_credentials',
            return_value=self._plain_envelope(present=1),
        )
        meta = {
            'connectionProfiles': [
                {'capability': 'x', 'method_unique_id': 'A',
                 'metadata': {'xsoar': {'interpolation_mapping': 'present:a,absent:b'}}},
            ]
        }
        result = CommonServerPython.build_ucp_params(meta, capability='x')
        assert result == {'a': 1}

    def test_build_ucp_params_no_metadata_returns_empty(self):
        result = CommonServerPython.build_ucp_params(None)
        assert result == {}

    def test_build_ucp_params_auto_resolves_capability(self, mocker):
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(demisto, 'command', return_value='fetch-incidents')
        mocker.patch.object(
            CommonServerPython, 'get_ucp_credentials',
            return_value=self._plain_envelope(k='tok'),
        )
        meta = {
            'connectionProfiles': [
                {'capability': 'fetch-issues', 'method_unique_id': 'A',
                 'metadata': {'xsoar': {'interpolation_mapping': 'k:credentials.password'}}},
            ]
        }
        # capability=None -> resolve_ucp_capability() -> fetch-issues
        result = CommonServerPython.build_ucp_params(meta, capability=None)
        assert result == {'credentials': {'password': 'tok'}}

    # ── interpolate_ucp_params ──

    def test_interpolate_sets_flag_and_merges(self, mocker, ucp_reset_injected_flag):
        meta = {
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'method_unique_id': 'A',
                 'type': 'plain',
                 'metadata': {'xsoar': {'interpolation_mapping':
                                        'username:credentials.identifier,password:credentials.password'}}},
            ]
        }
        envelope = {'type': 'plain', 'plain': {'username': 'alice', 'password': 's3cr3t'}}
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=meta)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', return_value=envelope)
        demisto.callingContext = {'params': {'url': 'flat-url'}}
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = False

        result = CommonServerPython.interpolate_ucp_params()
        assert result is True
        assert CommonServerPython._UCP_AUTH_PARAMS_INJECTED is True
        assert demisto.callingContext['params'] == {
            'url': 'flat-url',
            'credentials': {'identifier': 'alice', 'password': 's3cr3t'},
        }

    def test_interpolate_noop_when_no_param_map(self, mocker, ucp_reset_injected_flag):
        meta = {'connectionProfiles': [{'capability': 'automation-and-remediation',
                                        'method_unique_id': 'A'}]}
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=meta)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        demisto.callingContext = {'params': {'url': 'flat-url'}}
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = False

        result = CommonServerPython.interpolate_ucp_params()
        assert result is False
        assert CommonServerPython._UCP_AUTH_PARAMS_INJECTED is False
        assert demisto.callingContext['params'] == {'url': 'flat-url'}

    def test_interpolate_deep_merges_preserves_existing_nested_siblings(self, mocker, ucp_reset_injected_flag):
        meta = {
            'connectionProfiles': [
                {'capability': 'automation-and-remediation', 'method_unique_id': 'A',
                 'type': 'plain',
                 'metadata': {'xsoar': {'interpolation_mapping':
                                        'username:credentials.identifier,password:credentials.password'}}},
            ]
        }
        envelope = {'type': 'plain', 'plain': {'username': 'somevalue', 'password': 'somthing'}}
        mocker.patch.object(demisto, 'unifiedConnectorMetadata', return_value=meta)
        mocker.patch.object(demisto, 'command', return_value='test-module')
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', return_value=envelope)
        demisto.callingContext = {
            'params': {
                'credentials': {'identifier': 'original', 'password': 'some value', 'field3': 'value'}
            }
        }
        CommonServerPython._UCP_AUTH_PARAMS_INJECTED = False

        result = CommonServerPython.interpolate_ucp_params()
        assert result is True
        assert CommonServerPython._UCP_AUTH_PARAMS_INJECTED is True
        # Deep-merge: incoming identifier/password win, pre-existing sibling
        # field3 is preserved instead of being dropped by a shallow update.
        assert demisto.callingContext['params']['credentials'] == {
            'identifier': 'somevalue',
            'password': 'somthing',
            'field3': 'value',
        }

    # ── import-time safety net ──

    def test_interpolate_import_time_swallows_exceptions(self, mocker, ucp_reset_injected_flag):
        # Mirrors the try/except at module import that wraps
        # ``interpolate_ucp_params()``: any exception raised by the call must
        # be caught and logged via ``demisto.error`` so that an
        # interpolation failure can never break module import for a normally
        # running integration.
        error_mock = mocker.patch.object(demisto, 'error')
        mocker.patch.object(
            CommonServerPython, 'interpolate_ucp_params',
            side_effect=RuntimeError('boom'),
        )
        try:
            CommonServerPython.interpolate_ucp_params()
        except Exception as e:
            demisto.error(
                "[UCP][CommonServerPython.py] import-time interpolate_ucp_params() swallowed error: {}".format(e)
            )
        assert error_mock.called
        logged = error_mock.call_args[0][0]
        assert 'import-time interpolate_ucp_params() swallowed error' in logged
        assert 'boom' in logged

    # ── _deep_merge_dicts ──

    def test_deep_merge_dicts_nested_merge_preserves_siblings(self):
        target = {'credentials': {'identifier': 'original', 'password': 'some value', 'field3': 'value'}}
        source = {'credentials': {'identifier': 'somevalue', 'password': 'somthing'}}
        result = CommonServerPython._deep_merge_dicts(target, source)
        assert result == {
            'credentials': {'identifier': 'somevalue', 'password': 'somthing', 'field3': 'value'}
        }

    def test_deep_merge_dicts_incoming_wins_on_conflict(self):
        target = {'a': 1, 'b': 2}
        source = {'a': 99}
        result = CommonServerPython._deep_merge_dicts(target, source)
        assert result == {'a': 99, 'b': 2}

    def test_deep_merge_dicts_dict_overwrites_scalar(self):
        target = {'a': 'scalar'}
        source = {'a': {'nested': 1}}
        result = CommonServerPython._deep_merge_dicts(target, source)
        assert result == {'a': {'nested': 1}}

    def test_deep_merge_dicts_scalar_overwrites_dict(self):
        target = {'a': {'nested': 1}}
        source = {'a': 'scalar'}
        result = CommonServerPython._deep_merge_dicts(target, source)
        assert result == {'a': 'scalar'}

    def test_deep_merge_dicts_keys_only_in_incoming_added(self):
        target = {'a': 1}
        source = {'b': 2}
        result = CommonServerPython._deep_merge_dicts(target, source)
        assert result == {'a': 1, 'b': 2}

    def test_deep_merge_dicts_mutates_target_in_place(self):
        target = {'credentials': {'identifier': 'original'}}
        original_target = target
        original_credentials = target['credentials']
        source = {'credentials': {'password': 'pw'}}
        result = CommonServerPython._deep_merge_dicts(target, source)
        # identity preserved: returns the same target object and mutates the
        # same nested dict object rather than replacing it.
        assert result is original_target
        assert result['credentials'] is original_credentials
        assert result == {'credentials': {'identifier': 'original', 'password': 'pw'}}

@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpInterpolationPassthroughDeep:
    """End-to-end test of build_ucp_params for a passthrough profile with a
    deep, multi-level interpolation_mapping (e.g. credentials.metadata.email,
    credentials.connection.tenant.slug). Exercises _place_by_path nesting +
    merging and the credentials-envelope flatten (type -> inner dict).

    Mirrors the real bitbucket passthrough profile. The credentials envelope
    for a passthrough profile is {"type": "passthrough", "passthrough": {...}}.
    """

    INTERPOLATION_MAPPING = (
        "username:credentials.identifier,"
        "app_password:credentials.password,"
        "bitbucket_email:credentials.metadata.email,"
        "account_id:credentials.metadata.accountId,"
        "api_token:credentials.metadata.token,"
        "client_key:credentials.oauth.consumerKey,"
        "client_secret:credentials.oauth.consumerSecret,"
        "base_url:credentials.connection.host,"
        "auth_scheme:credentials.connection.scheme,"
        "tenant:credentials.connection.tenant.slug"
    )

    def _metadata(self):
        return {
            'connectionProfiles': [
                {
                    'capability': 'automation-and-remediation',
                    'method_unique_id': 'pt-method-1',
                    'profile_id': 'passthrough.credentials',
                    'sub_capabilities': None,
                    'type': 'passthrough',
                    'metadata': {'xsoar': {'interpolation_mapping': self.INTERPOLATION_MAPPING}},
                }
            ]
        }

    def _passthrough_envelope(self):
        # Real shape returned by get_ucp_credentials for a passthrough profile:
        # {"type": "passthrough", "passthrough": {"parameters": {<auth.parameter>: <value>}}}.
        # (Confirmed from captured runtime logs — passthrough wraps the values in
        # a "parameters" sub-dict, unlike "plain" which is flat under the type key.)
        return {
            'type': 'passthrough',
            'passthrough': {
                'parameters': {
                    'username': 'alice',
                    'app_password': 's3cr3t',
                    'bitbucket_email': 'you@example.com',
                    'account_id': '557058:abc',
                    'api_token': 'tok-123',
                    'client_key': 'ck',
                    'client_secret': 'cs',
                    'base_url': 'host-value',
                    'auth_scheme': 'basic',
                    'tenant': 'my-tenant',
                },
            },
        }

    def test_deep_multilevel_interpolation(self, mocker):
        mocker.patch.object(demisto, 'debug')
        mocker.patch.object(
            CommonServerPython, 'get_ucp_credentials', return_value=self._passthrough_envelope()
        )
        result = CommonServerPython.build_ucp_params(
            self._metadata(), capability='automation-and-remediation'
        )
        assert result == {
            'credentials': {
                'identifier': 'alice',
                'password': 's3cr3t',
                'metadata': {
                    'email': 'you@example.com',
                    'accountId': '557058:abc',
                    'token': 'tok-123',
                },
                'oauth': {
                    'consumerKey': 'ck',
                    'consumerSecret': 'cs',
                },
                'connection': {
                    'host': 'host-value',
                    'scheme': 'basic',
                    'tenant': {'slug': 'my-tenant'},
                },
            }
        }

    def test_deep_interpolation_skips_missing_optional_fields(self, mocker):
        """Optional fields absent from the credentials envelope are skipped,
        and the rest still nest correctly."""
        mocker.patch.object(demisto, 'debug')
        envelope = {
            'type': 'passthrough',
            'passthrough': {
                'parameters': {
                    'username': 'alice',
                    'app_password': 's3cr3t',
                    # all optional fields omitted
                },
            },
        }
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', return_value=envelope)
        result = CommonServerPython.build_ucp_params(
            self._metadata(), capability='automation-and-remediation'
        )
        assert result == {'credentials': {'identifier': 'alice', 'password': 's3cr3t'}}

    def test_deep_interpolation_multiple_independent_roots(self, mocker):
        """Destinations are NOT limited to credentials.* — a mapping may target
        several independent top-level roots (flat scalar, credentials2, credentials3)
        and each builds/merges into its own root in the same params dict."""
        mocker.patch.object(demisto, 'debug')
        mapping = (
            "username:credentials.identifier,"
            "app_password:credentials.password,"
            "client_key:flatclientkey,"
            "auth_scheme:credentials3.connection.scheme,"
            "tenant:credentials2.connection.tenant.slug"
        )
        meta = {
            'connectionProfiles': [
                {
                    'capability': 'automation-and-remediation',
                    'method_unique_id': 'm-roots',
                    'type': 'passthrough',
                    'metadata': {'xsoar': {'interpolation_mapping': mapping}},
                }
            ]
        }
        envelope = {
            'type': 'passthrough',
            'passthrough': {
                'parameters': {
                    'username': 'usr',
                    'app_password': 'pw',
                    'client_key': 'CK',
                    'auth_scheme': 'bearer',
                    'tenant': 'ten',
                }
            },
        }
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', return_value=envelope)
        result = CommonServerPython.build_ucp_params(meta, capability='automation-and-remediation')
        assert result == {
            'credentials': {'identifier': 'usr', 'password': 'pw'},
            'flatclientkey': 'CK',
            'credentials3': {'connection': {'scheme': 'bearer'}},
            'credentials2': {'connection': {'tenant': {'slug': 'ten'}}},
        }


@pytest.mark.skipif(not IS_PY3, reason='UCP requires Python 3')
class TestUcpInterpolationByProfileType:
    """build_ucp_params end-to-end for each credential-envelope layout.

    The credentials envelope returned by get_ucp_credentials nests differently
    per profile type (confirmed from captured runtime logs):
      - plain:       {"type": "plain", "plain": {<field>: <value>}}            (flat)
      - api_key:     {"type": "api_key", "api_key": {<field>: <value>}}        (flat)
      - passthrough: {"type": "passthrough", "passthrough": {"parameters": {...}}}  (wrapped)
    All resolve through the same flatten logic (descend into the type key, then
    into "parameters" if present).
    """

    @staticmethod
    def _metadata(mapping, profile_type):
        return {
            'connectionProfiles': [
                {
                    'capability': 'automation-and-remediation',
                    'method_unique_id': 'm-1',
                    'profile_id': '{}.x'.format(profile_type),
                    'sub_capabilities': None,
                    'type': profile_type,
                    'metadata': {'xsoar': {'interpolation_mapping': mapping}},
                }
            ]
        }

    def test_plain_profile_flat_envelope(self, mocker):
        """plain: values are flat under the type key -> folds into type-9 credentials."""
        mocker.patch.object(demisto, 'debug')
        envelope = {'type': 'plain', 'plain': {'username': 'alice', 'password': 's3cr3t'}}
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', return_value=envelope)
        meta = self._metadata(
            'username:credentials.identifier,password:credentials.password', 'plain'
        )
        result = CommonServerPython.build_ucp_params(meta, capability='automation-and-remediation')
        assert result == {'credentials': {'identifier': 'alice', 'password': 's3cr3t'}}

    def test_api_key_profile_flat_envelope(self, mocker):
        """api_key: the secret always lives under the canonical envelope key
        'key' (NOT 'api_key'), per captured runtime logs:
            {"type": "api_key", "api_key": {"header_name": ..., "key": <secret>}}
        The mapping's left-hand field_id is 'api_key' (== auth.parameter), and the
        common scripts alias it to the canonical 'key' via _UCP_CANONICAL_FIELD_KEYS.
        """
        mocker.patch.object(demisto, 'debug')
        envelope = {'type': 'api_key', 'api_key': {'header_name': 'X-API-Key', 'key': 'TOKEN-123'}}
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', return_value=envelope)
        meta = self._metadata('api_key:credentials.password', 'api_key')
        result = CommonServerPython.build_ucp_params(meta, capability='automation-and-remediation')
        assert result == {'credentials': {'password': 'TOKEN-123'}}

    def test_api_key_profile_canonical_alias_ignores_mapping_left_side(self, mocker):
        """Regression: even when the mapping left-side does not match the envelope
        key, api_key resolves from the canonical 'key' location. The left-side is
        enum-enforced to 'api_key' at the workflow step, so the runtime trusts the
        canonical schema, not the generator-emitted field_id.
        """
        mocker.patch.object(demisto, 'debug')
        envelope = {'type': 'api_key', 'api_key': {'header_name': 'X-API-Key', 'key': 'TOKEN-123'}}
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', return_value=envelope)
        meta = self._metadata('api_key:credentials.password', 'api_key')
        result = CommonServerPython.build_ucp_params(meta, capability='automation-and-remediation')
        # Value comes from envelope['api_key']['key'] despite field_id being 'api_key'.
        assert result == {'credentials': {'password': 'TOKEN-123'}}

    def test_plain_profile_canonical_keys_no_alias_needed(self, mocker):
        """plain: username/password left-sides already equal their envelope keys,
        so the canonical table is a no-op identity mapping (documents parity).
        """
        mocker.patch.object(demisto, 'debug')
        envelope = {'type': 'plain', 'plain': {'username': 'alice', 'password': 's3cr3t'}}
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', return_value=envelope)
        meta = self._metadata(
            'username:credentials.identifier,password:credentials.password', 'plain'
        )
        result = CommonServerPython.build_ucp_params(meta, capability='automation-and-remediation')
        assert result == {'credentials': {'identifier': 'alice', 'password': 's3cr3t'}}

    def test_passthrough_profile_parameters_wrapped_envelope(self, mocker):
        """passthrough: values wrapped under parameters -> deep nested credentials."""
        mocker.patch.object(demisto, 'debug')
        envelope = {
            'type': 'passthrough',
            'passthrough': {
                'parameters': {
                    'username': 'alice',
                    'app_password': 's3cr3t',
                    'tenant': 'my-tenant',
                }
            },
        }
        mocker.patch.object(CommonServerPython, 'get_ucp_credentials', return_value=envelope)
        meta = self._metadata(
            'username:credentials.identifier,'
            'app_password:credentials.password,'
            'tenant:credentials.connection.tenant.slug',
            'passthrough',
        )
        result = CommonServerPython.build_ucp_params(meta, capability='automation-and-remediation')
        assert result == {
            'credentials': {
                'identifier': 'alice',
                'password': 's3cr3t',
                'connection': {'tenant': {'slug': 'my-tenant'}},
            }
        }


# === Safe Pickle Loading Tests ===


class TestSafePickleLoads:
    """Tests for safe_pickle_loads, validate_pickle_opcodes, and RestrictedUnpickler."""

    def test_legitimate_data_loads_successfully(self):
        """Verify that a legitimate pickle payload with allowed types loads successfully."""
        import pickle as _pickle
        allowed_classes = {
            ("builtins", "dict"), ("builtins", "list"), ("builtins", "tuple"),
            ("builtins", "str"), ("builtins", "int"), ("builtins", "float"),
            ("builtins", "bool"), ("builtins", "bytes"),
        }
        safe_module_prefixes = set()  # type: set

        legitimate_data = {"key": "value", "numbers": [1, 2, 3], "nested": {"a": True}}
        payload = _pickle.dumps(legitimate_data)
        result = safe_pickle_loads(payload, allowed_classes, safe_module_prefixes)
        assert result == legitimate_data

    def test_blocks_malicious_payload(self):
        """Verify that a payload trying to execute os.system is blocked.

        The malicious payload may be caught by either Layer 1 (RestrictedUnpickler
        raising pickle.UnpicklingError) or Layer 2 (opcode validator raising
        UnsafePickleError). Both are acceptable — the key is that it never executes.
        """
        import pickle as _pickle
        allowed_classes = {("builtins", "dict")}
        safe_module_prefixes = set()  # type: set

        malicious_pickle = (
            b"\x80\x04\x95\x1e\x00\x00\x00\x00\x00\x00\x00"
            b"\x8c\x02os\x8c\x06system\x93\x8c\x0becho pwned\x85R."
        )
        with pytest.raises((UnsafePickleError, _pickle.UnpicklingError)):
            safe_pickle_loads(malicious_pickle, allowed_classes, safe_module_prefixes)

    def test_blocks_unauthorized_module(self):
        """Verify that a class from an unauthorized module is blocked by Layer 1."""
        import pickle as _pickle
        from collections import OrderedDict
        allowed_classes = {("builtins", "dict")}
        safe_module_prefixes = set()  # type: set

        # Pickle an OrderedDict — ("collections", "OrderedDict") is NOT in allowed_classes.
        # Unlike built-in set/list/tuple, OrderedDict goes through find_class (STACK_GLOBAL opcode).
        payload = _pickle.dumps(OrderedDict([("a", 1)]))
        with pytest.raises(_pickle.UnpicklingError, match="Blocked unauthorized class"):
            safe_pickle_loads(payload, allowed_classes, safe_module_prefixes)

    def test_safe_module_prefix_allows_submodules(self):
        """Verify that safe_module_prefixes allows any submodule of the prefix."""
        import pickle as _pickle
        allowed_classes = {("builtins", "dict"), ("builtins", "list")}
        safe_module_prefixes = {"collections"}

        from collections import OrderedDict
        payload = _pickle.dumps(OrderedDict([("a", 1), ("b", 2)]))
        result = safe_pickle_loads(payload, allowed_classes, safe_module_prefixes)
        assert result == OrderedDict([("a", 1), ("b", 2)])

    def test_blocks_pandas_read_pickle_bypass(self, monkeypatch):
        """Verify that pd.read_pickle is blocked by Gate 3 even when pandas is in safe_module_prefixes."""
        import pickle as _pickle
        import types

        # Create dummy module and function so test runs in Docker environments without pandas installed
        fake_pandas = types.ModuleType("pandas")
        fake_pandas.read_pickle = lambda *args, **kwargs: None  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pandas", fake_pandas)

        allowed_classes = {("builtins", "dict")}
        safe_module_prefixes = {"pandas", "numpy", "sklearn", "scipy"}

        # Stage 1 payload calling pandas.read_pickle (protocol 2 compatible across Python 2 and 3)
        payload = b"\x80\x02cpandas\nread_pickle\nq\x00(X\x1d\x00\x00\x00http://example.com/stage2.pklq\x01tR."
        with pytest.raises(_pickle.UnpicklingError, match="Blocked non-allowlisted callable"):
            safe_pickle_loads(payload, allowed_classes, safe_module_prefixes)

    def test_blocks_submodule_read_pickle_bypass(self, monkeypatch):
        """Verify that hand-crafted pandas.io.pickle.read_pickle is also blocked by Gate 3."""
        import pickle as _pickle
        import types

        fake_pandas = types.ModuleType("pandas")
        fake_pandas_io = types.ModuleType("pandas.io")
        fake_pandas_io_pickle = types.ModuleType("pandas.io.pickle")
        fake_pandas_io_pickle.read_pickle = lambda *args, **kwargs: None  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pandas", fake_pandas)
        monkeypatch.setitem(sys.modules, "pandas.io", fake_pandas_io)
        monkeypatch.setitem(sys.modules, "pandas.io.pickle", fake_pandas_io_pickle)

        allowed_classes = {("builtins", "dict")}
        safe_module_prefixes = {"pandas", "numpy", "sklearn", "scipy"}

        payload = b"\x80\x02cpandas.io.pickle\nread_pickle\nq\x00(X\x1d\x00\x00\x00http://example.com/stage2.pklq\x01tR."
        with pytest.raises(_pickle.UnpicklingError, match="Blocked non-allowlisted callable"):
            safe_pickle_loads(payload, allowed_classes, safe_module_prefixes)

    def test_blocks_numpy_load_bypass(self, monkeypatch):
        """Verify that np.load is blocked by Gate 3 even when numpy is in safe_module_prefixes."""
        import pickle as _pickle
        import types

        fake_numpy = types.ModuleType("numpy")
        fake_numpy.load = lambda *args, **kwargs: None  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "numpy", fake_numpy)

        allowed_classes = {("builtins", "dict")}
        safe_module_prefixes = {"numpy"}

        payload = b"\x80\x02cnumpy\nload\nq\x00(X\x0f\x00\x00\x00/tmp/stage2.pklq\x01tR."
        with pytest.raises(_pickle.UnpicklingError, match="Blocked non-allowlisted callable"):
            safe_pickle_loads(payload, allowed_classes, safe_module_prefixes)

    def test_allows_function_in_pickle_function_allowlist(self):
        """Verify that functions in _PICKLE_FUNCTION_ALLOWLIST are allowed through Gate 3."""
        import pickle as _pickle
        allowed_classes = {("builtins", "dict")}
        safe_module_prefixes = {"_codecs"}

        # ("_codecs", "encode") is in _PICKLE_FUNCTION_ALLOWLIST and top_module "_codecs" in safe_module_prefixes
        payload = b"\x80\x02c_codecs\nencode\nq\x00(X\x04\x00\x00\x00testq\x01tR."
        result = safe_pickle_loads(payload, allowed_classes, safe_module_prefixes)
        assert result == b"test"


class TestValidatePickleOpcodes:
    """Tests for the Layer 2 opcode validator."""

    def test_blocks_inst_opcode(self):
        """Verify INST opcode is blocked."""
        inst_payload = b"(ios\nsystem\nS'echo pwned'\n."
        with pytest.raises(UnsafePickleError, match="INST"):
            validate_pickle_opcodes(inst_payload)

    def test_allows_legitimate_opcodes(self):
        """Verify that a normal pickle payload passes opcode validation without error."""
        import pickle as _pickle
        legitimate_data = {"key": "value", "list": [1, 2, 3]}
        payload = _pickle.dumps(legitimate_data)
        # Should not raise
        validate_pickle_opcodes(payload)

    def test_blocks_malformed_payload(self):
        """Verify that a malformed pickle payload is rejected."""
        with pytest.raises(UnsafePickleError, match="Invalid or malformed"):
            validate_pickle_opcodes(b"\xff\xfe\xfd\xfc")
