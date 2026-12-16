import json


def util_load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.loads(f.read())


def test_gra_fetch_users(requests_mock):
    """Unit test
    Given
    - fetch gra users
    - command args page , max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-users.json")
    requests_mock.get("https://test.com/api/users", json=mock_response)
    api_url = "/users"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Users", "employeeId", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Users"
    assert response.outputs_key_field == "employeeId"


def test_gra_fetch_accounts(requests_mock):
    """Unit test
    Given
    - fetch gra accounts
    - command args page , max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-accounts.json")
    requests_mock.get("https://test.com/api/v1/accounts", json=mock_response)
    api_url = "/v1/accounts"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Accounts", "id", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Accounts"
    assert response.outputs_key_field == "id"


def test_gra_fetch_active_resource_accounts(requests_mock):
    """Unit test
    Given
    - fetch gra active resource accounts
    - command args page , max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-active-resource-accounts.json")
    requests_mock.get("https://test.com/api/resources/Linux/accounts", json=mock_response)
    api_url = "/resources/Linux/accounts"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Active.Resource.Accounts", "id", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Active.Resource.Accounts"
    assert response.outputs_key_field == "id"


def test_gra_fetch_user_accounts(requests_mock):
    """Unit test
    Given
    - fetch gra users accounts
    - command args page , max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-user-accounts.json")
    requests_mock.get("https://test.com/api/v1/users/accounts", json=mock_response)
    api_url = "/v1/users/accounts"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.User.Accounts", "id", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.User.Accounts"
    assert response.outputs_key_field == "id"


def test_gra_fetch_resource_highrisk_accounts(requests_mock):
    """Unit test
    Given
    - fetch gra resource high risk accounts
    - command args page , max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-resource-highrisk-accounts.json")
    requests_mock.get("https://test.com/api/resources/Linux/accounts/highrisk", json=mock_response)
    api_url = "/resources/Linux/accounts/highrisk"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Resource.Highrisk.Accounts", "id", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Resource.Highrisk.Accounts"
    assert response.outputs_key_field == "id"


def test_gra_fetch_hpa(requests_mock):
    """Unit test
    Given
    - fetch high privileged accounts
    - command args page , max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-hpa.json")
    requests_mock.get("https://test.com/api/v1/accounts/highprivileged", json=mock_response)
    api_url = "/v1/accounts/highprivileged"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Hpa", "id", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Hpa"
    assert response.outputs_key_field == "id"


def test_gra_fetch_resource_hpa(requests_mock):
    """Unit test
    Given
    - fetch high privileged accounts for resource
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-resource-hpa.json")
    requests_mock.get("https://test.com/api/resources/Linux/accounts/highprivileged", json=mock_response)
    api_url = "/resources/Linux/accounts/highprivileged"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Resource.Hpa", "id", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Resource.Hpa"
    assert response.outputs_key_field == "id"


def test_gra_fetch_orphan_accounts(requests_mock):
    """Unit test
    Given
    - fetch orphan accounts
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-orphan-accounts.json")
    requests_mock.get("https://test.com/api/v1/accounts/orphan", json=mock_response)
    api_url = "/v1/accounts/orphan"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Orphan.Accounts", "id", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Orphan.Accounts"
    assert response.outputs_key_field == "id"


def test_gra_fetch_resource_orphan_accounts(requests_mock):
    """Unit test
    Given
    - fetch orphan accounts for resource
    - command args page, max, resource
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-resource-orphan-accounts.json")
    requests_mock.get("https://test.com/api/resources/Linux/accounts/orphan", json=mock_response)
    api_url = "/resources/Linux/accounts/orphan"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Resource.Orphan.Accounts", "id", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Resource.Orphan.Accounts"
    assert response.outputs_key_field == "id"


def test_gra_user_activities(requests_mock):
    """Unit test
    Given
    - fetch gra user activities
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-user-activities.json")
    requests_mock.get("https://test.com/api/v1/user/activity", json=mock_response)
    api_url = "/v1/user/activity"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.User.Activity", "id", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.User.Activity"
    assert response.outputs_key_field == "id"


def test_fetch_gra_users_details(requests_mock):
    """Unit test
    Given
    - fetch gra user details
    - command args page, max, employeeId
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-users-details.json")
    requests_mock.get("https://test.com/api/users/AB1234", json=mock_response)
    api_url = "/users/AB1234"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.User", "employeeId", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.User"
    assert response.outputs_key_field == "employeeId"


def test_gra_highRisk_users(requests_mock):
    """Unit test
    Given
    - fetch gra high risk users
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-highRisk-users.json")
    requests_mock.get("https://test.com/api/users/highrisk", json=mock_response)
    api_url = "/users/highrisk"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Highrisk.Users", "employeeId", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Highrisk.Users"
    assert response.outputs_key_field == "employeeId"


def test_gra_cases(requests_mock):
    """Unit test
    Given
    - fetch gra cases as per status
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-cases.json")
    requests_mock.get("https://test.com/api/cases/OPEN", json=mock_response)
    api_url = "/cases/OPEN"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, api_url, "Gra.Cases", "caseId", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Cases"
    assert response.outputs_key_field == "caseId"


def test_fetch_user_anomalies(requests_mock):
    """Unit test
    Given
    - fetch gra user anomalies
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra fetch users command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-user-anomalies.json")
    requests_mock.get("https://test.com/api/users/AB1234/anomalies/", json=mock_response)
    anomaly_url = "/users/AB1234/anomalies/"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, anomaly_url, "Gra.User.Anomalies", "anomaly_name", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.User.Anomalies"
    assert response.outputs_key_field == "anomaly_name"


def test_module(monkeypatch):
    """
    Given
    - Gurucul GRA test application
    When
    - mock the demisto params.
    - mock the Client's generate_token
    Then
    - run the test_module command using the Client
    Validate The response is ok.
    """
    from GuruculGRA import Client, test_module_command

    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    monkeypatch.setattr(client, "validate_api_key", lambda: None)
    result = test_module_command(client)
    assert result == "ok"


def test_gra_case_action(requests_mock):
    """Unit test
    Given
    - gra case action
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra case action command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-case-action.json")
    requests_mock.get("https://test.com/api/cases/closeCase", json=mock_response)
    cases_url = "/cases/closeCase"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, cases_url, "Gra.Case.Action", "caseId", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Case.Action"
    assert response.outputs_key_field == "caseId"


def test_gra_case_action_anomaly(requests_mock):
    """Unit test
    Given
    - gra case action
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra case action anomaly command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-case-action-anomaly.json")
    requests_mock.get("https://test.com/api/cases/closeCaseAnomaly", json=mock_response)
    cases_url = "/cases/closeCaseAnomaly"
    params = {"page": 1, "max": 10}
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, cases_url, "Gra.Cases.Action.Anomaly", "caseId", params)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Cases.Action.Anomaly"
    assert response.outputs_key_field == "caseId"


def test_gra_investigate_anomaly_summary(requests_mock):
    """Unit test
    Given
    - gra investigate anomaly summary
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra investigate anomaly summary command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-investigate-anomaly-summary.json")
    requests_mock.get("https://test.com/api/investigateAnomaly/v1/anomalySummary", json=mock_response)
    investigateAnomaly_url = "/investigateAnomaly/v1/anomalySummary"
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, investigateAnomaly_url, "Gra.Investigate.Anomaly.Summary", "modelId", None)
    mock_response_array = []
    mock_response_array.append(mock_response)
    assert response.outputs == mock_response_array
    assert response.outputs_prefix == "Gra.Investigate.Anomaly.Summary"
    assert response.outputs_key_field == "modelId"


def test_gra_analytical_features_entity_value(requests_mock):
    """Unit test
    Given
    - gra analytical features entity value
    - command args page, max
    - command raw response
    When
    - mock the Client's send_request.
    Then
    - run the gra investigate anomaly summary command using the Client
    Validate the output with mock response
    Validate the output prefix
    Validate key field
    """
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-analytical-features-entity-value.json")
    requests_mock.get("https://test.com/api/profile/analyticalFeatures", json=mock_response)
    investigateAnomaly_url = "/profile/analyticalFeatures"
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, investigateAnomaly_url, "Gra.Analytical.Features.Entity.Value", "entityID", None)
    mock_response_array = []
    mock_response_array.append(mock_response)
    assert response.outputs == mock_response_array
    assert response.outputs_prefix == "Gra.Analytical.Features.Entity.Value"
    assert response.outputs_key_field == "entityID"


def test_analytical_api_date_range_case_mm_dd_yyyy():
    """Case GRA riskDate stays the same calendar day (no timezone convert)."""
    from GuruculGRA import _analytical_api_date_range

    from_date, to_date = _analytical_api_date_range("01/01/2021 00:00:00", "01/01/2021 00:00:00", "Asia/Kolkata")
    assert from_date == "2021-01-01 00:00:00"
    assert to_date == "2021-01-01 23:59:59"


def test_analytical_api_date_range_yyyy_mm_dd():
    """War Room yyyy-MM-dd is unchanged besides appending times."""
    from GuruculGRA import _analytical_api_date_range

    from_date, to_date = _analytical_api_date_range("2021-01-01", "2021-01-01", "UTC")
    assert from_date == "2021-01-01 00:00:00"
    assert to_date == "2021-01-01 23:59:59"


def test_analytical_api_date_range_iso_utc_to_kolkata():
    """Incident fetch ISO UTC is converted to the GRA server timezone calendar day."""
    from GuruculGRA import _analytical_api_date_range

    from_date, to_date = _analytical_api_date_range("2026-08-27T18:30:00.000Z", "2026-08-27T18:30:00.000Z", "Asia/Kolkata")
    assert from_date == "2026-08-28 00:00:00"
    assert to_date == "2026-08-28 23:59:59"


def test_anomaly_grid_row_keeps_gra_value_case_and_blanks_null():
    from GuruculGRA import _anomaly_grid_row

    row = _anomaly_grid_row(
        {
            "anomalyName": "deleted access key",
            "assignee": "graadmin",
            "assigneeType": "role",
            "datasourcename": "3com",
            "riskAcceptedDate": None,
            "riskScore": 91,
            "status": "Open",
        }
    )
    assert row["anomalyname"] == "deleted access key"
    assert row["assigneetype"] == "role"
    assert row["status"] == "Open"
    assert row["riskaccepteddate"] == ""
    assert row["riskscore"] == 91


def test_fetch_gra_incidents_bootstrap_uses_dates(requests_mock):
    """First incident fetch uses date window and stores maxIncidentId."""
    from GuruculGRA import Client, fetch_gra_incidents

    mock_response = util_load_json("test_data/gra-incidents.json")
    requests_mock.get("https://test.com/api/incidents/v1/opendate", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    first_fetch_time = 1600000000

    next_run, incidents = fetch_gra_incidents(client, max_results=25, last_run={}, first_fetch_time=first_fetch_time)

    assert len(incidents) == 2
    assert next_run == {"maxIncidentId": 34}
    assert "last_fetch" not in next_run
    request = requests_mock.request_history[0]
    assert "startdate" in request.qs
    assert "enddate" in request.qs
    assert "maxincidentid" not in request.qs
    raw = json.loads(incidents[0]["rawJSON"])
    anomaly = raw["anomalies"][0]
    assert anomaly["datasourcename"] == "resourceName1"
    assert anomaly["anomalyname"] == "anomalyName1"
    assert "anomalyName" not in anomaly
    assert anomaly["status"] == "Open"
    assert anomaly["riskaccepteddate"] == ""


def test_fetch_gra_incidents_later_run_uses_max_id_only(requests_mock):
    """Subsequent incident fetch sends maxIncidentId without dates."""
    from GuruculGRA import Client, fetch_gra_incidents

    mock_response = util_load_json("test_data/gra-incidents.json")
    requests_mock.get("https://test.com/api/incidents/v1/opendate", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    next_run, incidents = fetch_gra_incidents(client, max_results=25, last_run={"maxIncidentId": 30}, first_fetch_time=1600000000)

    assert len(incidents) == 2
    assert next_run == {"maxIncidentId": 34}
    request = requests_mock.request_history[0]
    assert request.qs["maxincidentid"] == ["30"]
    assert "startdate" not in request.qs
    assert "enddate" not in request.qs


def test_fetch_gra_incidents_migrates_max_case_id(requests_mock):
    """Upgrade path: maxCaseId is reused as maxIncidentId when Incident cursor is missing."""
    from GuruculGRA import Client, fetch_gra_incidents

    mock_response = util_load_json("test_data/gra-incidents.json")
    requests_mock.get("https://test.com/api/incidents/v1/opendate", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    next_run, incidents = fetch_gra_incidents(
        client, max_results=25, last_run={"maxCaseId": 30, "last_fetch": 1600000000}, first_fetch_time=1600000000
    )

    assert len(incidents) == 2
    assert next_run == {"maxIncidentId": 34}
    request = requests_mock.request_history[0]
    assert request.qs["maxincidentid"] == ["30"]
    assert "startdate" not in request.qs
    assert "enddate" not in request.qs


def test_fetch_gra_incidents_empty_preserves_max_id(requests_mock):
    """Empty page keeps the previous maxIncidentId cursor."""
    from GuruculGRA import Client, fetch_gra_incidents

    requests_mock.get("https://test.com/api/incidents/v1/opendate", json=[])
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    next_run, incidents = fetch_gra_incidents(client, max_results=25, last_run={"maxIncidentId": 50}, first_fetch_time=1600000000)

    assert incidents == []
    assert next_run == {"maxIncidentId": 50}


def test_fetch_gra_incidents_pages_until_short_page(requests_mock):
    """max_fetch is page size; drain pages with a stable cursor; last-run max is across all pages."""
    from GuruculGRA import Client, fetch_gra_incidents

    page1 = [
        {"incidentId": 31, "entity": "a", "openDate": "10/13/2020 18:12:59"},
        {"incidentId": 32, "entity": "b", "openDate": "10/13/2020 18:12:59"},
    ]
    page2 = [
        {"incidentId": 33, "entity": "c", "openDate": "10/13/2020 18:12:59"},
        {"incidentId": 34, "entity": "d", "openDate": "10/13/2020 18:12:59"},
    ]
    page3 = [{"incidentId": 35, "entity": "e", "openDate": "10/13/2020 18:12:59"}]
    requests_mock.get(
        "https://test.com/api/incidents/v1/opendate",
        [{"json": page1}, {"json": page2}, {"json": page3}],
    )
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    next_run, incidents = fetch_gra_incidents(client, max_results=2, last_run={"maxIncidentId": 30}, first_fetch_time=1600000000)

    assert len(incidents) == 5
    assert next_run == {"maxIncidentId": 35}
    assert [req.qs["page"][0] for req in requests_mock.request_history] == ["1", "2", "3"]
    assert all(req.qs["maxincidentid"] == ["30"] for req in requests_mock.request_history)


def test_fetch_gra_alerts_bootstrap_uses_dates(requests_mock):
    """First alert fetch uses date window and stores maxAlertId."""
    from GuruculGRA import Client, fetch_gra_alerts

    mock_response = util_load_json("test_data/gra-alerts.json")
    requests_mock.get("https://test.com/api/alerts/v1/OPEN", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    next_run, incidents = fetch_gra_alerts(client, max_results=25, last_run={}, first_fetch_time=1600000000)

    assert len(incidents) == 1
    assert next_run == {"maxAlertId": 101}
    assert "last_fetch_alert" not in next_run
    request = requests_mock.request_history[0]
    assert "startdate" in request.qs
    assert "enddate" in request.qs
    assert "maxalertid" not in request.qs
    raw = json.loads(incidents[0]["rawJSON"])
    assert raw["datasourcename"] == "Okta"
    assert "analyticalFeatures" not in raw


def test_fetch_gra_alerts_later_run_uses_max_id_only(requests_mock):
    """Subsequent alert fetch sends maxAlertId without dates."""
    from GuruculGRA import Client, fetch_gra_alerts

    mock_response = util_load_json("test_data/gra-alerts.json")
    requests_mock.get("https://test.com/api/alerts/v1/OPEN", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    next_run, incidents = fetch_gra_alerts(client, max_results=25, last_run={"maxAlertId": 100}, first_fetch_time=1600000000)

    assert len(incidents) == 1
    assert next_run == {"maxAlertId": 101}
    request = requests_mock.request_history[0]
    assert request.qs["maxalertid"] == ["100"]
    assert "startdate" not in request.qs
    assert "enddate" not in request.qs


def test_fetch_gra_alerts_pages_until_short_page(requests_mock):
    """max_fetch is page size; drain pages with a stable cursor; last-run max is across all pages."""
    from GuruculGRA import Client, fetch_gra_alerts

    def _alert(alert_id: int) -> dict:
        return {
            "alertId": alert_id,
            "anomalyName": f"a{alert_id}",
            "entity": "jdoe",
            "detectionTimestamp": "2026-07-12T08:15:00",
        }

    requests_mock.get(
        "https://test.com/api/alerts/v1/OPEN",
        [
            {"json": [_alert(101), _alert(102)]},
            {"json": [_alert(103), _alert(104)]},
            {"json": [_alert(105)]},
        ],
    )
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    next_run, incidents = fetch_gra_alerts(client, max_results=2, last_run={"maxAlertId": 100}, first_fetch_time=1600000000)

    assert len(incidents) == 5
    assert next_run == {"maxAlertId": 105}
    assert [req.qs["page"][0] for req in requests_mock.request_history] == ["1", "2", "3"]
    assert all(req.qs["maxalertid"] == ["100"] for req in requests_mock.request_history)


def test_gra_incidents(requests_mock):
    """Unit test for gra-incidents list command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-incidents.json")
    requests_mock.get("https://test.com/api/incidents/v1/OPEN", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, "/incidents/v1/OPEN", "Gra.Incidents", "incidentId", {"page": 1, "max": 10})
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Incidents"
    assert response.outputs_key_field == "incidentId"


def test_gra_incident_action(requests_mock):
    """Unit test for gra-incident-action POST command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-incident-action.json")
    requests_mock.post("https://test.com/api/incidents/closeIncident", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    post_url = json.dumps({"incidentId": 33, "subOption": "True Incident", "incidentComment": "closed"})
    response = fetch_record_command(
        client, "/incidents/closeIncident", "Gra.Incident.Action", "incidentId", {"page": 1, "max": 10}, post_url
    )
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Incident.Action"
    assert response.outputs_key_field == "incidentId"


def test_gra_incident_action_anomaly(requests_mock):
    """Unit test for gra-incident-action-anomaly POST command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-incident-action-anomaly.json")
    requests_mock.post("https://test.com/api/incidents/closeIncidentAnomaly", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    post_url = json.dumps(
        {
            "incidentId": 33,
            "anomalyNames": "anomalyName1",
            "subOption": "True Incident",
            "incidentComment": "closed",
        }
    )
    response = fetch_record_command(
        client,
        "/incidents/closeIncidentAnomaly",
        "Gra.Incident.Action.Anomaly",
        "incidentId",
        {"page": 1, "max": 10},
        post_url,
    )
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Incident.Action.Anomaly"
    assert response.outputs_key_field == "incidentId"


def test_gra_incidents_anomaly(requests_mock):
    """Unit test for gra-incidents-anomaly list command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-incidents-anomaly.json")
    requests_mock.get("https://test.com/api/v1/anomalies/33", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, "/v1/anomalies/33", "Gra.Incidents.anomalies", "incidentId", {"page": 1, "max": 10})
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Incidents.anomalies"
    assert response.outputs_key_field == "incidentId"


def test_gra_alerts(requests_mock):
    """Unit test for gra-alerts list command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-alerts.json")
    requests_mock.get("https://test.com/api/alerts/v1/OPEN", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, "/alerts/v1/OPEN", "Gra.Alerts", "alertId", {"page": 1, "max": 10})
    assert response.outputs == mock_response
    assert response.outputs[0]["datasourcename"] == "Okta"
    assert "analyticalFeatures" not in response.outputs[0]
    assert response.outputs_prefix == "Gra.Alerts"
    assert response.outputs_key_field == "alertId"


def test_build_alert_query_params_expression_only():
    """expression is sent as the expression query param; single quotes normalized."""
    from GuruculGRA import build_alert_query_params

    assert build_alert_query_params(None) == {}
    assert build_alert_query_params("") == {}
    expression = 'alert.resourceName IN ("aix") AND alert.severity IN ("high")'
    assert build_alert_query_params(expression) == {"expression": expression}
    assert build_alert_query_params(
        "alert.resourceName IN ('1password') AND alert.severity IN ('critical','high')"
    ) == {
        "expression": 'alert.resourceName IN ("1password") AND alert.severity IN ("critical","high")'
    }


def test_resolve_alert_expression_uses_instance(mocker):
    """Instance Alert expression is used (not a War Room command arg)."""
    from GuruculGRA import _resolve_alert_expression

    mocker.patch(
        "GuruculGRA.demisto.params",
        return_value={"alert_expression": 'alert.severity IN ("high")'},
    )
    assert _resolve_alert_expression() == 'alert.severity IN ("high")'
    mocker.patch("GuruculGRA.demisto.params", return_value={})
    assert _resolve_alert_expression() is None


def test_gra_alerts_sends_expression(requests_mock):
    """gra-alerts expression arg is sent as API expression (no fetchdata)."""
    from GuruculGRA import Client, fetch_records, build_alert_query_params

    mock_response = util_load_json("test_data/gra-alerts.json")
    requests_mock.get("https://test.com/api/alerts/v1/OPEN", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    expression = 'alert.resourceName IN ("1password", "3com") AND alert.severity IN ("critical","high")'
    params = {"page": 1, "max": 10}
    params.update(build_alert_query_params(alert_filter=expression))
    fetch_records(client, "/alerts/v1/OPEN", "Gra.Alerts", "alertId", params)
    assert "expression" in requests_mock.request_history[0].qs
    assert "fetchdata" not in requests_mock.request_history[0].qs
    assert requests_mock.request_history[0].qs["expression"][0] == expression.lower()


def test_fetch_gra_alerts_sends_expression(requests_mock):
    """Alert fetch sends instance Alert expression as API expression."""
    from GuruculGRA import Client, fetch_gra_alerts

    mock_response = util_load_json("test_data/gra-alerts.json")
    requests_mock.get("https://test.com/api/alerts/v1/OPEN", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    expression = 'alert.resourceName IN ("1password") AND alert.severity IN ("critical")'

    fetch_gra_alerts(
        client,
        max_results=25,
        last_run={"maxAlertId": 0},
        first_fetch_time=1600000000,
        alert_filter=expression,
    )

    qs = requests_mock.request_history[0].qs
    assert qs["expression"][0] == expression.lower()
    assert "fetchdata" not in qs
    assert "severity" not in qs
    assert "datasourcename" not in qs


def test_gra_alert_get(requests_mock):
    """Unit test for gra-alert-get command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-alert-get.json")
    requests_mock.get("https://test.com/api/alerts/v1/getAlert", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, "/alerts/v1/getAlert", "Gra.Alert", "alertId", {"id": 101})
    assert response.outputs == mock_response
    assert response.outputs[0]["datasourcename"] == "Okta"
    assert "datasourcename" in response.outputs[0]["analyticalFeatures"]
    assert response.outputs_prefix == "Gra.Alert"
    assert response.outputs_key_field == "alertId"


def test_gra_alert_action(requests_mock):
    """Unit test for gra-alert-action POST command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-alert-action.json")
    requests_mock.post("https://test.com/api/alerts/closeAlert", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    post_url = json.dumps(
        {
            "alertId": 101,
            "alertComment": "closed",
            "incidentType": "Incident",
            "subStatus": "True Positive",
        }
    )
    response = fetch_record_command(client, "/alerts/closeAlert", "Gra.Alert.Action", "alertId", {"page": 1, "max": 10}, post_url)
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Alert.Action"
    assert response.outputs_key_field == "alertId"


def test_gra_alert_comment(requests_mock):
    """Unit test for gra-alert-comment thin wrapper POST path."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-alert-action.json")
    requests_mock.post("https://test.com/api/alerts/addCommentOnAlert", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    post_url = json.dumps({"alertId": 101, "alertComment": "note"})
    response = fetch_record_command(
        client, "/alerts/addCommentOnAlert", "Gra.Alert.Action", "alertId", {"page": 1, "max": 10}, post_url
    )
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Alert.Action"
    assert response.outputs_key_field == "alertId"


def test_fetch_gra_alerts_empty_preserves_max_id(requests_mock):
    """Empty alert page keeps the previous maxAlertId cursor."""
    from GuruculGRA import Client, fetch_gra_alerts

    requests_mock.get("https://test.com/api/alerts/v1/OPEN", json=[])
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    next_run, incidents = fetch_gra_alerts(client, max_results=25, last_run={"maxAlertId": 100}, first_fetch_time=1600000000)

    assert incidents == []
    assert next_run == {"maxAlertId": 100}


def test_fetch_gra_alerts_occurred_uses_asia_kolkata(requests_mock):
    """Naive GRA detectionTimestamp is parsed in GRA server timezone for occurred and mapper rawJSON."""
    from GuruculGRA import Client, fetch_gra_alerts

    mock_response = [
        {
            "alertId": 1,
            "anomalyName": "Change Password Cases",
            "entity": "user3437",
            "detectionTimestamp": "08/28/2026 10:44:44",
        }
    ]
    requests_mock.get("https://test.com/api/alerts/v1/OPEN", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    _, incidents = fetch_gra_alerts(
        client, max_results=25, last_run={"maxAlertId": 0}, first_fetch_time=1600000000, gra_timezone="Asia/Kolkata"
    )

    raw = json.loads(incidents[0]["rawJSON"])
    assert "05:14:44" in incidents[0]["occurred"]
    assert "05:14:44" in raw["detectionTimestamp"]


def test_fetch_gra_alerts_occurred_utc_keeps_wall_clock(requests_mock):
    """Default UTC treats naive GRA detectionTimestamp as UTC wall-clock."""
    from GuruculGRA import Client, fetch_gra_alerts

    mock_response = [
        {
            "alertId": 1,
            "anomalyName": "Change Password Cases",
            "entity": "user3437",
            "detectionTimestamp": "08/28/2026 10:44:44",
        }
    ]
    requests_mock.get("https://test.com/api/alerts/v1/OPEN", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    _, incidents = fetch_gra_alerts(client, max_results=25, last_run={"maxAlertId": 0}, first_fetch_time=1600000000)

    raw = json.loads(incidents[0]["rawJSON"])
    assert "10:44:44" in incidents[0]["occurred"]
    assert "10:44:44" in raw["detectionTimestamp"]


def test_fetch_gra_incidents_open_date_uses_asia_kolkata(requests_mock):
    """Naive GRA openDate and riskDate are parsed in GRA server timezone."""
    from GuruculGRA import Client, fetch_gra_incidents

    mock_response = [
        {
            "incidentId": 33,
            "entity": "Parry Zanelli",
            "openDate": "10/13/2020 18:12:59",
            "riskDate": "10/13/2020 18:12:59",
        }
    ]
    requests_mock.get("https://test.com/api/incidents/v1/opendate", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    _, incidents = fetch_gra_incidents(
        client, max_results=25, last_run={"maxIncidentId": 0}, first_fetch_time=1600000000, gra_timezone="Asia/Kolkata"
    )

    raw = json.loads(incidents[0]["rawJSON"])
    assert "12:42:59" in incidents[0]["occurred"]
    assert "12:42:59" in raw["openDate"]
    assert "12:42:59" in raw["riskDate"]


def test_fetch_incidents_routes_to_alerts(requests_mock):
    """fetch_incidents with fetch_type=Alerts uses the alert fetch path."""
    from GuruculGRA import Client, fetch_incidents

    mock_response = util_load_json("test_data/gra-alerts.json")
    requests_mock.get("https://test.com/api/alerts/v1/OPEN", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})

    next_run, incidents = fetch_incidents(
        client=client,
        max_results=25,
        last_run={},
        first_fetch_time=1600000000,
        fetch_type="Alerts",
    )

    assert len(incidents) == 1
    assert next_run == {"maxAlertId": 101}


def test_gra_alert_assign(requests_mock):
    """Unit test for gra-alert-assign POST command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-alert-action.json")
    requests_mock.post("https://test.com/api/alerts/assignAlert", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    post_url = json.dumps(
        {
            "alertId": 101,
            "alertComment": "assigned",
            "assigneeType": "GRA_USER",
            "assigneeName": "analyst1",
        }
    )
    response = fetch_record_command(
        client, "/alerts/assignAlert", "Gra.Alert.Action", "alertId", {"page": 1, "max": 10}, post_url
    )
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Alert.Action"
    assert response.outputs_key_field == "alertId"


def test_gra_alert_in_progress(requests_mock):
    """Unit test for gra-alert-in-progress POST command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-alert-action.json")
    requests_mock.post("https://test.com/api/alerts/inProgressAlert", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    post_url = json.dumps({"alertId": 101, "alertComment": "working"})
    response = fetch_record_command(
        client, "/alerts/inProgressAlert", "Gra.Alert.Action", "alertId", {"page": 1, "max": 10}, post_url
    )
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Alert.Action"
    assert response.outputs_key_field == "alertId"


def test_gra_alert_update_history(requests_mock):
    """Unit test for gra-alert-update-history command."""
    from GuruculGRA import Client, fetch_record_command

    mock_response = [{"alertDetails": [{"actionName": "Comment", "comment": "note", "addedDate": "2026-07-12T08:15:00"}]}]
    requests_mock.get("https://test.com/api/alerts/getAlertUpdateHistory", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(client, "/alerts/getAlertUpdateHistory", "Gra.Alert.History", "alertId", {"alertId": 101})
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Alert.History"
    assert response.outputs_key_field == "alertId"


def test_gra_fetch_active_datasource_accounts(requests_mock):
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-active-datasource-accounts.json")
    requests_mock.get("https://test.com/api/datasources/accounts", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(
        client,
        "/datasources/accounts",
        "Gra.Active.Datasource.Accounts",
        "id",
        {"page": 1, "max": 10, "datasourcename": "Linux"},
    )
    assert response.outputs == mock_response
    assert response.outputs_prefix == "Gra.Active.Datasource.Accounts"
    assert response.outputs[0]["datasourcename"] == "Linux"
    assert requests_mock.request_history[0].qs["datasourcename"][0].lower() == "linux"


def test_gra_fetch_datasource_highrisk_accounts(requests_mock):
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-active-datasource-accounts.json")
    requests_mock.get("https://test.com/api/datasources/accounts/highrisk", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(
        client,
        "/datasources/accounts/highrisk",
        "Gra.Datasource.Highrisk.Accounts",
        "id",
        {"page": 1, "max": 10, "datasourcename": "Linux"},
    )
    assert response.outputs_prefix == "Gra.Datasource.Highrisk.Accounts"
    assert response.outputs[0]["datasourcename"] == "Linux"


def test_gra_fetch_datasource_hpa(requests_mock):
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-hpa.json")
    requests_mock.get("https://test.com/api/datasources/accounts/highprivileged", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(
        client,
        "/datasources/accounts/highprivileged",
        "Gra.Datasource.Hpa",
        "id",
        {"page": 1, "max": 10, "datasourcename": "Linux"},
    )
    assert response.outputs_prefix == "Gra.Datasource.Hpa"
    assert "datasourcename" in response.outputs[0]


def test_gra_fetch_datasource_orphan_accounts(requests_mock):
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-orphan-accounts.json")
    requests_mock.get("https://test.com/api/datasources/accounts/orphan", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(
        client,
        "/datasources/accounts/orphan",
        "Gra.Datasource.Orphan.Accounts",
        "id",
        {"page": 1, "max": 10, "datasourcename": "Windows Security"},
    )
    assert response.outputs_prefix == "Gra.Datasource.Orphan.Accounts"
    assert "datasourcename" in response.outputs[0]


def test_gra_user_activities_uses_datasource_name_key(requests_mock):
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-user-activities.json")
    requests_mock.get("https://test.com/api/v1/user/activity", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(
        client, "/v1/user/activity", "Gra.User.Activity", "employee_id", {"page": 1, "max": 10, "id": "AB1234"}
    )
    assert response.outputs[0]["datasource_name"] == "Windows Security"
    assert "resource_name" not in response.outputs[0]


def test_legacy_resource_accounts_route_unchanged(requests_mock):
    from GuruculGRA import Client, fetch_record_command

    mock_response = util_load_json("test_data/gra-fetch-active-resource-accounts.json")
    requests_mock.get("https://test.com/api/resources/Linux/accounts", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authentication": "Bearer some_api_key"})
    response = fetch_record_command(
        client, "/resources/Linux/accounts", "Gra.Active.Resource.Accounts", "id", {"page": 1, "max": 10}
    )
    assert response.outputs_prefix == "Gra.Active.Resource.Accounts"
    assert response.outputs[0]["resource"] == "Linux"


def test_normalize_search_expression_single_quotes():
    from GuruculGRA import _normalize_search_expression

    assert _normalize_search_expression("gra.alertid='AL-101'") == 'gra.alertid="AL-101"'
    assert _normalize_search_expression("gra.alertid = 'AL-101' and datasourcename='Okta'") == (
        'gra.alertid = "AL-101" and datasourcename="Okta"'
    )
    assert _normalize_search_expression('gra.alertid="AL-101"') == 'gra.alertid="AL-101"'
    assert _normalize_search_expression('name="O\'Brien"') == 'name="O\'Brien"'


def test_resolve_search_events_dates_alert_omits_and_other_defaults_24h():
    from datetime import datetime, timedelta
    from GuruculGRA import API_DATE_FORMAT, _resolve_search_events_dates

    assert _resolve_search_events_dates('gra.alertid="AL-1"', None, None) == (None, None)
    assert _resolve_search_events_dates('gra.incidentid="IN-1"', None, None) == (None, None)

    from_date, to_date = _resolve_search_events_dates('datasourcename="Okta"', None, None, "Asia/Kolkata")
    assert from_date is not None
    assert to_date is not None
    start = datetime.strptime(from_date, API_DATE_FORMAT)
    end = datetime.strptime(to_date, API_DATE_FORMAT)
    assert end - start == timedelta(hours=24)

    assert _resolve_search_events_dates(
        'datasourcename="Okta"', "2026-07-12 00:00:00", "2026-07-12 23:59:59", "Asia/Kolkata"
    ) == ("2026-07-12 00:00:00", "2026-07-12 23:59:59")

    try:
        _resolve_search_events_dates('datasourcename="Okta"', "2026-07-12 00:00:00", None)
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert "from_date" in str(exc)
        assert "to_date" in str(exc)


def test_default_search_events_last_24h_uses_gra_timezone(monkeypatch):
    from datetime import UTC, datetime
    import GuruculGRA as gra

    fixed_utc = datetime(2026, 11, 27, 12, 0, 0, tzinfo=UTC)

    class _FixedDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            if tz is None:
                return fixed_utc.replace(tzinfo=None)
            return fixed_utc.astimezone(tz)

    monkeypatch.setattr(gra, "datetime", _FixedDateTime)

    from_date, to_date = gra._default_search_events_last_24h("Asia/Kolkata")
    # 12:00 UTC == 17:30 Asia/Kolkata
    assert to_date == "2026-11-27 17:30:00"
    assert from_date == "2026-11-26 17:30:00"

    from_utc, to_utc = gra._default_search_events_last_24h("UTC")
    assert to_utc == "2026-11-27 12:00:00"
    assert from_utc == "2026-11-26 12:00:00"

    # Invalid timezone falls back to UTC
    from_bad, to_bad = gra._default_search_events_last_24h("Not/AZone")
    assert (from_bad, to_bad) == (from_utc, to_utc)


def test_gra_search_events_omits_dates_for_alert_expression(requests_mock):
    """Alert/incident expressions can omit dates so the API resolves the range."""
    from GuruculGRA import Client, search_events_command
    from urllib.parse import unquote_plus

    mock_response = util_load_json("test_data/gra-search-events.json")
    requests_mock.post("https://test.com/api/v1/searchBigDataEvents", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authorization": "Bearer some_api_key"})

    result = search_events_command(client, {"expression": "gra.alertid='AL-101'"})

    assert result.outputs_prefix == "Gurucul.Event"
    assert len(result.outputs) == 2
    assert result.outputs[0]["gra.alertid"] == "AL-101"
    request = requests_mock.request_history[0]
    assert request.method == "POST"
    body = unquote_plus(request.text)
    assert 'expression=gra.alertid="AL-101"' in body
    assert "eventFromDate" not in body
    assert "eventToDate" not in body
    assert "includeRawMessage=false" in body
    assert "max=25" in body
    assert "page=1" in body


def test_gra_search_events_defaults_last_24h_without_alert_or_incident(requests_mock):
    from GuruculGRA import Client, search_events_command
    from urllib.parse import unquote_plus

    requests_mock.post(
        "https://test.com/api/v1/searchBigDataEvents",
        json={"Status": "OK", "Result": []},
    )
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authorization": "Bearer some_api_key"})

    search_events_command(client, {"expression": "datasourcename='Okta'"})

    body = unquote_plus(requests_mock.request_history[0].text)
    assert "eventFromDate=" in body
    assert "eventToDate=" in body


def test_gra_search_events_sends_dates_and_include_raw(requests_mock):
    from GuruculGRA import Client, search_events_command

    mock_response = util_load_json("test_data/gra-search-events.json")
    requests_mock.post("https://test.com/api/v1/searchBigDataEvents", json=mock_response)
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authorization": "Bearer some_api_key"})

    result = search_events_command(
        client,
        {
            "expression": 'gra.alertid = "AL-101"',
            "from_date": "2026-07-12 00:00:00",
            "to_date": "2026-07-12 23:59:59",
            "include_raw": "true",
            "page": "1",
            "max": "50",
            "limit": "100",
        },
    )

    assert len(result.outputs) == 2
    body = requests_mock.request_history[0].text
    assert "eventFromDate=2026-07-12+00%3A00%3A00" in body or "eventFromDate=2026-07-12 00:00:00" in body
    assert "includeRawMessage=true" in body
    assert "max=50" in body


def test_gra_search_events_pages_until_limit(requests_mock):
    from GuruculGRA import Client, search_events_command

    page1 = {
        "Status": "OK",
        "Result": [{"eventdate": "2026-07-12 08:00:00", "n": 1}, {"eventdate": "2026-07-12 08:01:00", "n": 2}],
    }
    page2 = {
        "Status": "OK",
        "Result": [{"eventdate": "2026-07-12 08:02:00", "n": 3}, {"eventdate": "2026-07-12 08:03:00", "n": 4}],
    }
    requests_mock.post("https://test.com/api/v1/searchBigDataEvents", [{"json": page1}, {"json": page2}])
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authorization": "Bearer some_api_key"})

    result = search_events_command(
        client,
        {
            "expression": 'datasourcename = "Okta"',
            "from_date": "2026-07-12 00:00:00",
            "to_date": "2026-07-12 23:59:59",
            "max": "2",
            "limit": "3",
        },
    )

    assert [e["n"] for e in result.outputs] == [1, 2, 3]
    assert len(requests_mock.request_history) == 2
    assert "max=2" in requests_mock.request_history[0].text
    assert "max=1" in requests_mock.request_history[1].text
    assert "page=2" in requests_mock.request_history[1].text


def test_gra_search_events_treats_trailing_400_no_data_as_eof(requests_mock):
    """Exact multiples of max fetch an empty next page; GRA returns 400 instead of []."""
    from GuruculGRA import Client, search_events_command

    page1 = {
        "Status": "OK",
        "Result": [{"eventdate": "2026-07-12 08:00:00", "n": 1}, {"eventdate": "2026-07-12 08:01:00", "n": 2}],
    }
    page2 = {
        "Status": "OK",
        "Result": [{"eventdate": "2026-07-12 08:02:00", "n": 3}, {"eventdate": "2026-07-12 08:03:00", "n": 4}],
    }
    requests_mock.post(
        "https://test.com/api/v1/searchBigDataEvents",
        [
            {"json": page1},
            {"json": page2},
            {"status_code": 400, "json": {"Status": "ERROR", "Message": "No data to display"}},
        ],
    )
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authorization": "Bearer some_api_key"})

    result = search_events_command(
        client,
        {
            "expression": 'datasourcename = "Okta"',
            "from_date": "2026-07-12 00:00:00",
            "to_date": "2026-07-12 23:59:59",
            "max": "2",
            "limit": "100",
        },
    )

    assert [e["n"] for e in result.outputs] == [1, 2, 3, 4]
    assert len(requests_mock.request_history) == 3
    assert "page=3" in requests_mock.request_history[2].text


def test_gra_search_events_first_page_400_no_data_returns_empty(requests_mock):
    from GuruculGRA import Client, search_events_command

    requests_mock.post(
        "https://test.com/api/v1/searchBigDataEvents",
        status_code=400,
        json={"Status": "ERROR", "Message": "No data to display"},
    )
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authorization": "Bearer some_api_key"})

    result = search_events_command(
        client,
        {
            "expression": 'datasourcename = "Okta"',
            "from_date": "2026-07-12 00:00:00",
            "to_date": "2026-07-12 23:59:59",
        },
    )

    assert result.outputs == []
    assert result.readable_output == "No events found."


def test_gra_search_events_passes_max_through(requests_mock):
    from GuruculGRA import Client, search_events_command

    requests_mock.post(
        "https://test.com/api/v1/searchBigDataEvents",
        json={"Status": "OK", "Result": []},
    )
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authorization": "Bearer some_api_key"})

    search_events_command(client, {"expression": 'gra.incidentid = "IN-1"', "max": "500"})

    assert "max=500" in requests_mock.request_history[0].text


def test_gra_search_events_requires_both_dates_or_neither():
    from GuruculGRA import Client, search_events_command

    client = Client(base_url="https://test.com/api", verify=False, headers={"Authorization": "Bearer some_api_key"})
    try:
        search_events_command(client, {"expression": 'gra.alertid = "AL-1"', "from_date": "2026-07-12 00:00:00"})
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert "from_date" in str(exc)
        assert "to_date" in str(exc)


def test_gra_search_events_async_raises(requests_mock):
    from CommonServerPython import DemistoException
    from GuruculGRA import Client, search_events_command

    requests_mock.post(
        "https://test.com/api/v1/searchBigDataEvents",
        json={
            "Status": "ACCEPTED",
            "Message": "Request accepted.",
            "Request Endpoint": "/api/v1/getAsyncQueryResults/token-1?page=1&max=25",
        },
    )
    client = Client(base_url="https://test.com/api", verify=False, headers={"Authorization": "Bearer some_api_key"})

    try:
        search_events_command(
            client,
            {
                "expression": 'datasourcename = "Okta"',
                "from_date": "2025-01-01 00:00:00",
                "to_date": "2025-01-02 00:00:00",
            },
        )
        raise AssertionError("expected DemistoException")
    except DemistoException as exc:
        assert "getAsyncQueryResults/token-1" in str(exc)
