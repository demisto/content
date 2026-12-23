import demistomock as demisto
import pytest
from CommonServerPython import DemistoException
from MicrosoftGraphSearch import main


@pytest.mark.parametrize(
    "id_params, expected_auth_id",
    [
        ({"creds_auth_id": {"identifier": "visible-id"}}, "visible-id"),
        ({"creds_auth_id": {"identifier": "visible-id", "password": "masked-id"}}, "visible-id"),
        ({"creds_auth_id": {"identifier": "", "password": "masked-id"}}, "masked-id"),
        ({"creds_auth_id": {"password": "masked-id"}}, "masked-id"),
    ],
)
def test_main_auth_id_precedence(mocker, id_params, expected_auth_id):
    """
    Given:
        - Different combinations of the 'creds_auth_id' credentials param (identifier and/or password).
    When:
        - main() is called with the test-module command.
    Then:
        - MsGraphClient is instantiated with auth_and_token_url (2nd positional argument) by precedence:
          'creds_auth_id.identifier' > 'creds_auth_id.password'.
    """
    params = {"creds_enc_key": {"password": "enc-key"}, **id_params}
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch("MicrosoftGraphSearch.get_integration_context", return_value={})
    mock_client_cls = mocker.patch("MicrosoftGraphSearch.MsGraphClient")
    mocker.patch("MicrosoftGraphSearch.return_results")
    mocker.patch("MicrosoftGraphSearch.return_error")

    main()

    assert mock_client_cls.call_args[0][1] == expected_auth_id


def test_main_raises_when_auth_id_missing(mocker):
    """
    Given:
        - The 'creds_auth_id' param is not provided.
    When:
        - main() is called.
    Then:
        - A DemistoException "ID or Client ID must be provided." is raised and no client is created.
    """
    params = {"creds_enc_key": {"password": "enc-key"}}
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "command", return_value="test-module")
    mock_client_cls = mocker.patch("MicrosoftGraphSearch.MsGraphClient")

    with pytest.raises(DemistoException, match="ID or Client ID must be provided."):
        main()
    mock_client_cls.assert_not_called()
