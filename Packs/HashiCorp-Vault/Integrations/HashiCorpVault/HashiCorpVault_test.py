from unittest.mock import Mock, patch

import pytest

from HashiCorpVault import *


class MockHttpResponse:
    def __init__(self, json_data, status_code):
        self.content = json_data
        self.status_code = status_code

    def json(self):
        return self.content


mock_res = {"data": {"keys": ["1"]}}
mock_role_data = {"data": {"credential_type": "iam_user", "role_arns": "test"}}
mock_aws_credentials = {"data": {"access_key": "test", "secret_key": "test", "security_token": "test"}}
mock = Mock()
mock.side_effect = iter([{}, mock_res, {}, mock_res, mock_role_data, mock_aws_credentials, mock_res])


def test_send_request(mocker):
    res = MockHttpResponse({"test": "test"}, 200)
    mocker.patch.object(requests, "request", return_value=res)
    mocker.patch("HashiCorpVault.get_headers", return_value={})
    mocker.patch("HashiCorpVault.SERVER_URL", return_value="test")
    assert send_request("https://test.com") == {"test": "test"}


@patch("HashiCorpVault.send_request", mock)
def test_get_aws_secrets(mocker):
    mocker.patch("HashiCorpVault.SERVER_URL", return_value="test")
    mocker.patch(
        "CommonServerPython.get_integration_context",
        return_value={"configs": [{"path": "aws", "version": "2", "type": "AWS", "ttl": "2200"}]},
    )
    get_aws_secrets("test", False, None, None)
    assert mock.call_args.args[0] == "test/roles"
    get_aws_secrets("test", False, None, None)
    assert mock.call_args.args[0] == "test/roles/1"
    # test aws_roles_list
    assert get_aws_secrets("test", False, ["1"], None) == [{"name": "1", "password": "test@@@test", "user": "test"}]


def test_get_headers():
    assert get_headers() == {"Content-Type": "application/json", "X-Vault-Request": "true"}


def test_list_secrets_engines(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert list_secrets_engines() == {}


def test_list_secrets(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert list_secrets("test", "2") == {}


def test_get_secret_metadata(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert get_secret_metadata("test", "test") == {}


def test_delete_secret(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert delete_secret("test", "test", "test") == {}


def test_undelete_secret(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert undelete_secret("test", "test", "test") == {}


def test_destroy_secret(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert destroy_secret("test", "test", "test") == {}


def test_list_policies(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert list_policies() == {}


def test_get_policy(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert get_policy("test") == {}


def test_get_ch_secret(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert get_ch_secret("test", "test") == {}


def test_get_kv2_secret(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert get_kv2_secret("test", "test") == {}


def test_get_kv1_secret(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert get_kv1_secret("test", "test") == {}


def test_unseal_vault(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert unseal_vault("test", "test") == {}


def test_seal_vault(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert seal_vault() == {}


def test_disable_engine(mocker):
    mocker.patch("HashiCorpVault.send_request", return_value={})
    assert disable_engine("test") == {}


def test_generate_role_secret_command(mocker):
    """
    Given:
        A set of command arguments including role_name, meta_data, cidr_list, token_bound_cidrs, num_uses, and ttl_seconds.

    When:
        Executing the generate_role_secret_command function to generate a secret ID for a given role.

    Then:
        Verify that the send_request function is called with the correct path and body, and that the return_results function
        is called with the expected result containing the secret_id.
    """
    mock_demisto = mocker.patch("HashiCorpVault.demisto.args")
    mock_return_results = mocker.patch("HashiCorpVault.return_results")
    response = {"secret_id": "123"}
    mock_send_request = mocker.patch("HashiCorpVault.send_request", return_value=response)
    mock_demisto.return_value = {
        "role_name": "test_role",
        "meta_data": "test_metadata",
        "cidr_list": "",
        "token_bound_cidrs": "",
        "num_uses": "5",
        "ttl_seconds": "3600",
    }
    mock_send_request.return_value = {"secret_id": "123"}

    generate_role_secret_command()

    mock_send_request.assert_called_once_with(
        path="/auth/approle/role/test_role/secret-id",
        method="post",
        body={"metadata": "test_metadata", "ttl": 3600, "num_uses": 5},
    )
    mock_return_results.assert_called_once()
    result_call_args = mock_return_results.call_args[0][0]
    assert "secret_id" in result_call_args.readable_output
    assert result_call_args.readable_output["secret_id"] == "123"


def test_get_role_id_command(mocker):
    """
    Given:
        A set of command arguments including role_name.

    When:
        Executing the get_role_id_command function to retrieve the role ID for a given role.

    Then:
        Verify that the send_request function is called with the correct path, method, and body, and that the return_results
        function is called with the expected result containing the role_id.
    """
    mock_demisto_args = mocker.patch("HashiCorpVault.demisto.args")
    mock_return_results = mocker.patch("HashiCorpVault.return_results")
    mock_send_request = mocker.patch("HashiCorpVault.send_request")
    mock_demisto_args.return_value = {"role_name": "test_role"}
    mock_send_request.return_value = {"data": {"role_id": "12345"}}

    expected_path = "/auth/approle/role/test_role/role-id"
    expected_method = "get"
    expected_body = {"role_name": "test_role"}
    expected_outputs = {"Id": "12345", "Name": "test_role"}

    get_role_id_command()

    mock_send_request.assert_called_once_with(path=expected_path, method=expected_method, body=expected_body)
    mock_return_results.assert_called_once()
    result_call_args = mock_return_results.call_args[0][0]
    assert result_call_args.outputs == expected_outputs
    assert result_call_args.outputs_prefix == "HashiCorp.AppRole"


SSH_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"


@pytest.mark.parametrize(
    "secret_values, expected",
    [
        pytest.param(
            {"username": "admin", "password": "pass1"},
            {"name": "prod-server", "user": "admin", "password": "pass1", "sshkey": "", "workgroup": ""},
            id="username and password",
        ),
        pytest.param(
            {"username": "ubuntu", "certificate": SSH_KEY},
            {"name": "prod-server", "user": "ubuntu", "password": "", "sshkey": SSH_KEY, "workgroup": ""},
            id="username and certificate",
        ),
        pytest.param(
            {"username": "ubuntu", "password": "pass1", "certificate": SSH_KEY, "workgroup": "WG"},
            {"name": "prod-server", "user": "ubuntu", "password": "pass1", "sshkey": SSH_KEY, "workgroup": "WG"},
            id="all fields",
        ),
        pytest.param(
            {"certificate": SSH_KEY},
            {"name": "prod-server", "user": "", "password": "", "sshkey": SSH_KEY, "workgroup": ""},
            id="certificate only",
        ),
        pytest.param(
            {"username": "admin", "password": 0, "workgroup": None},
            {"name": "prod-server", "user": "admin", "password": "0", "sshkey": "", "workgroup": ""},
            id="non-string and null values",
        ),
    ],
)
def test_secret_to_credentials_structured(secret_values, expected):
    """
    Given:
        A secret that has at least one of the username, password, certificate or workgroup fields.
    When:
        Calling secret_to_credentials with use_structured_secrets enabled.
    Then:
        Verify one credential is returned, with the certificate mapped to sshkey and empty strings for missing fields.
    """
    result = secret_to_credentials(secret_values, "prod-server", concat_username=False, use_structured_secrets=True)

    assert result == [expected]


@pytest.mark.parametrize(
    "username, expected_name",
    [
        pytest.param("ubuntu", "prod-server_ubuntu", id="with username"),
        pytest.param("", "prod-server", id="without username"),
    ],
)
def test_secret_to_credentials_structured_concat_username(username, expected_name):
    """
    Given:
        A structured secret and concat_username enabled.
    When:
        Calling secret_to_credentials with use_structured_secrets enabled.
    Then:
        Verify the username is appended to the credential name only when it is not empty.
    """
    result = secret_to_credentials(
        {"username": username, "certificate": SSH_KEY}, "prod-server", concat_username=True, use_structured_secrets=True
    )

    assert result[0]["name"] == expected_name


@pytest.mark.parametrize("use_structured_secrets", [True, False])
def test_secret_to_credentials_legacy_format(use_structured_secrets):
    """
    Given:
        A secret in the legacy format (each key is a username and its value is the password).
    When:
        Calling secret_to_credentials, with use_structured_secrets enabled or disabled.
    Then:
        Verify one credential is returned per key, as before.
    """
    result = secret_to_credentials(
        {"admin": "pass1", "deploy": "pass2"}, "app-users", concat_username=True, use_structured_secrets=use_structured_secrets
    )

    assert result == [
        {"user": "admin", "password": "pass1", "name": "app-users_admin"},
        {"user": "deploy", "password": "pass2", "name": "app-users_deploy"},
    ]


def test_secret_to_credentials_structured_secret_when_disabled():
    """
    Given:
        A structured secret and use_structured_secrets disabled.
    When:
        Calling secret_to_credentials.
    Then:
        Verify the legacy format is used, so existing setups are not affected.
    """
    result = secret_to_credentials(
        {"username": "ubuntu", "password": "pass1"}, "prod-server", concat_username=False, use_structured_secrets=False
    )

    assert result == [
        {"user": "username", "password": "ubuntu", "name": "prod-server"},
        {"user": "password", "password": "pass1", "name": "prod-server"},
    ]


def test_get_kv1_secrets_structured(mocker):
    """
    Given:
        A KV1 engine with one structured secret and one legacy secret.
    When:
        Calling get_kv1_secrets with use_structured_secrets enabled.
    Then:
        Verify the structured secret becomes one credential and the legacy secret is parsed as before.
    """
    mocker.patch(
        "HashiCorpVault.send_request",
        side_effect=[
            {"data": {"keys": ["ssh-secret", "legacy-secret"]}},
            {"data": {"username": "ubuntu", "certificate": SSH_KEY}},
            {"data": {"admin": "pass1"}},
        ],
    )

    result = get_kv1_secrets("secret/", concat_username_to_cred_name=False, use_structured_secrets=True)

    assert result == [
        {"name": "ssh-secret", "user": "ubuntu", "password": "", "sshkey": SSH_KEY, "workgroup": ""},
        {"user": "admin", "password": "pass1", "name": "legacy-secret"},
    ]


def test_get_kv2_secrets_structured(mocker):
    """
    Given:
        A KV2 engine with a structured secret.
    When:
        Calling get_kv2_secrets with use_structured_secrets and concat username enabled.
    Then:
        Verify one credential is returned with the username appended to its name.
    """
    mocker.patch("HashiCorpVault.list_secrets", return_value={"data": {"keys": ["ssh-secret"]}})
    mocker.patch(
        "HashiCorpVault.send_request",
        return_value={"data": {"data": {"username": "centos", "password": "pass1", "workgroup": "WG"}}},
    )

    result = get_kv2_secrets("kv/", concat_username_to_cred_name=True, use_structured_secrets=True)

    assert result == [{"name": "ssh-secret_centos", "user": "centos", "password": "pass1", "sshkey": "", "workgroup": "WG"}]


def test_get_ch_secrets_structured(mocker):
    """
    Given:
        A Cubbyhole engine with a structured secret.
    When:
        Calling get_ch_secrets with use_structured_secrets enabled.
    Then:
        Verify one credential is returned.
    """
    mocker.patch(
        "HashiCorpVault.send_request",
        side_effect=[
            {"data": {"keys": ["ssh-secret"]}},
            {"data": {"username": "vault-user", "certificate": SSH_KEY}},
        ],
    )

    result = get_ch_secrets("cubbyhole/", concat_username_to_cred_name=False, use_structured_secrets=True)

    assert result == [{"name": "ssh-secret", "user": "vault-user", "password": "", "sshkey": SSH_KEY, "workgroup": ""}]
